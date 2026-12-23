use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{SocketAddr, UdpSocket};
#[cfg(windows)]
use crate::win::{AsRawFd,RawFd,self as libc};
#[cfg(unix)]
use std::os::fd::{AsRawFd, RawFd};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::session::{CLOCK_SKEW, Exchange, Keys, MAX_INIT, MIN_INIT};
use crate::transport::Transport;
use crate::tun::Tun;
use crate::wire::{Channel, Kind, MAX_WIRE, OVERHEAD};

const IDLE: Duration = Duration::from_secs(75);
const PENDING: Duration = Duration::from_secs(20);
const TICK: Duration = Duration::from_millis(250);

// Ask the kernel to never fragment outer datagrams: EMSGSIZE then becomes the
// signal that the path shrunk, instead of silent fragmentation blackholes.
#[cfg(windows)]
fn pmtudisc(sock:&UdpSocket){ libc::option(sock.as_raw_fd(),if sock.local_addr().unwrap().is_ipv4(){0}else{41},14,1); }
#[cfg(unix)]
fn pmtudisc(sock: &UdpSocket) {
    // Kernel ABI constants missing from the libc crate: IP_PMTUDISC=10,
    // IPV6_MTU_DISCOVER=23, value 2 = PMTUDISC_DO for both families.
    let (level, opt) = if sock.local_addr().map(|a| a.is_ipv4()).unwrap_or(true) {
        (libc::IPPROTO_IP, 10)
    } else {
        (libc::IPPROTO_IPV6, 23)
    };
    let value: libc::c_int = 2;
    unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            opt,
            &value as *const _ as *const libc::c_void,
            std::mem::size_of_val(&value) as _,
        );
    }
}

#[cfg(windows)]
fn socket_mtu(_: &UdpSocket)->Option<usize>{None}
#[cfg(unix)]
fn socket_mtu(sock: &UdpSocket) -> Option<usize> {
    let (level, opt) = if sock.local_addr().ok()?.is_ipv4() {
        (libc::IPPROTO_IP, libc::IP_MTU)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_MTU)
    };
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
    let ok = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            level,
            opt,
            &mut value as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    (ok == 0 && value > 0).then_some(value as usize)
}

fn connect(peer: SocketAddr) -> io::Result<UdpSocket> {
    let sock = UdpSocket::bind(if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    sock.connect(peer)?;
    pmtudisc(&sock);
    sock.set_nonblocking(true)?;
    Ok(sock)
}

fn wait(
    sock: &UdpSocket,
    other: Option<RawFd>,
    other2: Option<RawFd>,
    delay: Duration,
    cancel: Option<RawFd>,
) -> io::Result<(bool, bool, bool)> {
    let event = |fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let mut fds = [
        event(sock.as_raw_fd()),
        event(other.unwrap_or(-1)),
        event(other2.unwrap_or(-1)),
        event(cancel.unwrap_or(-1)),
    ];
    #[cfg(unix)]
    let timeout = libc::timespec {
        tv_sec: 0,
        tv_nsec: delay.min(TICK).as_nanos() as _,
    };
    // Android closes the writer of a pipe to interrupt both the handshake and the data loop.
    #[cfg(windows)]
    let n = libc::wait(&mut fds,delay.min(TICK))?;
    #[cfg(unix)]
    let n = unsafe { libc::ppoll(fds.as_mut_ptr(), fds.len() as _, &timeout, std::ptr::null()) };
    if n < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok((false, false, false));
        }
        return Err(error);
    }
    if fds[3].revents != 0 {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "client stopped"));
    }
    if fds
        .iter()
        .any(|p| p.revents & (libc::POLLHUP | libc::POLLNVAL) != 0)
    {
        return Err(io::Error::other("device or socket closed"));
    }
    Ok((
        fds[0].revents != 0,
        fds[1].revents != 0,
        fds[2].revents != 0,
    ))
}

fn transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
    ) || error.raw_os_error() == Some(libc::ENOBUFS)
}

fn receive(sock: &UdpSocket) -> io::Result<Option<(SocketAddr, Vec<u8>)>> {
    // One extra byte prevents an oversized datagram being accepted as a valid prefix.
    let mut buf = [0; MAX_WIRE + 1];
    match sock.recv_from(&mut buf) {
        Ok((n, peer)) if n <= MAX_WIRE => Ok(Some((peer, buf[..n].to_vec()))),
        Ok(_) => Ok(None),
        Err(e) if transient(&e) || e.raw_os_error()==Some(libc::EMSGSIZE) => Ok(None),
        Err(e) => Err(e),
    }
}

fn send(sock: &UdpSocket, to: Option<SocketAddr>, data: &[u8]) -> io::Result<()> {
    let result = match to {
        Some(addr) => sock.send_to(data, addr),
        None => sock.send(data),
    };
    match result {
        Ok(_) => Ok(()),
        Err(e) if transient(&e) => Ok(()),
        Err(e) => Err(e),
    }
}

fn wire_limit(sock: &UdpSocket) -> usize {
    let header = if sock.local_addr().is_ok_and(|a| a.is_ipv6()) { 48 } else { 28 };
    socket_mtu(sock).map_or(MAX_WIRE, |mtu| mtu.saturating_sub(header).clamp(256, MAX_WIRE))
}

fn shrink(sock: &UdpSocket, limit: &mut usize, failed: usize) {
    let header = if sock.local_addr().map(|a| a.is_ipv4()).unwrap_or(true) {
        28
    } else {
        48
    };
    let hint = socket_mtu(sock).map(|mtu| mtu.saturating_sub(header));
    let shrunk = hint
        .unwrap_or_else(|| failed.saturating_sub(40))
        .min(*limit)
        .min(failed.saturating_sub(1));
    *limit = shrunk.max(256);
}

enum Device {
    Upstream(UdpSocket),
    Local {
        tun: Tun,
        client: bool,
        reliable: bool,
    },
}

enum Payload {
    Transit(Box<Channel>),
    Endpoint(Box<Transport>),
}

struct Circuit {
    peer: SocketAddr,
    front: Channel,
    payload: Payload,
    created: Instant,
    last_in: Instant,
    // Tx wire-frame caps per direction; they only ever decrease within a
    // session, since nothing short of a new path probe may raise them.
    front_limit: usize,
    back_limit: usize,
    // Endpoints: largest opaque E-frame the cascade can still carry.
    peer_limit: usize,
    limit_sent: Option<Instant>,
    // Jittered sends wait here; due times never decrease within the queue, so
    // per-stream ordering survives independent per-frame delays (spec section 7).
    queue: VecDeque<(Instant, bool, Vec<u8>)>,
    queued_bytes: usize,
    dropped: u64,
    sched: Instant,
}

impl Circuit {
    fn new(peer: SocketAddr, front: Channel, back: Channel, device: &Device) -> Self {
        let payload = match device {
            Device::Upstream(_) => Payload::Transit(Box::new(back)),
            Device::Local {
                client, reliable, ..
            } => Payload::Endpoint(Box::new(Transport::new(back, *client, *reliable))),
        };
        let now = Instant::now();
        Self {
            peer,
            front,
            payload,
            created: now,
            last_in: now,
            // Shared listeners are unconnected. Look up their peer route once,
            // without sending any probe. Android must use its protected fd.
            front_limit: match device {
                Device::Local { client: true, .. } => MAX_WIRE,
                _ => connect(peer).map_or(MAX_WIRE, |s| wire_limit(&s)),
            },
            back_limit: match device {
                Device::Upstream(up) => wire_limit(up),
                _ => MAX_WIRE,
            },
            peer_limit: usize::MAX,
            limit_sent: None,
            queue: VecDeque::new(),
            queued_bytes: 0,
            dropped: 0,
            sched: now,
        }
    }

    fn enqueue(&mut self, bytes: Vec<u8>, up: bool, jitter_ns: u64) {
        // Bound memory even with maximum jitter and a fast producer. Only
        // endpoints retransmit reliable messages. R never retries IP traffic.
        if self.queued_bytes + bytes.len() > 256 * 1024 {
            self.dropped += 1;
            if self.dropped.is_power_of_two() {
                eprintln!("UDP queue full: {} dropped, {} bytes pending", self.dropped, self.queued_bytes);
            }
            return;
        }
        self.queued_bytes += bytes.len();
        let earliest = Instant::now() + Duration::from_nanos(jitter_ns);
        let due = earliest.max(self.sched);
        self.sched = due;
        self.queue.push_back((due, up, bytes));
    }

    fn time_until_due(&self) -> Duration {
        self.queue
            .front()
            .map(|(due, ..)| due.saturating_duration_since(Instant::now()))
            .unwrap_or(TICK)
    }

    // Send every frame whose delay has passed. Returns nothing; callers use
    // time_until_due() right before waiting so just-enqueued frames still cap
    // the poll timeout.
    fn flush(&mut self, device: &Device, listener: &UdpSocket) -> io::Result<()> {
        if self.front_limit.min(self.back_limit) < MAX_WIRE && self.limit_sent.is_none() {
            self.offer_limit(listener, device)?;
        }
        loop {
            match self.queue.front() {
                None => return Ok(()),
                Some((due, ..)) if *due > Instant::now() => return Ok(()),
                _ => {}
            }
            let (_, up, bytes) = self.queue.pop_front().unwrap();
            self.queued_bytes -= bytes.len();
            let result = if up {
                match device {
                    Device::Upstream(sock) => send(sock, None, &bytes),
                    _ => Ok(()),
                }
            } else {
                send(listener, Some(self.peer), &bytes)
            };
            if let Err(e) = result {
                if e.raw_os_error() == Some(libc::EMSGSIZE) {
                    self.limit_sent = None;
                    if up {
                        if let Device::Upstream(sock) = device {
                            shrink(sock, &mut self.back_limit, bytes.len());
                        }
                    } else {
                        shrink(listener, &mut self.front_limit, bytes.len());
                    }
                } else {
                    return Err(e);
                }
            }
        }
    }

    // Largest inner IP packet the tunnel can still carry end to end.
    fn inner_mtu(&self, reliable: bool) -> usize {
        let rel = if reliable { 8 } else { 0 };
        let own = self
            .front_limit
            .saturating_sub(2 * OVERHEAD + rel);
        let learned = self.peer_limit.saturating_sub(OVERHEAD + rel);
        own.min(learned).min(crate::wire::MTU)
    }

    fn expired(&self, client: bool) -> bool {
        let lifetime = Duration::from_secs(if client { 3300 } else { 3600 });
        self.created.elapsed() >= lifetime
            || self.last_in.elapsed() >= IDLE
            || self.front.next_pn() >= (1 << 32) - 1
            || matches!(&self.payload, Payload::Endpoint(t) if t.failed)
    }

    // Send the bottleneck to both endpoints before forwarding the first
    // data burst and again on oversize. Padding only uses spare wire space.
    fn offer_limit(&mut self, listener: &UdpSocket, device: &Device) -> io::Result<()> {
        let (Payload::Transit(back), Device::Upstream(up)) = (&mut self.payload, device) else {
            return Ok(());
        };
        let limit = self.front_limit.min(self.back_limit);
        if limit == MAX_WIRE || self.limit_sent.is_some_and(|at| at.elapsed() < Duration::from_secs(1)) {
            return Ok(());
        }
        self.limit_sent = Some(Instant::now());
        let value = ((limit - OVERHEAD) as u16).to_be_bytes();
        if let Some(frame) = self.front.seal(Kind::Limit, &value) {
            send(listener, Some(self.peer), &frame)?;
        }
        if let Some(frame) = back.seal(Kind::Limit, &value) {
            send(up, None, &frame)?;
        }
        Ok(())
    }

    fn inbound(
        &mut self,
        device: &Device,
        listener: &UdpSocket,
        peer: SocketAddr,
        data: &[u8],
    ) -> io::Result<bool> {
        if peer != self.peer {
            return Ok(false);
        }
        let Some(outer) = self.front.open(data) else {
            return Ok(false);
        };
        if outer.kind == Kind::Limit {
            // Leg-local advice: endpoints tighten the inner ceiling, the relay
            // itself has no use for it. Never raised within a session.
            if matches!(self.payload, Payload::Endpoint(_)) {
                let value = u16::from_be_bytes([outer.body[0], outer.body[1]]) as usize;
                self.peer_limit = self.peer_limit.min(value);
                return Ok(true);
            }
            return Ok(false);
        }
        let cap = match device {
            Device::Local { reliable, tun, .. } => self.inner_mtu(*reliable).min(tun.mtu),
            _ => 0,
        };
        let ok = match (&mut self.payload, device) {
            (Payload::Transit(back), Device::Upstream(_)) => {
                // R never has an E profile. The authenticated body is copied unchanged.
                if outer.body.len() + OVERHEAD > self.back_limit {
                    self.offer_limit(listener, device)?;
                    return Ok(true);
                }
                let jitter = back.jitter_ns();
                let Some(packet) = back.seal_with_limit(Kind::Relay, &outer.body, self.back_limit) else {
                    return Ok(false);
                };
                self.enqueue(packet, true, jitter);
                true
            }
            (Payload::Endpoint(flow), Device::Local { tun, client, .. }) => {
                flow.receive(&outer.body, Instant::now(), |p| {
                    if cap < 1280 && p[0] >> 4 == 6 { return Ok(false); }
                    crate::tun::clamp_mss(p, cap);
                    tun.deliver(p, !client)
                })?
            }
            _ => unreachable!(),
        };
        if ok {
            self.last_in = Instant::now();
        }
        Ok(ok)
    }

    fn outbound(&mut self, inner: &[u8]) -> io::Result<()> {
        let jitter = self.front.jitter_ns();
        let Some(msg) = self.front.seal_with_limit(Kind::Relay, inner, self.front_limit) else {
            return Ok(());
        };
        self.enqueue(msg, false, jitter);
        Ok(())
    }

    // Reliable control commands the endpoint transport accepted since the
    // last drain. DNS rides these.
    fn take_ctrl(&mut self) -> Vec<Vec<u8>> {
        match &mut self.payload {
            Payload::Endpoint(flow) => flow.ctrl_inbox.drain(..).collect(),
            _ => Vec::new(),
        }
    }

    fn send_ctrl(&mut self, command: &[u8]) -> io::Result<()> {
        if let Payload::Endpoint(flow) = &mut self.payload {
            if let Some(frame) = flow.ctrl(command, Instant::now()) {
                self.outbound(&frame)?;
            }
        }
        Ok(())
    }

    fn forward_tun_packet(&mut self, device: &Device) -> io::Result<()> {
        let reliable = match device {
            Device::Local { reliable, .. } => *reliable,
            _ => false,
        };
        let cap = self.inner_mtu(reliable);
        if let (Payload::Endpoint(flow), Device::Local { tun, client, .. }) =
            (&mut self.payload, device)
        {
            if let Some(mut ip) = tun.read(*client)? {
                if cap < 1280 && ip[0] >> 4 == 6 { return Ok(()); }
                if ip.len() > cap {
                    if let Some(ptb) = crate::tun::fragmentation_needed(&ip, cap) {
                        let _ = tun.deliver(&ptb, !client);
                    }
                    return Ok(());
                }
                crate::tun::clamp_mss(&mut ip, cap.min(tun.mtu));
                if let Some(inner) = flow.ip(ip, Instant::now()) {
                    self.outbound(&inner)?;
                }
            }
        }
        Ok(())
    }

    fn prepare(&mut self, device: &Device) -> io::Result<(Option<RawFd>, Duration)> {
        match (&mut self.payload, device) {
            (Payload::Transit(_), Device::Upstream(up)) => Ok((Some(up.as_raw_fd()), TICK)),
            (Payload::Endpoint(flow), Device::Local { tun, .. }) => {
                let now = Instant::now();
                let next = flow.tick(now);
                let fd = flow.can_read(now).then(|| tun.fd());
                let delay = flow.wait(now);
                if let Some(msg) = next {
                    self.outbound(&msg)?;
                }
                Ok((fd, delay))
            }
            _ => unreachable!(),
        }
    }
}

fn dial(
    sock: &UdpSocket,
    remote: SocketAddr,
    device: &Device,
    keys: &Keys,
    cancel: Option<RawFd>,
) -> io::Result<Option<Circuit>> {
    let (mut e, e1) = keys
        .back
        .initiate(&[])
        .ok_or_else(|| io::Error::other("E init failed"))?;
    let (mut a, a1) = keys
        .front
        .initiate(&e1)
        .ok_or_else(|| io::Error::other("A init failed"))?;
    for millis in [500, 1000, 2000, 4000, 4000, 4000] {
        send(sock, None, &a1)?;
        let deadline = Instant::now() + Duration::from_millis(millis);
        while Instant::now() < deadline {
            if !wait(
                sock,
                None,
                None,
                deadline.saturating_duration_since(Instant::now()),
                cancel,
            )?
            .0
            {
                continue;
            }
            let Some((_, reply)) = receive(sock)? else {
                continue;
            };
            let Some((front, e2)) = keys.front.finish(&mut a, &reply) else {
                continue;
            };
            let Some((back, _)) = keys.back.finish(&mut e, &e2) else {
                return Ok(None);
            };
            let mut circuit = Circuit::new(remote, front, back, device);
            circuit.front_limit = wire_limit(sock);
            return Ok(Some(circuit));
        }
    }
    Ok(None)
}

// Split tunneling state living across reconnects: the policy snapshot, the
// alias pool and the file mtimes for reload-free updates (spec section 9,
// "Обновление без перезапуска" — here by mtime watch, no signals needed).
pub struct Split {
    snap: crate::policy::Snapshot,
    pool: crate::dns::AliasPool,
    policy_path: std::path::PathBuf,
    geo_path: Option<std::path::PathBuf>,
    mtime: Option<std::time::SystemTime>,
    next_check: Instant,
}

impl Split {
    pub fn load(
        policy: &std::path::Path,
        geo: Option<&std::path::Path>,
        tun_name: &str,
    ) -> io::Result<Self> {
        let text = std::fs::read_to_string(policy)?;
        let mut snap = crate::policy::parse(&text).map_err(|e| io::Error::other(e.0))?;
        if let Some(g) = geo {
            let gtext = std::fs::read_to_string(g)?;
            crate::policy::load_geo(&mut snap, &gtext).map_err(|e| io::Error::other(e.0))?;
        }
        crate::nftsplit::setup_routing(tun_name)?;
        let render = crate::nftsplit::SnapshotRender {
            manual: snap.manual_sorted(),
            geo_ru: snap.geo_split().0,
            geo_other: snap.geo_split().1,
            default_action: snap.default_action,
        };
        crate::nftsplit::apply(&crate::nftsplit::render(&render))?;
        let mtime = std::fs::metadata(policy).and_then(|m| m.modified()).ok();
        eprintln!("split tunneling active: policy {}", policy.display());
        Ok(Self {
            snap,
            pool: crate::dns::AliasPool::new(std::net::Ipv4Addr::new(100, 127, 0, 0), 65536),
            policy_path: policy.to_path_buf(),
            geo_path: geo.map(|p| p.to_path_buf()),
            mtime,
            next_check: Instant::now(),
        })
    }

    // Rewrite the resolver answer for the application: aliases for A, empty
    // for AAAA, SERVFAIL when control is impossible. nftables elements are
    // installed BEFORE the answer leaves, in the order the spec demands.
    fn process_response(&mut self, query: &[u8], response: &[u8]) -> Vec<u8> {
        let qtype = crate::dns::question_type(query);
        if qtype == Some(28) {
            // AAAA: aliasing is IPv4-only in this MVP, so the honest answer is
            // empty — the application retries A and lands in the policy plane
            // instead of slipping past it over v6.
            if let Some(empty) = crate::dns::empty_answer(response) {
                return empty;
            }
            return response.to_vec();
        }
        if qtype != Some(1) {
            return response.to_vec();
        }
        let Some(name) = crate::dns::question_name(query) else {
            return response.to_vec();
        };
        let mut wire = response.to_vec();
        let now = Instant::now();
        let Some(pairs) = crate::dns::rewrite_answers(&mut wire, &name, &mut self.pool, now) else {
            return crate::dns::servfail(response).unwrap_or_else(|| response.to_vec());
        };
        if pairs.is_empty() {
            return wire;
        }
        let entries: Vec<(std::net::Ipv4Addr, std::net::Ipv4Addr, crate::policy::Action)> = pairs
            .iter()
            .map(|(alias, real, _ttl)| {
                let action = self.snap.decide(Some(&name), *real);
                (*alias, *real, action)
            })
            .collect();
        if let Err(e) = crate::nftsplit::add_alias_elements(&entries) {
            eprintln!("split: alias elements rejected by nftables: {e}");
            return crate::dns::servfail(response).unwrap_or_else(|| response.to_vec());
        }
        wire
    }

    // Periodic upkeep: expire dead aliases out of the nft maps, reload the
    // policy when its file changed, independently of the packet rate.
    fn upkeep(&mut self) {
        let now = Instant::now();
        if now < self.next_check { return; }
        self.next_check = now + Duration::from_secs(1);
        let expired = self.pool.sweep(now);
        if !expired.is_empty() {
            let script = format!(
                "delete element ip rdpi_c alias_real {{ {} }}
delete element ip rdpi_c alias_act {{ {} }}
",
                expired.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", "),
                expired.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", "),
            );
            // deletion of already-gone elements is not fatal
            let _ = crate::nftsplit::run_script(&script);
        }
        let now_mtime = std::fs::metadata(&self.policy_path)
            .and_then(|m| m.modified())
            .ok();
        if now_mtime.is_some() && now_mtime != self.mtime {
            match self.reload() {
                Ok(()) => self.mtime = now_mtime,
                Err(e) => {
                    eprintln!("split: cannot reload policy, keeping current rules: {e}");
                    self.next_check = now + Duration::from_secs(5);
                }
            }
        }
    }

    fn reload(&mut self) -> io::Result<()> {
        let text = std::fs::read_to_string(&self.policy_path)?;
        let mut snap = crate::policy::parse(&text).map_err(|e| io::Error::other(e.0))?;
        if let Some(g) = &self.geo_path {
            let gtext = std::fs::read_to_string(g)?;
            crate::policy::load_geo(&mut snap, &gtext).map_err(|e| io::Error::other(e.0))?;
        }
        let render = crate::nftsplit::SnapshotRender {
            manual: snap.manual_sorted(),
            geo_ru: snap.geo_split().0,
            geo_other: snap.geo_split().1,
            default_action: snap.default_action,
        };
        // The new policy and every live alias must switch in one transaction.
        let mut script = crate::nftsplit::render(&render);
        let entries: Vec<(std::net::Ipv4Addr, std::net::Ipv4Addr, crate::policy::Action)> = self
            .pool
            .entries()
            .map(|(alias, b)| {
                let action = snap.decide(Some(&b.name), b.real);
                (alias, b.real, action)
            })
            .collect();
        script.push_str(&crate::nftsplit::alias_script(&entries));
        crate::nftsplit::apply(&script)?;
        self.snap = snap;
        eprintln!("split: policy reloaded");
        Ok(())
    }
}

pub struct Client {
    device: Device,
    keys: Keys,
}

impl Client {
    pub fn new(tun: Tun, keys: Keys, reliable: bool) -> Self {
        Self {
            device: Device::Local {
                tun,
                client: true,
                reliable,
            },
            keys,
        }
    }

    pub fn run_once(
        &self,
        sock: &UdpSocket,
        cancel: Option<RawFd>,
        ready: impl FnOnce(),
        dns: Option<&UdpSocket>,
        mut split: Option<&mut Split>,
    ) -> io::Result<()> {
        pmtudisc(sock);
        sock.set_nonblocking(true)?;
        let Some(mut active) = dial(sock, sock.peer_addr()?, &self.device, &self.keys, cancel)?
        else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "handshake timed out",
            ));
        };
        let mut notify = Some(ready);
        // tag -> (querier address, original query for SERVFAIL/TCP retry, since)
        let mut stub_pending: HashMap<u16, (SocketAddr, Vec<u8>, Instant)> = HashMap::new();
        let mut tag_next: u16 = 1;
        // Only this loop owns the split policy and its alias pool. TCP workers
        // return results here so large answers receive the same treatment.
        let (answers, completed) = std::sync::mpsc::channel::<(SocketAddr, Vec<u8>, Option<Vec<u8>>)>();
        let mut in_flight = 0usize;
        let dns_fd = dns.map(|s| s.as_raw_fd());
        while !active.expired(true) {
            let (fd, delay) = active.prepare(&self.device)?;
            active.flush(&self.device, sock)?;
            if matches!(&active.payload, Payload::Endpoint(t) if t.ready) {
                if let Some(f) = notify.take() {
                    f();
                }
            }
            if let Some(s) = split.as_deref_mut() {
                s.upkeep();
            }
            if let Some(stub) = dns {
                for (from, query, response) in completed.try_iter() {
                    in_flight -= 1;
                    let wire = match response {
                        Some(wire) => match split.as_deref_mut() {
                            Some(s) => Some(s.process_response(&query, &wire)),
                            None => Some(wire),
                        },
                        None => crate::dns::servfail(&query),
                    };
                    if let Some(wire) = wire {
                        let _ = stub.send_to(&wire, from);
                    }
                }
                let now = Instant::now();
                let stale: Vec<u16> = stub_pending
                    .iter()
                    .filter(|(_, (_, _, at))| now.duration_since(*at) > Duration::from_secs(5))
                    .map(|(tag, _)| *tag)
                    .collect();
                for tag in stale {
                    if let Some((from, query, _)) = stub_pending.remove(&tag) {
                        if let Some(fail) = crate::dns::servfail(&query) {
                            let _ = stub.send_to(&fail, from);
                        }
                    }
                }
            }
            let mut cap = active.time_until_due();
            if in_flight != 0 { cap = cap.min(Duration::from_millis(20)); }
            let (network, local, dns_event) = wait(sock, fd, dns_fd, delay.min(cap), cancel)?;
            if local {
                active.forward_tun_packet(&self.device)?;
            }
            if network {
                if let Some((peer, data)) = receive(sock)? {
                    active.inbound(&self.device, sock, peer, &data)?;
                }
            }
            // Answers to DNS queries riding the end-to-end channel.
            for msg in active.take_ctrl() {
                let Some((cmd, tag, wire)) = crate::dns::decode(&msg) else {
                    continue;
                };
                if cmd != crate::dns::DNS_RESPONSE {
                    continue;
                }
                let Some(stub) = dns else { continue };
                let Some((from, query, _)) = stub_pending.remove(&tag) else {
                    continue;
                };
                if crate::dns::is_truncated(wire) {
                    // Rare big answers: retry once over DNS/TCP inside the
                    // tunnel; the helper thread is a plain network client and
                    // its packets reach X through the tun like any other.
                    if in_flight < 16 {
                        let tx = answers.clone();
                        in_flight += 1;
                        std::thread::spawn(move || {
                            let answer = crate::dns::tcp_query(&query);
                            let _ = tx.send((from, query, answer));
                        });
                    } else if let Some(fail) = crate::dns::servfail(&query) {
                        let _ = stub.send_to(&fail, from);
                    }
                } else {
                    let wire = match split.as_deref_mut() {
                        Some(s) => s.process_response(&query, wire),
                        None => wire.to_vec(),
                    };
                    let _ = stub.send_to(&wire, from);
                }
            }
            if dns_event {
                let stub = dns.unwrap();
                loop {
                    let mut buf = [0u8; 4096];
                    match stub.recv_from(&mut buf) {
                        Ok((n, from)) => {
                            let query = buf[..n].to_vec();
                            let is_ready =
                                matches!(&active.payload, Payload::Endpoint(t) if t.ready);
                            if !is_ready {
                                // No silent fallback to the provider resolver,
                                // ever: the honest failure is SERVFAIL.
                                if let Some(fail) = crate::dns::servfail(&query) {
                                    let _ = stub.send_to(&fail, from);
                                }
                                continue;
                            }
                            let tag = tag_next;
                            tag_next = tag_next.wrapping_add(1).max(1);
                            let cmd = crate::dns::encode(crate::dns::DNS_QUERY, tag, &query);
                            active.send_ctrl(&cmd)?;
                            stub_pending.insert(tag, (from, query, Instant::now()));
                        }
                        Err(e) if transient(&e) => break,
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        Ok(())
    }
}

pub fn client(
    remote: SocketAddr,
    tun: Tun,
    keys: Keys,
    reliable: bool,
    dns: Option<SocketAddr>,
    split: Option<Split>,
) -> io::Result<()> {
    if split.is_some() && dns.is_none() {
        return Err(io::Error::other(
            "split tunneling requires the DNS stub: pass --dns too",
        ));
    }
    let client = Client::new(tun, keys, reliable);
    // The stub listens on loopback; the system resolver is pointed at it.
    let stub = match dns {
        Some(bind) => {
            let sock = UdpSocket::bind(bind)?;
            sock.set_nonblocking(true)?;
            eprintln!("dns stub on {bind}");
            Some(sock)
        }
        None => None,
    };
    let mut split = split;
    loop {
        let sock = connect(remote)?;
        #[cfg(unix)]
        if split.is_some() {
            // SO_MARK exempts the daemon's own transport in the classify
            // chain; harmless when no policy table exists.
            let mark: libc::c_int = 0x72;
            unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    &mark as *const _ as *const libc::c_void,
                    std::mem::size_of_val(&mark) as _,
                );
            }
        }
        if let Err(e) = client.run_once(
            &sock,
            None,
            || { #[cfg(windows)] println!("RDPI_READY"); eprintln!("C: end-to-end session ready") },
            stub.as_ref(),
            split.as_mut(),
        ) {
            if e.kind() != io::ErrorKind::TimedOut {
                return Err(e);
            }
        }
        eprintln!("C: session expired or handshake timed out; reconnecting");
        std::thread::sleep(Duration::from_secs(1));
    }
}

enum Step {
    WaitExit(Box<(Exchange, Exchange)>),
    WaitProof(Box<Circuit>),
}

struct Pending {
    peer: SocketAddr,
    request: Vec<u8>,
    cached: Vec<u8>,
    since: Instant,
    sent: Instant,
    step: Step,
}

impl Pending {
    fn transmit(&self, listener: &UdpSocket, device: &Device) -> io::Result<()> {
        match (&self.step, device) {
            (Step::WaitExit(_), Device::Upstream(up)) => send(up, None, &self.cached),
            (Step::WaitProof(_), _) => send(listener, Some(self.peer), &self.cached),
            _ => unreachable!(),
        }
    }
}

struct Server {
    sock: UdpSocket,
    device: Device,
    keys: Keys,
    active: Option<Circuit>,
    pending: Option<Pending>,
    seen: VecDeque<(Instant, [u8; 32])>,
    next_init: Instant,
    // Exit-side DNS service: connected upstream socket plus the outstanding
    // query table keyed by the rewritten wire id.
    dns_up: Option<UdpSocket>,
    dns_pending: HashMap<u16, (u16, u16, Instant)>,
    dns_next: u16,
}

impl Server {
    fn start(&mut self, peer: SocketAddr, request: Vec<u8>) -> io::Result<()> {
        let now = Instant::now();
        if !(MIN_INIT..=MAX_INIT).contains(&request.len()) || now < self.next_init {
            return Ok(());
        }
        self.next_init = now + Duration::from_millis(10);
        let Some((first, child)) = self.keys.front.accept(&request) else {
            return Ok(());
        };
        // On X cache E1, not B1: a compromised relay can rewrap an old E1 in a fresh B1.
        let fingerprint: [u8; 32] = match self.device {
            Device::Upstream(_) => Sha256::digest(&request).into(),
            Device::Local { .. } => Sha256::digest(&child).into(),
        };
        while self
            .seen
            .front()
            .is_some_and(|(at, _)| at.elapsed().as_secs() > CLOCK_SKEW * 2)
        {
            self.seen.pop_front();
        }
        if self.seen.len() >= 256 || self.seen.iter().any(|(_, old)| *old == fingerprint) {
            return Ok(());
        }
        let (step, cached) = match &self.device {
            Device::Upstream(_) => {
                let Some((second, packet)) = self.keys.back.initiate(&child) else {
                    return Ok(());
                };
                (Step::WaitExit(Box::new((first, second))), packet)
            }
            Device::Local { .. } => {
                let Some((second, _)) = self.keys.back.accept(&child) else {
                    return Ok(());
                };
                let Some((end, e2)) = self.keys.back.answer(second, &[]) else {
                    return Ok(());
                };
                let Some((front, b2)) = self.keys.front.answer(first, &e2) else {
                    return Ok(());
                };
                let circuit = Circuit::new(peer, front, end, &self.device);
                (Step::WaitProof(Box::new(circuit)), b2)
            }
        };
        self.seen.push_back((now, fingerprint));
        let pending = Pending {
            peer,
            request,
            cached,
            since: now,
            sent: now,
            step,
        };
        pending.transmit(&self.sock, &self.device)?;
        self.pending = Some(pending);
        Ok(())
    }

    fn front(&mut self, peer: SocketAddr, data: Vec<u8>) -> io::Result<()> {
        if let Some(active) = &mut self.active {
            if active.inbound(&self.device, &self.sock, peer, &data)? {
                return Ok(());
            }
        }
        let Some(pending) = &mut self.pending else {
            return self.start(peer, data);
        };
        if peer != pending.peer {
            return Ok(());
        }
        if pending.request == data {
            if pending.sent.elapsed() >= Duration::from_millis(200) {
                pending.transmit(&self.sock, &self.device)?;
                pending.sent = Instant::now();
            }
        } else if let Step::WaitProof(candidate) = &mut pending.step {
            if candidate.inbound(&self.device, &self.sock, peer, &data)? {
                // No unauthenticated packet or replay of a hello replaces the active circuit.
                if let Some(Pending {
                    step: Step::WaitProof(link),
                    ..
                }) = self.pending.take()
                {
                    self.active = Some(*link);
                    eprintln!("session established");
                }
            }
        }
        Ok(())
    }

    fn upstream(&mut self, data: &[u8]) -> io::Result<()> {
        if let Some(active) = &mut self.active {
            let frame = match &mut active.payload {
                Payload::Transit(back) => back.open(data),
                _ => None,
            };
            if let Some(frame) = frame {
                if frame.kind == Kind::Relay {
                    if frame.body.len() + OVERHEAD > active.front_limit {
                        return active.offer_limit(&self.sock, &self.device);
                    }
                    return active.outbound(&frame.body);
                }
                return Ok(());
            }
        }
        let Some(Pending {
            step: Step::WaitExit(pair),
            ..
        }) = &mut self.pending
        else {
            return Ok(());
        };
        let Some((back, e2)) = self.keys.back.finish(&mut pair.1, data) else {
            return Ok(());
        };
        let Some(mut pending) = self.pending.take() else {
            return Ok(());
        };
        let Step::WaitExit(exchanges) = pending.step else {
            unreachable!()
        };
        let Some((front, a2)) = self.keys.front.answer(exchanges.0, &e2) else {
            return Ok(());
        };
        let link = Circuit::new(pending.peer, front, back, &self.device);
        pending.step = Step::WaitProof(Box::new(link));
        pending.cached = a2;
        pending.sent = Instant::now();
        pending.transmit(&self.sock, &self.device)?;
        self.pending = Some(pending);
        Ok(())
    }

    fn run(mut self) -> io::Result<()> {
        loop {
            if self
                .pending
                .as_ref()
                .is_some_and(|p| p.since.elapsed() >= PENDING)
            {
                self.pending = None;
            }
            if self.active.as_ref().is_some_and(|c| c.expired(false)) {
                self.active = None;
            }
            let (fd, delay) = match (&mut self.active, &self.device) {
                (Some(active), device) => active.prepare(device)?,
                (None, Device::Upstream(up)) => (Some(up.as_raw_fd()), TICK),
                (None, Device::Local { .. }) => (None, TICK),
            };
            let mut cap = TICK;
            if let Some(active) = &mut self.active {
                active.flush(&self.device, &self.sock)?;
                cap = active.time_until_due();
            }
            let dns_fd = self.dns_up.as_ref().map(|s| s.as_raw_fd());
            let (network, local, dns_event) =
                wait(&self.sock, fd, dns_fd, delay.min(cap), None)?;
            if local {
                match &self.device {
                    Device::Upstream(up) => {
                        if let Some((_, data)) = receive(up)? {
                            self.upstream(&data)?;
                        }
                    }
                    Device::Local { .. } => {
                        if let Some(active) = &mut self.active {
                            active.forward_tun_packet(&self.device)?;
                        }
                    }
                }
            }
            if network {
                if let Some((peer, data)) = receive(&self.sock)? {
                    self.front(peer, data)?;
                }
            }
            self.dns_sweep();
            // Queries arriving inside the end-to-end channel.
            if let Some(active) = &mut self.active {
                for msg in active.take_ctrl() {
                    let Some((cmd, tag, wire)) = crate::dns::decode(&msg) else {
                        continue;
                    };
                    if cmd != crate::dns::DNS_QUERY {
                        continue;
                    }
                    let Some(up) = &self.dns_up else { continue };
                    let Some(orig) = crate::dns::id_of(wire) else { continue };
                    let id = self.dns_next;
                    self.dns_next = self.dns_next.wrapping_add(1);
                    let mut wire = wire.to_vec();
                    wire[..2].copy_from_slice(&id.to_be_bytes());
                    if up.send(&wire).is_ok() {
                        self.dns_pending.insert(id, (tag, orig, Instant::now()));
                    }
                }
            }
            if dns_event {
                self.dns_upstream_incoming()?;
            }
        }
    }

    fn dns_sweep(&mut self) {
        let now = Instant::now();
        self.dns_pending
            .retain(|_, (_, _, at)| now.duration_since(*at) < Duration::from_secs(5));
    }

    fn dns_upstream_incoming(&mut self) -> io::Result<()> {
        let mut answers = Vec::new();
        if let Some(up) = &self.dns_up {
            loop {
                let mut buf = [0u8; 8192];
                match up.recv(&mut buf) {
                    Ok(n) => {
                        let wire = &buf[..n];
                        let Some(id) = crate::dns::id_of(wire) else { continue };
                        let Some((tag, orig, _)) = self.dns_pending.remove(&id) else {
                            continue;
                        };
                        let mut wire = wire.to_vec();
                        wire[..2].copy_from_slice(&orig.to_be_bytes());
                        answers.push((tag, wire));
                    }
                    Err(e) if transient(&e) => break,
                    Err(e) => return Err(e),
                }
            }
        }
        if let Some(active) = &mut self.active {
            for (tag, wire) in answers {
                let wire = if wire.len() > crate::dns::CTRL_CAP {
                    // Too big for one CTRL frame: the truncation bit sends the
                    // stub to the DNS/TCP service inside the tunnel.
                    match crate::dns::truncated(&wire) {
                        Some(short) => short,
                        None => continue,
                    }
                } else {
                    wire
                };
                let cmd = crate::dns::encode(crate::dns::DNS_RESPONSE, tag, &wire);
                active.send_ctrl(&cmd)?;
            }
        }
        Ok(())
    }
}

fn serve(
    bind: SocketAddr,
    keys: Keys,
    device: Device,
    dns_up: Option<UdpSocket>,
) -> io::Result<()> {
    let sock = UdpSocket::bind(bind)?;
    pmtudisc(&sock);
    sock.set_nonblocking(true)?;
    eprintln!("listening on {bind}");
    Server {
        sock,
        keys,
        device,
        active: None,
        pending: None,
        seen: VecDeque::new(),
        next_init: Instant::now(),
        dns_up,
        dns_pending: HashMap::new(),
        dns_next: 1,
    }
    .run()
}

pub fn relay(bind: SocketAddr, exit: SocketAddr, keys: Keys) -> io::Result<()> {
    let up = connect(exit)?;
    if bind.port() == exit.port()
        && bind.ip().is_unspecified()
        && up.local_addr()?.ip() == exit.ip()
    {
        return Err(io::Error::other(
            "relay loop: exit points to local listener",
        ));
    }
    serve(bind, keys, Device::Upstream(up), None)
}

pub fn exit(
    bind: SocketAddr,
    tun: Tun,
    keys: Keys,
    reliable: bool,
    dns_upstream: Option<SocketAddr>,
) -> io::Result<()> {
    let dns_up = match dns_upstream {
        Some(upstream) => {
            let sock = connect(upstream)?;
            // Truncated-answer fallback: DNS/TCP on the tunnel inside address,
            // reachable only through the tunnel itself. The constant matches
            // the addressing install.sh gives rdpi0.
            std::thread::spawn(move || {
                let bind = SocketAddr::from((crate::dns::X_INSIDE, 53));
                if let Err(e) = crate::dns::tcp_server(bind, upstream) {
                    eprintln!("dns tcp service on {} failed: {e}", bind);
                }
            });
            eprintln!("dns resolver via {upstream}");
            Some(sock)
        }
        None => None,
    };
    serve(
        bind,
        keys,
        Device::Local {
            tun,
            client: false,
            reliable,
        },
        dns_up,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn pmtudisc_really_sets_df_on_the_socket() {
        let sock = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        pmtudisc(&sock);
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
        let ok = unsafe {
            libc::getsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_IP,
                10, // IP_PMTUDISC
                &mut value as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(ok, 0);
        assert_eq!(value, 2); // IP_PMTUDISC_DO
    }

    #[test]
    fn shrink_only_decreases_and_respects_mtu_hint() {
        let sock = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut limit = MAX_WIRE;
        shrink(&sock, &mut limit, 1400);
        assert!(limit < MAX_WIRE && limit >= 256);
        let before = limit;
        // A smaller failure never raises the ceiling.
        shrink(&sock, &mut limit, 1300);
        assert!(limit <= before);
    }
}
