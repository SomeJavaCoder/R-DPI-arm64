use std::collections::VecDeque;
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(windows)]
use crate::win::{AsRawFd,RawFd,self as libc};
#[cfg(unix)]
use std::os::fd::{AsRawFd, RawFd};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::session::{CLOCK_SKEW, Exchange, Keys};
use crate::stream::{Pipe, Shape};
use crate::transport::Transport;
use crate::tun::Tun;
use crate::wire::{Channel, Kind};

const IDLE: Duration = Duration::from_secs(75);
// An unanswered handshake means the upstream is a zombie: the round trip to
// X costs milliseconds, and client retries otherwise refresh this stage
// forever while reusing the dead pipe.
const PENDING: Duration = Duration::from_secs(5);
const TICK: Duration = Duration::from_millis(250);
const LIFETIME_CLIENT: Duration = Duration::from_secs(3300);
const LIFETIME_SERVER: Duration = Duration::from_secs(3600);

fn timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "handshake timed out")
}

// Poll indices are positional per call site; revents of fd -1 are always zero.
fn pollfd(fd: RawFd, write: bool) -> libc::pollfd {
    libc::pollfd {
        fd,
        events: libc::POLLIN | if write { libc::POLLOUT } else { 0 },
        revents: 0,
    }
}

fn wait(fds: &mut [libc::pollfd], delay: Duration) -> io::Result<()> {
    for fd in fds.iter_mut() {
        fd.revents = 0;
    }
    #[cfg(unix)]
    let timeout = libc::timespec {
        tv_sec: 0,
        tv_nsec: delay.min(TICK).as_nanos() as _,
    };
    #[cfg(windows)]
    let n = libc::wait(fds,delay.min(TICK))?;
    #[cfg(unix)]
    let n = unsafe { libc::ppoll(fds.as_mut_ptr(), fds.len() as _, &timeout, std::ptr::null()) };
    if n < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok(());
        }
        return Err(error);
    }
    Ok(())
}

fn seal(pipe: &mut Pipe, channel: &mut Channel, body: &[u8]) {
    if let Some(frame) = channel.seal(Kind::Relay, body) {
        pipe.queue(&frame);
    }
}

// ---------------------------------------------------------------- client

struct End {
    front: Channel,
    flow: Transport,
    created: Instant,
    last_in: Instant,
}

impl End {
    fn new(front: Channel, back: Channel, client: bool) -> Self {
        let now = Instant::now();
        Self {
            front,
            flow: Transport::new(back, client, false),
            created: now,
            last_in: now,
        }
    }

    fn expired(&self, client: bool) -> bool {
        let lifetime = if client {
            LIFETIME_CLIENT
        } else {
            LIFETIME_SERVER
        };
        self.created.elapsed() >= lifetime
            || self.last_in.elapsed() >= IDLE
            || self.front.next_pn() >= (1 << 32) - 1
            || self.flow.failed
    }

    // A frame arrived from the wire; returns false when it did not belong to us.
    fn inbound(&mut self, tun: &Tun, client: bool, data: &[u8]) -> io::Result<bool> {
        let Some(outer) = self.front.open(data) else {
            return Ok(false);
        };
        let ok = self
            .flow
            .receive(&outer.body, Instant::now(), |p| {
                crate::tun::clamp_mss(p, tun.mtu);
                tun.deliver(p, !client)
            })?;
        if ok {
            self.last_in = Instant::now();
        }
        Ok(ok)
    }

    fn send_inner(&mut self, pipe: &mut Pipe, inner: &[u8]) {
        seal(pipe, &mut self.front, inner);
    }
}

#[derive(Clone, Default)]
pub struct TcpCfg {
    // TLS 1.3 outer shape with this cover SNI when set.
    pub tls: Option<String>,
    // Probe relay target host:port for connections that never authenticate.
    pub cover: Option<String>,
}

impl TcpCfg {
    pub fn shape(&self, server: bool) -> Shape {
        match (&self.tls, server) {
            (Some(sni), true) => Shape::Detect { sni: sni.clone() },
            (Some(sni), false) => Shape::Tls { sni: sni.clone(), server },
            (None, _) => Shape::Raw,
        }
    }
}


// Probe relay: a connection that never authenticates is spliced to the cover
// site, so active probes meet a real TLS server. Runs in its own thread; the
// cascade never sees cover traffic.
fn cover_relay(pipe: Pipe, target: &str) {
    let target = target.to_string();
    std::thread::spawn(move || {
        let _ = cover_relay_inner(pipe, target);
    });
}

fn cover_relay_inner(mut pipe: Pipe, target: String) -> io::Result<()> {
    use std::io::Write;
    use std::net::ToSocketAddrs;
    let tapped = pipe.take_tap();
    let mut stream = pipe.into_stream();
    stream.set_nonblocking(false)?;
    let addr = target
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::other("cover target does not resolve"))?;
    let mut up = TcpStream::connect_timeout(&addr, Duration::from_secs(6))?;
    up.write_all(&tapped)?;
    let mut down_read = up.try_clone()?;
    let mut down_write = stream.try_clone()?;
    let shutdown = stream.try_clone()?;
    std::thread::spawn(move || {
        let _ = io::copy(&mut down_read, &mut down_write);
        let _ = shutdown.shutdown(std::net::Shutdown::Both);
    });
    let _ = io::copy(&mut stream, &mut up);
    Ok(())
}

// Fresh connections get this long to produce a valid hello; a browser or
// scanner that never does gets relayed to the cover or dropped.
const FRESH_TTL: Duration = Duration::from_secs(5);

fn dial_tcp(pipe: &mut Pipe, keys: &Keys, cancel: Option<RawFd>) -> io::Result<Option<End>> {
    let (mut e, e1) = keys
        .back
        .initiate(&[])
        .ok_or_else(|| io::Error::other("E init failed"))?;
    let (mut a, a1) = keys
        .front
        .initiate(&e1)
        .ok_or_else(|| io::Error::other("A init failed"))?;
    pipe.queue(&a1);
    pipe.flush()?;
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        let mut fds = [
            pollfd(pipe.fd(), pipe.writable()),
            pollfd(cancel.unwrap_or(-1), false),
        ];
        wait(&mut fds, deadline.saturating_duration_since(Instant::now()))?;
        if fds[1].revents != 0 {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "client stopped"));
        }
        if fds[0].revents & libc::POLLOUT != 0 {
            pipe.flush()?;
        }
        if fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
            continue;
        }
        let mut frames = Vec::new();
        pipe.receive(&mut frames)?;
        for frame in frames {
            let Some((front, e2)) = keys.front.finish(&mut a, &frame) else {
                continue;
            };
            let Some((back, _)) = keys.back.finish(&mut e, &e2) else {
                return Ok(None);
            };
            return Ok(Some(End::new(front, back, true)));
        }
    }
    Ok(None)
}

pub struct StreamClient {
    keys: Keys,
    cfg: TcpCfg,
}

impl StreamClient {
    pub fn new(keys: Keys, cfg: TcpCfg) -> Self {
        Self { keys, cfg }
    }

    // One TCP connection lifecycle: dial, then forward until loss or expiry.
    // The cancel fd interrupting the loop is how Android stops the tunnel.
    pub fn run_once(
        &self,
        stream: TcpStream,
        tun: &Tun,
        cancel: Option<RawFd>,
        ready: impl FnOnce(),
    ) -> io::Result<()> {
        let mut pipe = Pipe::shaped(stream, self.cfg.shape(false))?;
        let Some(mut end) = dial_tcp(&mut pipe, &self.keys, cancel)? else {
            return Err(timeout());
        };
        let mut notify = Some(ready);
        loop {
            if end.expired(true) {
                return Ok(());
            }
            let now = Instant::now();
            if let Some(msg) = end.flow.tick(now) {
                end.send_inner(&mut pipe, &msg);
            }
            if end.flow.ready {
                if let Some(f) = notify.take() {
                    f();
                }
            }
            let can_read = pipe.can_queue() && end.flow.can_read(now);
            let mut fds = [
                pollfd(pipe.fd(), pipe.writable()),
                pollfd(if can_read { tun.fd() } else { -1 }, false),
                pollfd(cancel.unwrap_or(-1), false),
            ];
            wait(&mut fds, end.flow.wait(now))?;
            if fds[2].revents != 0 {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "client stopped"));
            }
            if fds[0].revents & libc::POLLOUT != 0 {
                pipe.flush()?;
            }
            if fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                let mut frames = Vec::new();
                pipe.receive(&mut frames)?;
                for frame in frames {
                    end.inbound(tun, true, &frame)?;
                }
            }
            if fds[1].revents != 0 {
                if let Some(ip) = tun.read(true)? {
                    let now = Instant::now();
                    if end.flow.can_read(now) {
                        if let Some(inner) = end.flow.ip(ip, now) {
                            end.send_inner(&mut pipe, &inner);
                        }
                    }
                }
            }
        }
    }
}

pub fn client(remote: SocketAddr, tun: Tun, keys: Keys, cfg: TcpCfg) -> io::Result<()> {
    let client = StreamClient::new(keys, cfg);
    loop {
        let result = TcpStream::connect_timeout(&remote, Duration::from_secs(8))
            .and_then(|stream| {
                client.run_once(stream, &tun, None, || {
                    { #[cfg(windows)] println!("RDPI_READY"); eprintln!("C: end-to-end session ready") }
                })
            });
        if let Err(e) = result {
            if e.kind() != io::ErrorKind::TimedOut
                && !matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::UnexpectedEof
                )
            {
                return Err(e);
            }
        }
        eprintln!("C: session ended; reconnecting");
        std::thread::sleep(Duration::from_secs(1));
    }
}

// ---------------------------------------------------------------- relay

enum Stage {
    Idle,
    WaitUpstream {
        conn: Pipe,
        front_ex: Box<Exchange>,
        back_ex: Box<Exchange>,
        b1: Vec<u8>,
        since: Instant,
    },
    WaitExit {
        conn: Pipe,
        front_ex: Box<Exchange>,
        back_ex: Box<Exchange>,
        since: Instant,
    },
    Active(Link),
}

struct Link {
    conn: Pipe,
    front: Channel,
    back: Channel,
    created: Instant,
    last_in: Instant,
}

impl Link {
    fn expired(&self) -> bool {
        self.created.elapsed() >= LIFETIME_SERVER
            || self.last_in.elapsed() >= IDLE
            || self.front.next_pn() >= (1 << 32) - 1
    }
}

struct Upstream {
    pipe: Option<Pipe>,
    retry_at: Instant,
    remote: SocketAddr,
    shape: Shape,
}

impl Upstream {
    fn ensure(&mut self) {
        if self.pipe.is_some() || Instant::now() < self.retry_at {
            return;
        }
        if let Ok(stream) = TcpStream::connect_timeout(&self.remote, Duration::from_secs(3)) {
            if let Ok(pipe) = Pipe::shaped(stream, self.shape.clone()) {
                eprintln!("R: upstream connected");
                self.pipe = Some(pipe);
                return;
            }
        }
        self.retry_at = Instant::now() + Duration::from_secs(2);
    }
}

pub fn relay(bind: SocketAddr, exit: SocketAddr, keys: Keys, cfg: TcpCfg) -> io::Result<()> {
    let listener = TcpListener::bind(bind)?;
    listener.set_nonblocking(true)?;
    eprintln!("listening on {bind} (tcp)");
    let mut up = Upstream {
        pipe: None,
        retry_at: Instant::now(),
        remote: exit,
        shape: cfg.shape(false),
    };
    let mut stage = Stage::Idle;
    let mut fresh: Option<(Pipe, Instant)> = None;
    loop {
        // Dial upstream only with a client hello in hand: X handshakes
        // exclusively on brand-new connections, so a pre-dialed hot pipe
        // can never serve a client. Idle pre-dialing only feeds the
        // FRESH_TTL cover splice and self-sustains a 5s churn cycle.
        if matches!(stage, Stage::Idle) {
            up.pipe = None;
        }
        if matches!(stage, Stage::WaitUpstream { .. }) {
            up.ensure();
        }
        if let Some((_, since)) = &fresh {
            if since.elapsed() >= FRESH_TTL {
                match (fresh.take(), &cfg.cover) {
                    (Some((pipe, _)), Some(target)) => cover_relay(pipe, target),
                    _ => {}
                }
            }
        }
        match &stage {
            Stage::WaitExit { since, .. } if since.elapsed() >= PENDING => {
                eprintln!("R: handshake unanswered; dropping upstream");
                up.pipe = None;
                stage = Stage::Idle;
            }
            Stage::WaitUpstream { since, .. } if since.elapsed() >= PENDING => {
                stage = Stage::Idle;
            }
            Stage::Active(link) if link.expired() => {
                stage = Stage::Idle;
            }
            _ => {}
        }
        // X accepts handshakes only on brand-new connections, so each client
        // hello forces a fresh upstream pipe; forward b1 once it is up.
        if matches!(stage, Stage::WaitUpstream { .. }) && up.pipe.is_some() {
            let taken = std::mem::replace(&mut stage, Stage::Idle);
            if let Stage::WaitUpstream {
                conn,
                front_ex,
                back_ex,
                b1,
                since,
            } = taken
            {
                if let Some(pipe) = &mut up.pipe {
                    pipe.queue(&b1);
                    let _ = pipe.flush();
                }
                eprintln!("R: handshake started");
                stage = Stage::WaitExit {
                    conn,
                    front_ex,
                    back_ex,
                    since,
                };
            }
        }
        let (conn_fd, conn_write) = match &stage {
            Stage::WaitUpstream { conn, .. } => (conn.fd(), conn.writable()),
            Stage::WaitExit { conn, .. } => (conn.fd(), conn.writable()),
            Stage::Active(link) => (link.conn.fd(), link.conn.writable()),
            Stage::Idle => (-1, false),
        };
        let (up_fd, up_write) = match &up.pipe {
            Some(pipe) => (pipe.fd(), pipe.writable()),
            None => (-1, false),
        };
        let (fresh_fd, fresh_write) = match &fresh {
            Some((pipe, _)) => (pipe.fd(), pipe.writable()),
            None => (-1, false),
        };
        let mut fds = [
            pollfd(listener.as_raw_fd(), false),
            pollfd(up_fd, up_write),
            pollfd(conn_fd, conn_write),
            pollfd(fresh_fd, fresh_write),
        ];
        // Keep polling both writers, but pause each reader independently
        // while its destination is full. TCP then slows the sender.
        if let Stage::Active(link) = &stage {
            if !link.conn.can_queue() {
                fds[1].events &= !libc::POLLIN;
            }
            if up.pipe.as_ref().is_some_and(|p| !p.can_queue()) {
                fds[2].events &= !libc::POLLIN;
            }
        }
        wait(&mut fds, TICK)?;
        for fd in &fds[1..=2] {
            if fd.events & libc::POLLIN == 0
                && fd.revents & (libc::POLLERR | libc::POLLHUP) != 0
            {
                stage = Stage::Idle;
                up.pipe = None;
                break;
            }
        }
        // 1. Accept client connections; one pending connection at a time.
        if fds[0].revents & libc::POLLIN != 0 {
            match listener.accept() {
                Ok((stream, _)) => {
                    if let Ok(mut pipe) = Pipe::shaped(stream, cfg.shape(true)) {
                        if cfg.cover.is_some() {
                            pipe.enable_tap();
                        }
                        fresh = Some((pipe, Instant::now()));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        // 2. The fresh connection's first frame must be a valid A1. Noise
        //    authentication plus the stream handshake make injection or
        //    replay impractical, so a valid hello may replace any stage.
        if fds[3].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let mut frames = Vec::new();
            let broken = match &mut fresh {
                Some((pipe, _)) => pipe.receive(&mut frames).is_err(),
                None => false,
            };
            if broken {
                match (fresh.take(), &cfg.cover) {
                    (Some((pipe, _)), Some(target)) => cover_relay(pipe, target),
                    _ => {}
                }
            } else if let Some(frame) = frames.into_iter().next() {
                let hello = keys
                    .front
                    .accept(&frame)
                    .and_then(|(front_ex, child)| {
                        keys.back
                            .initiate(&child)
                            .map(|(back_ex, b1)| (front_ex, back_ex, b1))
                    });
                match hello {
                    Some((front_ex, back_ex, b1)) => {
                        if let Some((conn, _)) = fresh.take() {
                            up.pipe = None;
                            stage = Stage::WaitUpstream {
                                conn,
                                front_ex: Box::new(front_ex),
                                back_ex: Box::new(back_ex),
                                b1,
                                since: Instant::now(),
                            };
                        }
                    }
                    None => {
                        match (fresh.take(), &cfg.cover) {
                            (Some((pipe, _)), Some(target)) => cover_relay(pipe, target),
                            _ => {}
                        }
                    }
                }
            }
        }
        // 3. Upstream: B2 answers or circuit data toward the client.
        if fds[1].revents & libc::POLLOUT != 0 {
            let broken = match &mut up.pipe {
                Some(pipe) => pipe.flush().is_err(),
                None => false,
            };
            if broken {
                up.pipe = None;
                stage = Stage::Idle;
                continue;
            }
        }
        if fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let mut frames = Vec::new();
            let broken = match &mut up.pipe {
                Some(pipe) => pipe.receive(&mut frames).is_err(),
                None => false,
            };
            if broken {
                up.pipe = None;
                stage = Stage::Idle;
                continue;
            }
            for frame in frames {
                let taken = std::mem::replace(&mut stage, Stage::Idle);
                stage = match taken {
                    Stage::WaitExit {
                        mut conn,
                        front_ex,
                        mut back_ex,
                        since,
                    } => {
                        match keys.back.finish(&mut back_ex, &frame) {
                            Some((back, e2)) => match keys.front.answer(*front_ex, &e2) {
                                Some((front, a2)) => {
                                    conn.queue(&a2);
                                    let _ = conn.flush();
                                    eprintln!("session established (tcp)");
                                    Stage::Active(Link {
                                        conn,
                                        front,
                                        back,
                                        created: Instant::now(),
                                        last_in: Instant::now(),
                                    })
                                }
                                None => Stage::Idle,
                            },
                            None => Stage::WaitExit {
                                conn,
                                front_ex,
                                back_ex,
                                since,
                            },
                        }
                    }
                    Stage::Active(mut link) => {
                        if let Some(inner) = link.back.open(&frame) {
                            seal(&mut link.conn, &mut link.front, &inner.body);
                            link.last_in = Instant::now();
                        }
                        Stage::Active(link)
                    }
                    other => other,
                };
            }
        }

        // 4. Client connection: flushes and relay data upstream.
        if fds[2].revents & libc::POLLOUT != 0 {
            let broken = match &mut stage {
                Stage::WaitUpstream { conn, .. } | Stage::WaitExit { conn, .. } => {
                    conn.flush().is_err()
                }
                Stage::Active(link) => link.conn.flush().is_err(),
                Stage::Idle => false,
            };
            if broken {
                stage = Stage::Idle;
                continue;
            }
        }
        if fds[2].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let mut frames = Vec::new();
            let broken = match &mut stage {
                Stage::WaitUpstream { conn, .. } | Stage::WaitExit { conn, .. } => {
                    conn.receive(&mut frames).is_err()
                }
                Stage::Active(link) => link.conn.receive(&mut frames).is_err(),
                Stage::Idle => false,
            };
            if broken {
                stage = Stage::Idle;
                continue;
            }
            for frame in frames {
                if let Stage::Active(link) = &mut stage {
                    if let Some(outer) = link.front.open(&frame) {
                        if let Some(pipe) = &mut up.pipe {
                            seal(pipe, &mut link.back, &outer.body);
                            link.last_in = Instant::now();
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------- exit

enum XStage {
    Idle,
    Active(XLink),
}

struct XLink {
    conn: Pipe,
    end: End,
}

pub fn exit(bind: SocketAddr, tun: Tun, keys: Keys, cfg: TcpCfg) -> io::Result<()> {
    let listener = TcpListener::bind(bind)?;
    listener.set_nonblocking(true)?;
    eprintln!("listening on {bind} (tcp)");
    let mut stage = XStage::Idle;
    let mut fresh: Option<(Pipe, Instant)> = None;
    let mut seen: VecDeque<(Instant, [u8; 32])> = VecDeque::new();
    loop {
        if let Some((_, since)) = &fresh {
            if since.elapsed() >= FRESH_TTL {
                match (fresh.take(), &cfg.cover) {
                    (Some((pipe, _)), Some(target)) => cover_relay(pipe, target),
                    _ => {}
                }
            }
        }
        if let XStage::Active(link) = &stage {
            if link.end.expired(false) {
                stage = XStage::Idle;
            }
        }
        let (conn_fd, conn_write) = match &stage {
            XStage::Active(link) => (link.conn.fd(), link.conn.writable()),
            XStage::Idle => (-1, false),
        };
        let (fresh_fd, fresh_write) = match &fresh {
            Some((pipe, _)) => (pipe.fd(), pipe.writable()),
            None => (-1, false),
        };
        let tun_fd = match &stage {
            XStage::Active(link) if link.conn.can_queue() && link.end.flow.can_read(Instant::now()) => tun.fd(),
            _ => -1,
        };
        let delay = match &stage {
            XStage::Active(link) => link.end.flow.wait(Instant::now()),
            _ => TICK,
        };
        let mut fds = [
            pollfd(listener.as_raw_fd(), false),
            pollfd(conn_fd, conn_write),
            pollfd(tun_fd, false),
            pollfd(fresh_fd, fresh_write),
        ];
        wait(&mut fds, delay)?;
        // 1. Accept new connections; a single pending one is enough.
        if fds[0].revents & libc::POLLIN != 0 {
            match listener.accept() {
                Ok((stream, _)) => {
                    if let Ok(mut pipe) = Pipe::shaped(stream, cfg.shape(true)) {
                        if cfg.cover.is_some() {
                            pipe.enable_tap();
                        }
                        fresh = Some((pipe, Instant::now()));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        // 2. Handshake on the fresh connection.
        if fds[3].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let mut frames = Vec::new();
            let broken = match &mut fresh {
                Some((pipe, _)) => pipe.receive(&mut frames).is_err(),
                None => false,
            };
            if broken {
                match (fresh.take(), &cfg.cover) {
                    (Some((pipe, _)), Some(target)) => cover_relay(pipe, target),
                    _ => {}
                }
            } else if !frames.is_empty() {
                match handshake_x(&frames, &keys, &mut seen) {
                    Some((conn_front, end, reply)) => {
                        if let Some((mut pipe, _)) = fresh.take() {
                            pipe.queue(&reply);
                            let _ = pipe.flush();
                            eprintln!("session established (tcp)");
                            stage = XStage::Active(XLink {
                                end: End {
                                    front: conn_front,
                                    flow: end,
                                    created: Instant::now(),
                                    last_in: Instant::now(),
                                },
                                conn: pipe,
                            });
                        }
                    }
                    None => {
                        match (fresh.take(), &cfg.cover) {
                            (Some((pipe, _)), Some(target)) => cover_relay(pipe, target),
                            _ => {}
                        }
                    }
                }
            }
        }
        // 3. Circuit traffic.
        if let XStage::Active(link) = &mut stage {
            if fds[1].revents & libc::POLLOUT != 0 {
                if link.conn.flush().is_err() {
                    stage = XStage::Idle;
                    continue;
                }
            }
            if fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                let mut frames = Vec::new();
                if link.conn.receive(&mut frames).is_err() {
                    stage = XStage::Idle;
                    continue;
                }
                for frame in frames {
                    link.end.inbound(&tun, false, &frame)?;
                }
            }
            if fds[2].revents != 0 {
                if let Some(ip) = tun.read(false)? {
                    let now = Instant::now();
                    if link.end.flow.can_read(now) {
                        if let Some(inner) = link.end.flow.ip(ip, now) {
                            link.end.send_inner(&mut link.conn, &inner);
                        }
                    }
                }
            }
            let now = Instant::now();
            if let Some(msg) = link.end.flow.tick(now) {
                link.end.send_inner(&mut link.conn, &msg);
            }
        }
    }
}

fn handshake_x(
    frames: &[Vec<u8>],
    keys: &Keys,
    seen: &mut VecDeque<(Instant, [u8; 32])>,
) -> Option<(Channel, Transport, Vec<u8>)> {
    let frame = frames.first()?;
    let now = Instant::now();
    let (first, child) = keys.front.accept(frame)?;
    let fingerprint: [u8; 32] = Sha256::digest(&child).into();
    while seen
        .front()
        .is_some_and(|(at, _)| at.elapsed().as_secs() > CLOCK_SKEW * 2)
    {
        seen.pop_front();
    }
    if seen.len() >= 256 || seen.iter().any(|(_, old)| *old == fingerprint) {
        return None;
    }
    let (second, _) = keys.back.accept(&child)?;
    let (end, e2) = keys.back.answer(second, &[])?;
    let (front, b2) = keys.front.answer(first, &e2)?;
    seen.push_back((now, fingerprint));
    Some((front, Transport::new(end, false, false), b2))
}
