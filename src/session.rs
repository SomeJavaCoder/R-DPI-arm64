#[cfg(unix)]
use std::fs::{DirBuilder, OpenOptions};
#[cfg(unix)]
use std::io::Write;
use std::io::{self, Read};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
#[cfg(unix)]
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use snow::{Builder, HandshakeState};
use zeroize::Zeroizing;

use crate::wire::{Channel, PAD, Secret, encode, expand, pack, random, unpack};

const NOISE: &str = "Noise_NNpsk0_25519_ChaChaPoly_SHA256";
const HELLO: usize = 82;
pub const MIN_INIT: usize = HELLO * 2;
pub const MAX_INIT: usize = (HELLO + PAD) * 2;
pub const CLOCK_SKEW: u64 = 60;

pub struct Keys {
    pub front: Profile,
    pub back: Profile,
}

#[cfg(unix)]
pub fn generate(dir: &str) -> io::Result<()> {
    let root = Path::new(dir);
    DirBuilder::new().mode(0o700).create(root)?;
    if root.metadata()?.mode() & 0o077 != 0 {
        return Err(io::Error::other(
            "key directory is not private; use a Linux filesystem",
        ));
    }
    let id = random::<16>();
    let a = Secret::new(random());
    let b = Secret::new(random());
    let e = Secret::new(random());
    for (role, first, second) in [(b'c', &a, &e), (b'r', &a, &b), (b'x', &b, &e)] {
        let path = root.join(format!("{}.key", role as char));
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(&[role])?;
        f.write_all(&id)?;
        f.write_all(first.as_ref())?;
        f.write_all(second.as_ref())?;
        f.sync_all()?;
    }
    Ok(())
}

#[cfg(unix)]
pub fn load(role: u8, path: &str) -> io::Result<Keys> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() || meta.len() != 81 || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other(
            "expected a private 81-byte role key (mode 0600 or 0400)",
        ));
    }
    let mut data = Zeroizing::new([0; 81]);
    f.read_exact(data.as_mut())?;
    decode(role, data.as_ref())
}

#[cfg(windows)]
pub fn generate(_: &str)->io::Result<()>{Err(io::Error::other("generate keys on the Linux server"))}
#[cfg(windows)]
pub fn load(role:u8,path:&str)->io::Result<Keys>{
    if role!=b'c' || path!="-" {return Err(io::Error::other("Windows client requires key via stdin"));}
    let mut data=Zeroizing::new([0u8;81]);
    io::stdin().read_exact(data.as_mut())?;
    if std::env::var("RDPI_WATCH_STDIN").as_deref()==Ok("1"){
        std::thread::spawn(||{
            let _=io::stdin().read(&mut [0u8;1]);
            crate::win::STOP.store(true,std::sync::atomic::Ordering::Release);
        });
    }
    decode(role,data.as_ref())
}

pub fn decode(role: u8, data: &[u8]) -> io::Result<Keys> {
    let (front, back) = match role {
        b'c' => (b'A', b'E'),
        b'r' => (b'A', b'B'),
        b'x' => (b'B', b'E'),
        _ => return Err(io::Error::other("unknown role")),
    };
    if data.len() != 81
        || data[0] != role
        || data[17..49] == data[49..]
        || data[17..49] == [0; 32]
        || data[49..] == [0; 32]
    {
        return Err(io::Error::other("wrong role or duplicate keys"));
    }
    Ok(Keys {
        front: Profile::new(front, &data[1..17], &data[17..49]),
        back: Profile::new(back, &data[1..17], &data[49..]),
    })
}

pub struct Profile {
    ctx: Vec<u8>,
    root: Secret,
    request_key: Secret,
    reply_key: Secret,
    end: bool,
    pub pad: usize,
    pub jitter: u64,
}

pub struct Exchange {
    state: HandshakeState,
    max_reply: usize,
}

fn now() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

impl Profile {
    fn new(layer: u8, id: &[u8], psk: &[u8]) -> Self {
        let ctx = encode(&[
            b"cascade/v1",
            &[layer],
            id,
            b"NNpsk0/25519/ChaChaPoly/SHA256",
        ]);
        let (root, hk) = Hkdf::<Sha256>::extract(Some(&Sha256::digest(&ctx)), psk);
        Self {
            ctx,
            root: Secret::new(root.into()),
            request_key: expand(&hk, &encode(&[b"boot", b"i2r"])),
            reply_key: expand(&hk, &encode(&[b"boot", b"r2i"])),
            end: layer == b'E',
            pad: crate::wire::PAD,
            jitter: 0,
        }
    }

    fn noise(&self, initiator: bool) -> Option<HandshakeState> {
        let root = Hkdf::from_prk(self.root.as_ref()).ok()?;
        let psk = expand(&root, b"noise-psk");
        let builder = Builder::new(NOISE.parse().ok()?)
            .prologue(&self.ctx)
            .ok()?
            .psk(0, &psk)
            .ok()?;
        if initiator {
            builder.build_initiator().ok()
        } else {
            builder.build_responder().ok()
        }
    }

    fn channel(&self, state: &HandshakeState, seed: &Secret, initiator: bool) -> Option<Channel> {
        if !state.is_handshake_finished() {
            return None;
        }
        let hash = state.get_handshake_hash();
        let root = Hkdf::from_prk(self.root.as_ref()).ok()?;
        let bind = expand(&root, &encode(&[b"bind", hash]));
        let genome = Hkdf::new(Some(bind.as_ref()), seed.as_ref());
        Some(Channel::new(
            &genome, &self.ctx, hash, initiator, self.end, self.pad, self.jitter,
        ))
    }

    fn valid_child(&self, n: usize) -> bool {
        if self.end {
            n == 0
        } else {
            (HELLO..=HELLO + PAD).contains(&n)
        }
    }

    pub fn initiate(&self, child: &[u8]) -> Option<(Exchange, Vec<u8>)> {
        if !self.valid_child(child.len()) {
            return None;
        }
        let mut state = self.noise(true)?;
        let mut slot = Secret::new(random());
        slot[..8].copy_from_slice(&now()?.to_be_bytes());
        let request = write(&mut state, &self.request_key, &slot, child, MAX_INIT)?;
        Some((
            Exchange {
                state,
                max_reply: request.len(),
            },
            request,
        ))
    }

    pub fn accept(&self, request: &[u8]) -> Option<(Exchange, Vec<u8>)> {
        let mut state = self.noise(false)?;
        let (slot, child) = read(&mut state, &self.request_key, request)?;
        let stamp = u64::from_be_bytes(slot[..8].try_into().ok()?);
        if now()?.abs_diff(stamp) > CLOCK_SKEW || !self.valid_child(child.len()) {
            return None;
        }
        Some((
            Exchange {
                state,
                max_reply: request.len(),
            },
            child,
        ))
    }

    pub fn answer(&self, mut exchange: Exchange, child: &[u8]) -> Option<(Channel, Vec<u8>)> {
        if !self.valid_child(child.len()) {
            return None;
        }
        let seed = Secret::new(random());
        let reply = write(
            &mut exchange.state,
            &self.reply_key,
            &seed,
            child,
            exchange.max_reply,
        )?;
        Some((self.channel(&exchange.state, &seed, false)?, reply))
    }

    pub fn finish(&self, exchange: &mut Exchange, reply: &[u8]) -> Option<(Channel, Vec<u8>)> {
        if reply.len() > exchange.max_reply {
            return None;
        }
        let (seed, child) = read(&mut exchange.state, &self.reply_key, reply)?;
        if !self.valid_child(child.len()) {
            return None;
        }
        Some((self.channel(&exchange.state, &seed, true)?, child))
    }
}

fn write(
    state: &mut HandshakeState,
    key: &Secret,
    slot: &Secret,
    child: &[u8],
    limit: usize,
) -> Option<Vec<u8>> {
    let room = limit.checked_sub(HELLO + child.len())?.min(PAD);
    let pad = random::<{ PAD + 1 }>();
    let len = (child.len() as u16).to_be_bytes();
    let mut tail = child.to_vec();
    tail.extend_from_slice(&pad[..pad[PAD] as usize % (room + 1)]);
    let body = Zeroizing::new(pack(key, b"in", [slot.as_ref(), &len, &tail]));
    let mut raw = [0; MAX_INIT];
    let n = state.write_message(&body, &mut raw).ok()?;
    Some(pack(
        key,
        b"out",
        [&raw[..32], &raw[32..n - 16], &raw[n - 16..n]],
    ))
}

fn read(state: &mut HandshakeState, key: &Secret, wire: &[u8]) -> Option<(Secret, Vec<u8>)> {
    let n = wire.len();
    if !(HELLO..=MAX_INIT).contains(&n) {
        return None;
    }
    let raw = unpack(key, b"out", &mut wire.to_vec(), [32, n - 48, 16])?.concat();
    let mut body = Zeroizing::new([0u8; MAX_INIT]);
    let size = state.read_message(&raw, body.as_mut()).ok()?;
    if size != n - 48 {
        return None;
    }
    let [slot, len, tail] = unpack(key, b"in", &mut body[..size], [32, 2, n - HELLO])?;
    let len = u16::from_be_bytes(len.try_into().ok()?) as usize;
    if tail.len().checked_sub(len)? > PAD {
        return None;
    }
    Some((Secret::new(slot.try_into().ok()?), tail[..len].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Kind, MAX_WIRE, MTU};

    #[test]
    fn nested_handshake_and_blind_relay_both_directions() {
        let a = Profile::new(b'A', b"test", &[1; 32]);
        let b = Profile::new(b'B', b"test", &[2; 32]);
        let e = Profile::new(b'E', b"test", &[3; 32]);
        let (mut ec, e1) = e.initiate(&[]).unwrap();
        let (mut ac, a1) = a.initiate(&e1).unwrap();
        assert!(b.accept(&a1).is_none());
        assert!(Profile::new(b'A', b"test", &[9; 32]).accept(&a1).is_none());
        let (ar, opaque) = a.accept(&a1).unwrap();
        assert_eq!(opaque, e1);
        let (mut br, b1) = b.initiate(&opaque).unwrap();
        let (bx, inner) = b.accept(&b1).unwrap();
        let (ex, _) = e.accept(&inner).unwrap();
        let (mut xe, e2) = e.answer(ex, &[]).unwrap();
        let (mut xb, b2) = b.answer(bx, &e2).unwrap();
        let (mut rb, opaque) = b.finish(&mut br, &b2).unwrap();
        let (mut ra, a2) = a.answer(ar, &opaque).unwrap();
        let (mut ca, reply) = a.finish(&mut ac, &a2).unwrap();
        let (mut ce, _) = e.finish(&mut ec, &reply).unwrap();
        assert!(a2.len() <= a1.len() && b2.len() <= b1.len());

        let data = vec![42; MTU];
        let end_packet = ce.seal(Kind::Ip, &data).unwrap();
        assert!(ra.open(&end_packet).is_none() && rb.open(&end_packet).is_none());
        let first = ca.seal(Kind::Relay, &end_packet).unwrap();
        let second = rb
            .seal(Kind::Relay, &ra.open(&first).unwrap().body)
            .unwrap();
        assert_ne!(first, second);
        assert!(first.len() <= MAX_WIRE && second.len() <= MAX_WIRE);
        let received = xb.open(&second).unwrap();
        assert_eq!(received.body, end_packet);
        assert_eq!(xe.open(&received.body).unwrap().body, data);
        let reply = xe.seal(Kind::Ip, &data).unwrap();
        let incoming = xb.seal(Kind::Relay, &reply).unwrap();
        let outgoing = ra
            .seal(Kind::Relay, &rb.open(&incoming).unwrap().body)
            .unwrap();
        assert_eq!(
            ce.open(&ca.open(&outgoing).unwrap().body).unwrap().body,
            data
        );
    }

    #[test]
    fn rejects_old_handshakes_and_untrusted_lengths() {
        let e = Profile::new(b'E', b"test", &[3; 32]);
        let mut state = e.noise(true).unwrap();
        let old = write(
            &mut state,
            &e.request_key,
            &Secret::new([0; 32]),
            &[],
            HELLO,
        )
        .unwrap();
        assert!(e.accept(&old).is_none());
        for n in [0, 1, 48, 81, 82, 164, MAX_INIT, MAX_INIT + 1] {
            assert!(e.accept(&vec![0x55; n]).is_none());
        }
    }
}
