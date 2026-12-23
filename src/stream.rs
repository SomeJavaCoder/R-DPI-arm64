use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::TcpStream;
#[cfg(windows)]
use crate::win::{AsRawFd,RawFd,self as libc};
#[cfg(unix)]
use std::os::fd::{AsRawFd, RawFd};

use crate::shape;
use crate::wire::MAX_WIRE;

// Pause the producer at this watermark. Always finish the current, bounded
// batch: the relay may add padding when it re-encodes each incoming frame.
const WATERMARK: usize = 64 * 1024;
const READ_BATCH: usize = 32 * 1024;

#[derive(Clone)]
pub enum Shape {
    Raw,
    // TLS 1.3 outer shape; server side answers the fake hello only after the
    // first client bytes arrive, like a real TLS server would.
    Tls { sni: String, server: bool },
    // Server-side autodetect: TLS records start 16 03, noise frames start
    // with a big-endian length whose first byte is 0x00. Decided once on the
    // first bytes, then behaves as the detected shape for the connection.
    Detect { sni: String },
}

pub struct Pipe {
    stream: TcpStream,
    input: VecDeque<u8>,
    output: VecDeque<u8>,
    raw: VecDeque<u8>,
    shape: Option<(String, bool)>,
    skip: usize,
    hello_pending: bool,
    tap: Option<Vec<u8>>,
    detect: Option<String>,
}

fn interrupted(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::Interrupted
}

impl Pipe {
    pub fn shaped(stream: TcpStream, shape: Shape) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        stream.set_nodelay(true)?;
        // Keepalive, or silently dropped connections (middlebox state expiry)
        // stay zombie-invisible for the whole retransmit timeout.
        let fd = stream.as_raw_fd();
        #[cfg(windows)]
        for (level,opt,value) in [(65535,8,1),(6,3,30),(6,17,10),(6,16,3)] { libc::option(fd,level,opt,value); }
        #[cfg(unix)] {
        // Per-connection opt-in. Never change host-wide TCP defaults.
        #[cfg(target_os = "linux")]
        if std::env::var("RDPI_TCP_CC").as_deref() == Ok("bbr") {
            let rc = unsafe {
                libc::setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_CONGESTION,
                    c"bbr".as_ptr().cast(), 4)
            };
            if rc != 0 {
                eprintln!("BBR unavailable, keeping system TCP default: {}", io::Error::last_os_error());
            }
        }
        for (opt, val) in [
            // Let poll signal backpressure before the kernel queues megabytes.
            (libc::TCP_NOTSENT_LOWAT, 32 * 1024i32),
            (libc::TCP_KEEPIDLE, 30i32),
            (libc::TCP_KEEPINTVL, 10),
            (libc::TCP_KEEPCNT, 3),
        ] {
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    opt,
                    &val as *const i32 as _,
                    std::mem::size_of::<i32>() as _,
                )
            };
        }
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_KEEPALIVE,
                &1i32 as *const i32 as _,
                std::mem::size_of::<i32>() as _,
            )
        };
        }
        let mut pipe = Self {
            stream,
            input: VecDeque::new(),
            output: VecDeque::new(),
            raw: VecDeque::new(),
            shape: None,
            skip: 0,
            hello_pending: false,
            tap: None,
            detect: None,
        };
        if let Shape::Detect { sni } = shape.clone() {
            pipe.detect = Some(sni);
        }
        if let Shape::Tls { sni, server } = shape {
            if server {
                pipe.skip = shape::CLIENT_HELLO_LEN;
                pipe.hello_pending = true;
            } else {
                pipe.skip = shape::SERVER_HELLO_LEN;
                let hello = shape::client_hello(&sni);
                pipe.output.extend(hello);
            }
            pipe.shape = Some((sni, server));
        }
        Ok(pipe)
    }

    pub fn fd(&self) -> RawFd {
        self.stream.as_raw_fd()
    }

    // Exact wire bytes received so far, capped; the probe relay replays them
    // to the cover site so the splice starts mid-conversation correctly.
    pub fn enable_tap(&mut self) {
        self.tap = Some(Vec::new());
    }

    pub fn take_tap(&mut self) -> Vec<u8> {
        self.tap.take().unwrap_or_default()
    }

    pub fn into_stream(self) -> TcpStream {
        self.stream
    }

    pub fn writable(&self) -> bool {
        !self.output.is_empty()
    }

    pub fn can_queue(&self) -> bool {
        self.output.len() < WATERMARK
    }

    pub fn queue(&mut self, frame: &[u8]) {
        let len = frame.len() as u16;
        if self.shape.is_some() {
            let payload_len = len + 2;
            self.output.extend([0x17, 0x03, 0x03]);
            self.output.extend(payload_len.to_be_bytes());
        }
        self.output.extend(len.to_be_bytes());
        self.output.extend(frame.iter().copied());
    }

    pub fn flush(&mut self) -> io::Result<()> {
        while !self.output.is_empty() {
            let contiguous = self.output.as_slices().0;
            match self.stream.write(contiguous) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "pipe closed")),
                Ok(n) => { drop(self.output.drain(..n)); }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) if interrupted(&e) => continue,
                Err(e) => return Err(e),
            };
        }
        Ok(())
    }

    // Reads one bounded batch and appends complete frames to `out`.
    // A clean close or any socket error is fatal to the circuit.
    pub fn receive(&mut self, out: &mut Vec<Vec<u8>>) -> io::Result<()> {
        let mut buf = [0u8; READ_BATCH];
        let mut got = 0usize;
        loop {
            match self.stream.read(&mut buf[got..]) {
                Ok(0) if got != 0 => break,
                Ok(0) => {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "pipe closed"));
                }
                Ok(n) => {
                    if let Some(tap) = &mut self.tap {
                        if tap.len() < 16384 {
                            tap.extend(&buf[got..got + n]);
                            tap.truncate(16384);
                        }
                    }
                    if self.shape.is_some() || self.detect.is_some() {
                        self.raw.extend(&buf[got..got + n]);
                    } else {
                        self.input.extend(&buf[got..got + n]);
                    }
                    got += n;
                    if got == READ_BATCH {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if interrupted(&e) => continue,
                Err(e) => return Err(e),
            }
        }
        if self.detect.is_some() && self.raw.len() >= 2 {
            let sni = self.detect.take().unwrap();
            if self.raw[0] == 0x16 && self.raw[1] == 0x03 {
                self.shape = Some((sni, true));
                self.skip = shape::CLIENT_HELLO_LEN;
                self.hello_pending = true;
            } else {
                self.input.append(&mut self.raw);
            }
        }
        if self.shape.is_some() {
            // a real TLS server answers only after the client speaks first
            if self.hello_pending && got > 0 {
                self.hello_pending = false;
                let hello = shape::server_hello();
                let mut merged: VecDeque<u8> = hello.into_iter().collect();
                merged.append(&mut self.output);
                self.output = merged;
            }
            self.deframe()?;
        }
        loop {
            if self.input.len() < 2 {
                break;
            }
            let len = u16::from_be_bytes([self.input[0], self.input[1]]) as usize;
            if len > MAX_WIRE + 64 {
                return Err(io::Error::other("oversized frame in stream"));
            }
            if self.input.len() < 2 + len {
                break;
            }
            drop(self.input.drain(..2));
            let frame: Vec<u8> = self.input.drain(..len).collect();
            out.push(frame);
        }
        Ok(())
    }

    // Moves raw wire bytes through the fake-hello skip and the TLS record
    // layer into the frame buffer.
    fn deframe(&mut self) -> io::Result<()> {
        if self.skip > 0 {
            let n = self.skip.min(self.raw.len());
            drop(self.raw.drain(..n));
            self.skip -= n;
            if self.skip > 0 {
                return Ok(());
            }
        }
        loop {
            if self.raw.len() < 5 {
                return Ok(());
            }
            let header = std::array::from_fn(|i| self.raw[i]);
            let len = shape::valid_record_header(&header)?;
            if self.raw.len() < 5 + len {
                return Ok(());
            }
            drop(self.raw.drain(..5));
            self.input.extend(self.raw.drain(..len));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn pair(shape_c: Shape, shape_s: Shape) -> (Pipe, Pipe) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        (
            Pipe::shaped(client, shape_c).unwrap(),
            Pipe::shaped(server, shape_s).unwrap(),
        )
    }

    fn pump(a: &mut Pipe, b: &mut Pipe) -> Vec<Vec<u8>> {
        a.flush().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut out = Vec::new();
        b.receive(&mut out).unwrap();
        out
    }

    #[test]
    fn blocked_writer_preserves_the_last_batch_and_resumes() {
        let (mut a, mut b) = pair(Shape::Raw, Shape::Raw);
        let mut frames = Vec::new();
        while a.can_queue() {
            frames.push(vec![frames.len() as u8; MAX_WIRE]);
            a.queue(frames.last().unwrap());
        }
        // These frames were already read before crossing the watermark.
        for _ in 0..160 {
            frames.push(vec![frames.len() as u8; MAX_WIRE]);
            a.queue(frames.last().unwrap());
        }
        assert!(!a.can_queue());
        let mut got = Vec::new();
        for _ in 0..100 {
            a.flush().unwrap();
            b.receive(&mut got).unwrap();
            if got.len() == frames.len() { break; }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(a.can_queue());
        assert_eq!(got, frames);
    }

    #[test]
    fn shaped_roundtrip() {
        let (mut c, mut s) = pair(
            Shape::Tls { sni: "www.microsoft.com".into(), server: false },
            Shape::Tls { sni: "www.microsoft.com".into(), server: true },
        );
        c.queue(b"hello-frame");
        let got = pump(&mut c, &mut s);
        assert_eq!(got, vec![b"hello-frame".to_vec()]);

        s.queue(b"reply-frame");
        let got = pump(&mut s, &mut c);
        assert_eq!(got, vec![b"reply-frame".to_vec()]);
    }

    #[test]
    fn detect_accepts_tls_client() {
        let (mut c, mut s) = pair(
            Shape::Tls { sni: "example.com".into(), server: false },
            Shape::Detect { sni: "example.com".into() },
        );
        c.queue(b"shaped-frame");
        let got = pump(&mut c, &mut s);
        assert_eq!(got, vec![b"shaped-frame".to_vec()]);
        s.queue(b"shaped-reply");
        let got = pump(&mut s, &mut c);
        assert_eq!(got, vec![b"shaped-reply".to_vec()]);
    }

    #[test]
    fn detect_accepts_raw_client() {
        let (mut c, mut s) = pair(Shape::Raw, Shape::Detect { sni: "example.com".into() });
        c.queue(b"raw-frame");
        let got = pump(&mut c, &mut s);
        assert_eq!(got, vec![b"raw-frame".to_vec()]);
        s.queue(b"raw-reply");
        let got = pump(&mut s, &mut c);
        assert_eq!(got, vec![b"raw-reply".to_vec()]);
    }

    #[test]
    fn shaped_stream_looks_like_tls() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let mut c = Pipe::shaped(
            client,
            Shape::Tls { sni: "example.com".into(), server: false },
        )
        .unwrap();
        c.queue(b"x");
        c.flush().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        server.set_nonblocking(false).unwrap();
        let mut buf = [0u8; 9];
        use std::io::Read;
        server.read_exact(&mut buf).unwrap();
        assert_eq!(buf[0], 0x16); // handshake record first
        assert_eq!(&buf[1..3], &[0x03, 0x01]);
    }
}
