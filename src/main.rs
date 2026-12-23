use std::env;
use std::error::Error;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::ExitCode;

use rdpi::{node, session, tcpnode, tun};

#[cfg(windows)]
const USAGE:&str="R-DPI 0.4.12 Windows ARM64 client. Use Connect.cmd or proto c - R_IP:PORT TUN CLIENT_IPV4 [--tcp] [--tls SNI]. Supply 81 binary key bytes on stdin.";
#[cfg(unix)]
const USAGE: &str = "\
R-DPI (Retarded-DPI) - Linux cascade VPN

proto init NEW_PRIVATE_DIRECTORY
proto r R_KEY LISTEN_IP:PORT X_IP:PORT
proto x X_KEY LISTEN_IP:PORT TUN CLIENT_IPV4 [--reliable]
proto c C_KEY R_IP:PORT TUN CLIENT_IPV4 [--reliable]

proto r|x|c ... --tcp   use the TCP transport instead of UDP

Common options:
  --pad BYTES     padding profile on relay legs: 0 (control), 32 (base), 64 (max)
  --jitter MS     random per-frame send delay 0..MS on relay legs (0 default)
  --dns IP:PORT   on c: DNS stub listen address (e.g. 127.0.0.53:53);
                  on x: upstream resolver the exit forwards to (e.g. 1.1.1.1:53)
  --policy FILE   on c: split tunneling policy (needs --dns, UDP mode)
  --geoip FILE    on c: plain-text country prefixes (CC CIDR lines) for the policy

TCP transport options:
  --tls SNI       wrap streams in a TLS 1.3 shape with this cover name
  --cover H:PORT  relay connections that never authenticate to this site";

fn parse_tcp_options(
    options: &[String],
    tcp: &mut bool,
    cfg: &mut tcpnode::TcpCfg,
    pad: &mut usize,
    jitter: &mut u64,
    dns: &mut Option<SocketAddr>,
    policy: &mut Option<std::path::PathBuf>,
    geo: &mut Option<std::path::PathBuf>,
) -> Result<(), Box<dyn Error>> {
    let mut i = 0;
    while i < options.len() {
        match options[i].as_str() {
            "--tcp" => *tcp = true,
            "--reliable" => {}
            "--pad" => {
                i += 1;
                let value: usize = options
                    .get(i)
                    .ok_or("--pad needs a byte count")?
                    .parse()
                    .map_err(|_| "--pad expects a number of bytes")?;
                if value > rdpi::wire::MAX_PAD {
                    return Err(format!("--pad accepts at most {} bytes", rdpi::wire::MAX_PAD).into());
                }
                *pad = value;
            }
            "--jitter" => {
                i += 1;
                let value: u64 = options
                    .get(i)
                    .ok_or("--jitter needs milliseconds")?
                    .parse()
                    .map_err(|_| "--jitter expects milliseconds")?;
                if value > 100 {
                    return Err("--jitter accepts at most 100 ms".into());
                }
                *jitter = value;
            }
            "--dns" => {
                i += 1;
                *dns = Some(address(options.get(i).ok_or("--dns needs IP:PORT")?, false)?);
            }
            "--policy" => {
                i += 1;
                *policy = Some(options.get(i).ok_or("--policy needs a file")?.into());
            }
            "--geoip" => {
                i += 1;
                *geo = Some(options.get(i).ok_or("--geoip needs a file")?.into());
            }
            "--tls" => {
                i += 1;
                cfg.tls = Some(
                    options
                        .get(i)
                        .ok_or("--tls needs a cover name")?
                        .clone(),
                );
                *tcp = true;
            }
            "--cover" => {
                i += 1;
                cfg.cover = Some(
                    options
                        .get(i)
                        .ok_or("--cover needs host:port")?
                        .clone(),
                );
                *tcp = true;
            }
            other if other.starts_with("--tls=") => {
                cfg.tls = Some(other.trim_start_matches("--tls=").into());
                *tcp = true;
            }
            other if other.starts_with("--cover=") => {
                cfg.cover = Some(other.trim_start_matches("--cover=").into());
                *tcp = true;
            }
            _ => return Err(USAGE.into()),
        }
        i += 1;
    }
    Ok(())
}

fn address(text: &str, listen: bool) -> Result<SocketAddr, Box<dyn Error>> {
    let addr: SocketAddr = text.parse()?;
    if addr.port() == 0 || addr.ip().is_multicast() || (!listen && addr.ip().is_unspecified()) {
        return Err("expected a unicast IP and a nonzero port".into());
    }
    Ok(addr)
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    #[cfg(windows)]
    if !matches!(args.first().map(String::as_str), Some("c"|"--version"|"--help"|"-h")) || args.iter().any(|a|matches!(a.as_str(),"--policy"|"--geoip")){return Err(USAGE.into());}
    match args.as_slice() {
        [cmd] if cmd == "--version" => println!("R-DPI {}", env!("CARGO_PKG_VERSION")),
        [cmd] if cmd == "--help" || cmd == "-h" => println!("{USAGE}"),
        [cmd, dir] if cmd == "init" => session::generate(dir)?,
        [role, file, bind, remote, options @ ..] if role == "r" => {
            let (mut tcp, mut cfg) = (false, tcpnode::TcpCfg::default());
            let mut pad = rdpi::wire::PAD;
            let mut jitter = 0;
            let mut dns = None;
            let mut unused_p = None;
            let mut unused_g = None;
            parse_tcp_options(options, &mut tcp, &mut cfg, &mut pad, &mut jitter, &mut dns, &mut unused_p, &mut unused_g)?;
            let listen = address(bind, true)?;
            let exit = address(remote, false)?;
            if listen == exit {
                return Err("the relay cannot point to its own listener".into());
            }
            let mut keys = session::load(b'r', file)?;
            keys.front.pad = pad;
            keys.back.pad = pad;
            keys.front.jitter = jitter;
            keys.back.jitter = jitter;
            if tcp {
                tcpnode::relay(listen, exit, keys, cfg)?;
            } else {
                node::relay(listen, exit, keys)?;
            }
        }
        [role, file, addr, dev, ip, options @ ..] if role == "x" || role == "c" => {
            let (mut reliable, mut tcp) = (false, false);
            let mut cfg = tcpnode::TcpCfg::default();
            for flag in options {
                match flag.as_str() {
                    "--reliable" => reliable = true,
                    "--tcp" => tcp = true,
                    _ => {}
                }
            }
            let mut pad = rdpi::wire::PAD;
            let mut jitter = 0;
            let mut dns = None;
            let mut policy = None;
            let mut geo = None;
            parse_tcp_options(options, &mut tcp, &mut cfg, &mut pad, &mut jitter, &mut dns, &mut policy, &mut geo)?;
            let peer = address(addr, role == "x")?;
            let client: Ipv4Addr = ip.parse()?;
            let mut keys = session::load(role.as_bytes()[0], file)?;
            keys.front.pad = pad;
            keys.back.pad = pad;
            keys.front.jitter = jitter;
            keys.back.jitter = jitter;
            if tcp && (reliable || dns.is_some() || policy.is_some() || geo.is_some()) {
                return Err("--reliable, --dns, --policy and --geoip require UDP".into());
            }
            let tun = tun::Tun::open(dev, client)?;
            let maximum = rdpi::wire::udp_mtu(pad, reliable);
            if !tcp && tun.mtu() > maximum {
                return Err(format!("set TUN MTU <= {maximum} for --pad {pad} (reliable={reliable})").into());
            }
            match (role.as_str(), tcp) {
                ("x", false) => node::exit(peer, tun, keys, reliable, dns)?,
                ("x", true) => tcpnode::exit(peer, tun, keys, cfg)?,
                ("c", false) => {
                    let split = match &policy {
                        Some(path) => Some(node::Split::load(
                            path,
                            geo.as_deref(),
                            dev,
                        )?),
                        None => None,
                    };
                    node::client(peer, tun, keys, reliable, dns, split)?;
                }
                ("c", true) => tcpnode::client(peer, tun, keys, cfg)?,
                _ => unreachable!(),
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("R-DPI: {error}");
            ExitCode::FAILURE
        }
    }
}
