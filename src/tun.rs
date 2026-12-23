#[cfg(target_os = "linux")]
use std::ffi::CString;
#[cfg(unix)]
use std::fs::File;
#[cfg(target_os = "linux")]
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(windows)]
use crate::win::{AsRawFd,RawFd,Adapter as File};
#[cfg(unix)]
use std::os::fd::{AsRawFd, RawFd};
#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt;

use crate::wire::MTU;

use std::sync::atomic::{AtomicU64, Ordering};

// Byte-level accounting at the tun fd itself: Android seals /proc/net from
// apps and netd does not track live traffic on tun interfaces, so the only
// honest speedometer left is the one at the source. TUN_FD_READ is upload
// (kernel handed packets into the tunnel), TUN_FD_WRITTEN is download
// (packets injected back towards the user).
pub static TUN_FD_READ: AtomicU64 = AtomicU64::new(0);
pub static TUN_FD_WRITTEN: AtomicU64 = AtomicU64::new(0);

pub struct Tun {
    file: File,
    pub(crate) mtu: usize,
    client: Ipv4Addr,
    client6: Ipv6Addr,
}

// The tunnel IPv6 derives from the client IPv4, so both endpoints compute the
// same address without new configuration: fd77:9::<v4 as two hex groups>.
pub fn tunnel_v6(client: Ipv4Addr) -> Ipv6Addr {
    let bits = u32::from(client);
    Ipv6Addr::new(0xfd77, 0x0009, 0, 0, 0, 0, (bits >> 16) as u16, bits as u16)
}

impl Tun {
    #[cfg(windows)]
    pub fn open(name:&str,client:Ipv4Addr)->io::Result<Self>{
        if !client.is_private() || name.is_empty() || name.len()>32 || !name.bytes().all(|b|b.is_ascii_alphanumeric() || b==b'-'){return Err(io::Error::other("invalid adapter or client"));}
        Self::attached(File::create(name)?,client)
    }
    pub fn attached(file: File, client: Ipv4Addr) -> io::Result<Self> {
        if !client.is_private() {
            return Err(io::Error::other("expected a private client IPv4"));
        }
        Ok(Self {
            file,
            mtu: 1280, // Android VpnService
            client,
            client6: tunnel_v6(client),
        })
    }

    #[cfg(target_os = "linux")]
    pub fn open(name: &str, client: Ipv4Addr) -> io::Result<Self> {
        if !client.is_private()
            || name.is_empty()
            || name.len() >= libc::IFNAMSIZ
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        {
            return Err(io::Error::other(
                "expected an interface name and a private client IPv4",
            ));
        }
        let c_name = CString::new(name)?;
        // Attach only to a preconfigured device. Never create routes or change forwarding.
        if unsafe { libc::if_nametoindex(c_name.as_ptr()) } == 0 {
            return Err(io::Error::other(
                "TUN does not exist; create it before starting proto",
            ));
        }
        let mtu = fs::read_to_string(format!("/sys/class/net/{name}/mtu"))?;
        if !matches!(mtu.trim().parse::<usize>(), Ok(576..=MTU)) {
            return Err(io::Error::other(format!("set the TUN MTU to 576..={MTU}")));
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/net/tun")?;
        // Linux expects a zero-padded struct ifreq with IFF_NO_PI for raw IP packets.
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        for (dest, byte) in req.ifr_name.iter_mut().zip(name.bytes()) {
            *dest = byte as libc::c_char;
        }
        req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
        if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF as _, &mut req) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut tun = Self::attached(file, client)?;
        tun.mtu = mtu.trim().parse().map_err(io::Error::other)?;
        Ok(tun)
    }

    pub fn mtu(&self) -> usize {
        self.mtu
    }

    pub fn fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }

    pub fn read(&self, from_client: bool) -> io::Result<Option<Vec<u8>>> {
        let mut packet = [0u8; MTU + 1];
        let n = match (&self.file).read(&mut packet) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(e) => return Err(e),
        };
        TUN_FD_READ.fetch_add(n as u64, Ordering::Relaxed);
        if allowed(&packet[..n], self.client, self.client6, from_client) {
            Ok(Some(packet[..n].to_vec()))
        } else {
            Ok(None)
        }
    }

    pub fn deliver(&self, packet: &[u8], from_client: bool) -> io::Result<bool> {
        if !allowed(packet, self.client, self.client6, from_client) {
            return Ok(false);
        }
        match (&self.file).write(packet) {
            Ok(n) => {
                TUN_FD_WRITTEN.fetch_add(n as u64, Ordering::Relaxed);
                Ok(n == packet.len())
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(e) => Err(e),
        }
    }
}

// Update the advertised receive MSS on SYN and SYN-ACK before either
// endpoint commits to a segment size. Preserve the existing checksum delta,
// including when a NOP places the MSS option at an odd byte offset.
pub(crate) fn clamp_mss(ip: &mut [u8], mtu: usize) {
    let (mut next, mut off) = match ip.first().map(|b| b >> 4) {
        Some(4) if ip.len() >= 20 && ip[0] == 0x45 => (ip[9], 20),
        Some(6) if ip.len() >= 40 => (ip[6], 40),
        _ => return,
    };
    while matches!(next, 0 | 43 | 60) && ip[0] >> 4 == 6 {
        if off + 2 > ip.len() { return; }
        next = ip[off];
        off += 8 * (1 + ip[off + 1] as usize);
    }
    if next != 6 || off + 20 > ip.len() || ip[off + 13] & 2 == 0 { return; }
    let tcp = &mut ip[off..];
    let end = usize::from(tcp[12] >> 4) * 4;
    if end > tcp.len() || mtu <= off + 20 { return; }
    let max = (mtu - off - 20) as u16;
    let mut i = 20;
    while i < end {
        match tcp[i] {
            0 => return,
            1 => { i += 1; continue; }
            _ => {}
        }
        if i + 2 > end { return; }
        let len = tcp[i + 1] as usize;
        if len < 2 || i + len > end { return; }
        if tcp[i] == 2 && len == 4 {
            let old = u16::from_be_bytes([tcp[i + 2], tcp[i + 3]]);
            if old > max {
                let align = |v: u16| if i % 2 == 0 { v } else { v.swap_bytes() };
                let check = u16::from_be_bytes([tcp[16], tcp[17]]);
                let mut sum = u32::from(!check) + u32::from(!align(old)) + u32::from(align(max));
                while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16); }
                tcp[16..18].copy_from_slice(&(!(sum as u16)).to_be_bytes());
                tcp[i + 2..i + 4].copy_from_slice(&max.to_be_bytes());
            }
            return;
        }
        i += len;
    }
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in data.chunks(2) {
        sum += u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

// A locally forged RFC 1191 Fragmentation Needed quoting the dropped packet.
// The source is the packet's own destination: the ICMP then passes the same
// ingress validation as any other packet arriving from the tunnel, and inner
// TCP only validates the quoted header anyway.
pub fn fragmentation_needed(dropped: &[u8], mtu: usize) -> Option<Vec<u8>> {
    if !dropped.is_empty() && dropped[0] >> 4 == 6 {
        return fragmentation_needed6(dropped, mtu);
    }
    if dropped.len() < 28 || dropped[0] != 0x45 || !(576..=MTU).contains(&mtu) {
        return None;
    }
    let quote = &dropped[..28];
    let total = 20 + 8 + quote.len();
    let mut out = vec![0u8; total];
    out[0] = 0x45;
    out[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    out[8] = 64;
    out[9] = 1;
    out[12..16].copy_from_slice(&dropped[16..20]);
    out[16..20].copy_from_slice(&dropped[12..16]);
    let ip_sum = checksum(&out[..20]);
    out[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    out[20] = 3;
    out[21] = 4;
    out[26..28].copy_from_slice(&(mtu as u16).to_be_bytes());
    out[28..].copy_from_slice(quote);
    let icmp_sum = checksum(&out[20..]);
    out[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
    Some(out)
}

fn checksum_parts(a: &[u8], b: &[u8]) -> u16 {
    let mut sum = 0u32;
    for data in [a, b] {
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
            i += 2;
        }
        if i < data.len() {
            sum += (data[i] as u32) << 8;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

// RFC 4443 Packet Too Big. The checksum covers the IPv6 pseudo-header, which
// is why the ICMPv6 checksum cannot be computed over the message alone.
fn fragmentation_needed6(dropped: &[u8], mtu: usize) -> Option<Vec<u8>> {
    if dropped.len() < 48 || dropped[0] >> 4 != 6 || !(576..=MTU).contains(&mtu) {
        return None;
    }
    let quote_len = dropped.len().min(1280 - 40 - 8);
    let mut out = vec![0u8; 40 + 8 + quote_len];
    out[0] = 0x60;
    out[4..6].copy_from_slice(&((8 + quote_len) as u16).to_be_bytes());
    out[6] = 58;
    out[7] = 64;
    out[8..24].copy_from_slice(&dropped[24..40]);
    out[24..40].copy_from_slice(&dropped[8..24]);
    out[40] = 2;
    out[44..48].copy_from_slice(&(mtu as u32).to_be_bytes());
    out[48..].copy_from_slice(&dropped[..quote_len]);
    let mut pseudo = Vec::with_capacity(40);
    pseudo.extend_from_slice(&out[8..40]);
    pseudo.extend_from_slice(&((8 + quote_len) as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 58]);
    let sum = checksum_parts(&pseudo, &out[40..]);
    out[42..44].copy_from_slice(&sum.to_be_bytes());
    Some(out)
}

fn chain_has_no_fragment(packet: &[u8]) -> bool {
    let mut next = packet[6];
    let mut offset = 40usize;
    loop {
        match next {
            0 | 43 | 60 => {
                if offset + 2 > packet.len() {
                    return false;
                }
                let len = (packet[offset + 1] as usize + 1) * 8;
                if offset + len > packet.len() {
                    return false;
                }
                next = packet[offset];
                offset += len;
            }
            44 => return false,
            _ => return true,
        }
    }
}

fn public6(addr: Ipv6Addr) -> bool {
    let seg = addr.segments();
    addr != Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0)
        && addr != Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)
        && seg[0] & 0xff00 != 0xff00 // not multicast
        && seg[0] & 0xffc0 != 0xfe80 // not link-local
        && seg[0] & 0xfe00 != 0xfc00 // not ULA, reserved for tunnel internals
        && !(seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0xffff)
}

fn allowed(packet: &[u8], client: Ipv4Addr, client6: Ipv6Addr, from_client: bool) -> bool {
    if !packet.is_empty() && packet[0] >> 4 == 6 {
        if !(40..=MTU).contains(&packet.len())
            || usize::from(u16::from_be_bytes([packet[4], packet[5]])) + 40 != packet.len()
        {
            return false;
        }
        let src = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap());
        let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap());
        let (inside, outside) = if from_client { (src, dst) } else { (dst, src) };
        return inside == client6 && public6(outside) && chain_has_no_fragment(packet);
    }
    if !(20..=MTU).contains(&packet.len())
        || packet[0] != 0x45
        || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
        || u16::from_be_bytes([packet[6], packet[7]]) & !0x4000 != 0
    {
        return false;
    }
    let ip = |offset| {
        Ipv4Addr::new(
            packet[offset],
            packet[offset + 1],
            packet[offset + 2],
            packet[offset + 3],
        )
    };
    let (inside, outside) = if from_client {
        (ip(12), ip(16))
    } else {
        (ip(16), ip(12))
    };
    // The tunnel inside address of X is the one private destination that is
    // valid by design: the protocol puts its DNS/TCP service there.
    let service = outside.octets() == crate::dns::X_INSIDE;
    inside == client
        && (service
            || (!outside.is_private()
                && !outside.is_loopback()
                && !outside.is_link_local()
                && !matches!(
                    outside.octets(),
                    [0, ..] | [100, 64..=127, ..] | [224..=255, ..]
                )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamps_both_syn_directions_and_preserves_checksum() {
        for (off, proto, flags, pos) in [(20, 9, 2, 20), (40, 6, 18, 21)] {
            let mut ip = vec![0u8; off + 28];
            ip[0] = if off == 20 { 0x45 } else { 0x60 };
            ip[proto] = 6;
            ip[off + 12] = 7 << 4;
            ip[off + 13] = flags;
            ip[off + 20] = 1;
            ip[off + pos..off + pos + 4].copy_from_slice(&[2, 4, 5, 180]);
            let sum = super::checksum(&ip[off..]);
            super::clamp_mss(&mut ip, 1236);
            assert_eq!(super::checksum(&ip[off..]), sum);
            assert_eq!(&ip[off + pos + 2..off + pos + 4], &((1236 - off - 20) as u16).to_be_bytes());
            let clamped = ip.clone();
            super::clamp_mss(&mut ip, 1358);
            assert_eq!(ip, clamped);
            ip[off + 13] = 16;
            let ack = ip.clone();
            super::clamp_mss(&mut ip, 900);
            assert_eq!(ip, ack);
        }
    }

    #[test]
    fn fragmentation_needed_is_valid_and_passes_ingress_validation() {
        let client = Ipv4Addr::new(10, 77, 0, 2);
        // A dropped client packet: TCP to a public host, full tunnel size.
        let mut inner = vec![0u8; 1358];
        inner[0] = 0x45;
        inner[2..4].copy_from_slice(&1358u16.to_be_bytes());
        inner[9] = 6;
        inner[12..16].copy_from_slice(&client.octets());
        inner[16..20].copy_from_slice(&[198, 51, 100, 2]);
        let ptb = fragmentation_needed(&inner, 1300).unwrap();
        // Structure: IPv4 + ICMP type 3 code 4 + mtu + quote of header and 8 bytes.
        assert_eq!(ptb.len(), 20 + 8 + 28);
        assert_eq!(ptb[9], 1);
        assert_eq!(ptb[20], 3);
        assert_eq!(ptb[21], 4);
        assert_eq!(u16::from_be_bytes([ptb[26], ptb[27]]), 1300);
        assert_eq!(&ptb[28..], &inner[..28]);
        // Both checksums verify: summing a valid checksummed block yields zero.
        assert_eq!(checksum(&ptb[..20]), 0);
        assert_eq!(checksum(&ptb[20..]), 0);
        // Arriving from the tunnel it must pass the same validation as traffic.
        assert!(allowed(&ptb, client, tunnel_v6(client), false));
        // Rejects undersized input and out-of-range MTU.
        assert!(fragmentation_needed(&inner[..20], 1300).is_none());
        assert!(fragmentation_needed(&inner, 100).is_none());
    }

    #[test]
    fn refuses_spoofed_sources_internal_destinations_and_fragments() {
        let client = Ipv4Addr::new(10, 77, 0, 2);
        let mut p = [0; 20];
        p[0] = 0x45;
        p[3] = 20;
        p[12..16].copy_from_slice(&client.octets());
        p[16..20].copy_from_slice(&[198, 51, 100, 2]);
        let client6 = tunnel_v6(client);
        assert!(allowed(&p, client, client6, true));
        assert!(!allowed(&p, client, client6, false));
        p[6] = 0x20;
        assert!(!allowed(&p, client, client6, true));
        p[6] = 0;
        p[15] = 3;
        assert!(!allowed(&p, client, client6, true));
        p[15] = 2;
        p[16..20].copy_from_slice(&[169, 254, 169, 254]);
        assert!(!allowed(&p, client, client6, true));
    }

    fn v6packet(client: Ipv6Addr, outside: Ipv6Addr, payload: usize) -> Vec<u8> {
        let mut p = vec![0u8; 40 + payload];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(payload as u16).to_be_bytes());
        p[6] = 6;
        p[7] = 64;
        p[8..24].copy_from_slice(&client.octets());
        p[24..40].copy_from_slice(&outside.octets());
        p
    }

    #[test]
    fn ipv6_validation_accepts_public_and_refuses_internal_multicast_fragments() {
        let client4 = Ipv4Addr::new(10, 77, 0, 2);
        let client6 = tunnel_v6(client4);
        let outside: Ipv6Addr = "2001:db8:1::2".parse().unwrap();
        // 10.77.0.2 -> fd77:9::a4d:2
        assert_eq!(client6, "fd77:9::a4d:2".parse::<Ipv6Addr>().unwrap());
        let p = v6packet(client6, outside, 20);
        assert!(allowed(&p, client4, client6, true));
        assert!(!allowed(&p, client4, client6, false));
        // ULA outside is refused: it belongs to tunnel internals.
        let bad = v6packet(client6, "fd12::1".parse().unwrap(), 20);
        assert!(!allowed(&bad, client4, client6, true));
        // Multicast, link-local and v4-mapped outside are refused.
        for bad in ["ff02::1", "fe80::1", "::ffff:8.8.8.8"] {
            let p = v6packet(client6, bad.parse().unwrap(), 20);
            assert!(!allowed(&p, client4, client6, true), "{bad}");
        }
        // Length mismatch is refused.
        let mut broken = v6packet(client6, outside, 20);
        broken[5] = 21;
        assert!(!allowed(&broken, client4, client6, true));
        // A fragment header anywhere in the chain is refused.
        let mut frag = v6packet(client6, outside, 28);
        frag[6] = 0; // hop-by-hop first
        frag[40] = 44; // then fragment
        frag[41] = 2; // (2+1)*8 = 24 bytes of hop-by-hop options
        assert!(!allowed(&frag, client4, client6, true));
        // Extension chain without fragments passes the chain check.
        let mut clean = v6packet(client6, outside, 28);
        clean[6] = 0;
        clean[40] = 6; // hop-by-hop then straight to TCP
        clean[41] = 2;
        assert!(chain_has_no_fragment(&clean));
    }

    #[test]
    fn fragmentation_needed6_is_valid_and_passes_ingress_validation() {
        let client4 = Ipv4Addr::new(10, 77, 0, 2);
        let client6 = tunnel_v6(client4);
        let outside: Ipv6Addr = "2001:db8:1::2".parse().unwrap();
        let inner = v6packet(client6, outside, 1280);
        let ptb = fragmentation_needed(&inner, 1300).unwrap();
        assert_eq!(ptb[0] >> 4, 6);
        assert_eq!(ptb[6], 58);
        assert_eq!(ptb[40], 2);
        assert_eq!(u32::from_be_bytes([ptb[44], ptb[45], ptb[46], ptb[47]]), 1300);
        // ICMPv6 checksum verifies against the pseudo-header.
        let len = u32::from(u16::from_be_bytes([ptb[4], ptb[5]]));
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&ptb[8..40]);
        pseudo.extend_from_slice(&len.to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 58]);
        assert_eq!(checksum_parts(&pseudo, &ptb[40..]), 0);
        // Passes the same ingress validation as reverse traffic.
        assert!(allowed(&ptb, client4, client6, false));
    }
}
