use std::{io,os::windows::io::AsRawSocket,time::Duration,ptr};
pub type RawFd=isize;
pub trait AsRawFd { fn as_raw_fd(&self)->RawFd; }
impl<T:AsRawSocket> AsRawFd for T { fn as_raw_fd(&self)->RawFd {self.as_raw_socket() as isize} }
#[repr(C)]
#[derive(Clone,Copy,Default)]
pub struct pollfd {pub fd:isize,pub events:i16,pub revents:i16}
pub const POLLIN:i16=256;
pub const POLLOUT:i16=16;
pub const POLLERR:i16=1;
pub const POLLHUP:i16=2;
pub const POLLNVAL:i16=4;
pub const ENOBUFS:i32=10055;
pub const EMSGSIZE:i32=10040;
#[link(name="ws2_32")]
unsafe extern "system"{
 fn WSAPoll(fds:*mut pollfd,n:u32,timeout:i32)->i32;
 fn WSAGetLastError()->i32;
 fn setsockopt(fd:isize,level:i32,key:i32,value:*const i32,len:i32)->i32;
}
pub fn option(fd:isize,level:i32,key:i32,v:i32){unsafe{setsockopt(fd,level,key,&v,4);}}
const TUN:isize=-2;
pub static STOP:std::sync::atomic::AtomicBool=std::sync::atomic::AtomicBool::new(false);
thread_local!{static DRAIN:std::cell::Cell<bool>=const {std::cell::Cell::new(false)};}
// WSAPoll only accepts Winsock sockets. Drain the nonblocking driver ring
// after each socket wakeup and at least once per short polling interval.
pub fn wait(fds:&mut [pollfd],delay:Duration)->io::Result<i32>{
 if STOP.load(std::sync::atomic::Ordering::Acquire){return Err(io::Error::other("client stopped"));}
 let mut sockets=[pollfd::default();8];
 let mut count=0;
 let mut ms=delay.as_millis().min(i32::MAX as u128) as i32;
 for fd in fds.iter_mut(){
  fd.revents=0;
  if fd.fd==TUN {ms=if DRAIN.replace(false){0}else{ms.min(4)};}
  if fd.fd>=0 && fd.events!=0 {sockets[count]=*fd; count+=1;}
 }
 if count==0 {std::thread::sleep(Duration::from_millis(ms as u64));}
 else if unsafe{WSAPoll(sockets.as_mut_ptr(),count as u32,ms)}<0{return Err(io::Error::from_raw_os_error(unsafe{WSAGetLastError()}));}
 let mut i=0;
 for fd in fds.iter_mut(){
  if fd.fd==TUN {fd.revents=fd.events&POLLIN;}
  if fd.fd>=0 && fd.events!=0 {fd.revents=sockets[i].revents;i+=1;}
 }
 Ok(fds.iter().filter(|fd|fd.revents!=0).count() as i32)
}

type Handle=usize;
#[link(name="wintun",kind="raw-dylib")]
unsafe extern "system" {
 fn WintunCreateAdapter(name:*const u16,kind:*const u16,guid:*const u8)->Handle;
 fn WintunCloseAdapter(adapter:Handle);
 fn WintunStartSession(adapter:Handle,size:u32)->Handle;
 fn WintunEndSession(session:Handle);
 fn WintunReceivePacket(session:Handle,n:*mut u32)->*mut u8;
 fn WintunReleaseReceivePacket(session:Handle,p:*mut u8);
 fn WintunAllocateSendPacket(session:Handle,n:u32)->*mut u8;
 fn WintunSendPacket(session:Handle,p:*mut u8);
}
pub struct Adapter{#[cfg(test)] mock:Option<std::net::UdpSocket>,adapter:Handle,session:Handle}
impl Adapter {
 pub fn create(name:&str)->io::Result<Self>{
  let wide=|s:&str|s.encode_utf16().chain([0]).collect::<Vec<_>>();
  unsafe{
   let adapter=WintunCreateAdapter(wide(name).as_ptr(),wide("R-DPI").as_ptr(),ptr::null());
   if adapter==0{return Err(io::Error::last_os_error());}
   let session=WintunStartSession(adapter,4194304);
   if session==0{let e=io::Error::last_os_error();WintunCloseAdapter(adapter);return Err(e);}
   Ok(Self{#[cfg(test)] mock:None,adapter,session})
  }
 }
}
impl Drop for Adapter{fn drop(&mut self){#[cfg(test)] if self.mock.is_some(){return;} unsafe{WintunEndSession(self.session);WintunCloseAdapter(self.adapter);}}}
impl AsRawFd for Adapter{fn as_raw_fd(&self)->RawFd{#[cfg(test)] if let Some(s)=&self.mock{return s.as_raw_fd();} TUN}}
impl io::Read for &Adapter{
 fn read(&mut self,b:&mut [u8])->io::Result<usize>{unsafe{
  #[cfg(test)] if let Some(s)=&self.mock{return s.recv(b);}
  let mut n=0;let p=WintunReceivePacket(self.session,&mut n);
  if p.is_null(){let e=io::Error::last_os_error();return Err(if e.raw_os_error()==Some(259){io::ErrorKind::WouldBlock.into()}else{e});}
  DRAIN.set(true);
  let size=n as usize;
  if size<=b.len(){ptr::copy_nonoverlapping(p,b.as_mut_ptr(),size);}
  WintunReleaseReceivePacket(self.session,p);
  Ok(if size<=b.len(){size}else{0})
 }}
}
impl io::Write for &Adapter{
 fn write(&mut self,b:&[u8])->io::Result<usize>{unsafe{
  #[cfg(test)] if let Some(s)=&self.mock{return s.send(b);}
  if b.is_empty() || b.len()>65535{return Err(io::ErrorKind::InvalidInput.into());}
  let p=WintunAllocateSendPacket(self.session,b.len() as u32);
  if p.is_null(){let e=io::Error::last_os_error();return Err(if e.raw_os_error()==Some(111){io::ErrorKind::WouldBlock.into()}else{e});}
  ptr::copy_nonoverlapping(b.as_ptr(),p,b.len());WintunSendPacket(self.session,p);Ok(b.len())
 }}
 fn flush(&mut self)->io::Result<()>{Ok(())}
}
#[test]
fn poll_local(){
 let s=std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
 let mut f=[-1,s.as_raw_fd(),TUN].map(|fd|pollfd{fd,events:POLLIN,revents:0});
 assert_eq!(wait(&mut f,Duration::ZERO).unwrap(),1);
 s.send_to(b"x",s.local_addr().unwrap()).unwrap();
 assert_eq!(wait(&mut f,Duration::from_secs(1)).unwrap(),2);
 assert_eq!(f[1].revents,POLLIN);
}

#[cfg(test)]
fn loopback(mode:&str){
 use std::{net::{UdpSocket,TcpListener},thread};
 use crate::{session,node,tcpnode as t,tun::Tun};
 let udp=||UdpSocket::bind("127.0.0.1:0").unwrap();
 let pair=||{
  let (s,p)=(udp(),udp());
  s.connect(p.local_addr().unwrap()).unwrap();p.connect(s.local_addr().unwrap()).unwrap();
  s.set_nonblocking(true).unwrap();p.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
  (Tun::attached(Adapter{adapter:0,session:0,mock:Some(s)},"10.9.0.2".parse().unwrap()).unwrap(),p)
 };
 let key=|role,a,b|{let mut d=[1;81];d[0]=role;d[17..49].fill(a);d[49..].fill(b);session::decode(role,&d).unwrap()};
 let (c,r,x)=(key(b'c',2,4),key(b'r',2,3),key(b'x',3,4));
 let (ct,cp)=pair();let (xt,xp)=pair();
 let tcp=mode!="udp";
 let addr=||if tcp{TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()}else{udp().local_addr().unwrap()};
 let (ra,xa)=(addr(),addr());
 let tls=mode=="tls";
 let cfg=move ||t::TcpCfg{tls:tls.then(||"example.org".to_owned()),cover:None};
 thread::spawn(move||if tcp{t::exit(xa,xt,x,cfg())}else{node::exit(xa,xt,x,false,None)}.unwrap());
 thread::spawn(move||if tcp{t::relay(ra,xa,r,cfg())}else{node::relay(ra,xa,r)}.unwrap());
 thread::sleep(Duration::from_millis(100));
 thread::spawn(move||if tcp{t::client(ra,ct,c,cfg())}else{node::client(ra,ct,c,false,None,None)}.unwrap());
 let mut ip=[0u8;28];ip[0]=69;ip[3]=28;ip[8]=64;ip[9]=17;
 ip[12..20].copy_from_slice(&[10,9,0,2,1,1,1,1]);
 let mut buf=[0;1500];
 cp.send(&ip).unwrap();let n=xp.recv(&mut buf).unwrap();assert_eq!(&buf[..n],ip);
 ip[12..20].rotate_left(4);
 xp.send(&ip).unwrap();let n=cp.recv(&mut buf).unwrap();assert_eq!(&buf[..n],ip);
}
#[test] fn loopback_udp(){loopback("udp");}
#[test] fn loopback_tcp(){loopback("tcp");}
#[test] fn loopback_tls(){loopback("tls");}
