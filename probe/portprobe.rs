// portprobe: how often does Windows refuse loopback sockets with 10055?
// usage: portprobe bind|connect|connect-random THREADS OPERATIONS_PER_THREAD
use std::collections::BTreeMap;
use std::io::Error;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::windows::io::{AsRawSocket, FromRawSocket, RawSocket};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[repr(C)]
struct SockaddrIn { family: u16, port: u16, addr: u32, zero: [u8; 8] }
#[repr(C)]
struct Linger { on: u16, secs: u16 }
#[link(name = "ws2_32")]
unsafe extern "system" {
    fn socket(af: i32, ty: i32, proto: i32) -> usize;
    fn connect(s: usize, name: *const SockaddrIn, len: i32) -> i32;
    fn setsockopt(s: usize, level: i32, name: i32, val: *const u8, len: i32) -> i32;
}

fn open(to: SocketAddr, random: bool) -> Result<TcpStream, Error> {
    unsafe {
        let s = socket(2, 1, 6);
        if s == usize::MAX { return Err(Error::last_os_error()); }
        let stream = TcpStream::from_raw_socket(s as RawSocket);
        if random {
            let on = 1u32; // SO_RANDOMIZE_PORT
            if setsockopt(s, 0xffff, 0x3005, (&raw const on).cast(), 4) != 0 {
                return Err(Error::last_os_error());
            }
        }
        let a = SockaddrIn { family: 2, port: to.port().to_be(),
            addr: u32::from_ne_bytes([127, 0, 0, 1]), zero: [0; 8] };
        if connect(s, &a, 16) != 0 { return Err(Error::last_os_error()); }
        Ok(stream)
    }
}

// Close with RST, so that no port stays in TIME_WAIT.
fn reset(s: &TcpStream) {
    let l = Linger { on: 1, secs: 0 };
    unsafe { setsockopt(s.as_raw_socket() as usize, 0xffff, 0x0080, (&raw const l).cast(), 4); }
}

#[derive(Default)]
struct Seen { ok: u64, errors: BTreeMap<String, u64>, retry_ok: u64, retry_failed: u64,
    top: u64, low: u16, high: u16, sample: Vec<u16>, around: Vec<(u16, u16)> }

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args[1].clone();
    let (threads, n): (usize, u64) = (args[2].parse().unwrap(), args[3].parse().unwrap());
    let seen = Arc::new(Mutex::new(Seen { low: u16::MAX, ..Seen::default() }));
    let start = Instant::now();
    let all: Vec<_> = (0..threads).map(|t| {
        let (mode, seen) = (mode.clone(), seen.clone());
        std::thread::spawn(move || {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let to = listener.local_addr().unwrap();
            let try_once = || -> Result<u16, Error> {
                if mode == "bind" {
                    return Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port());
                }
                let s = open(to, mode == "connect-random")?;
                let port = s.local_addr()?.port();
                let (peer, _) = listener.accept()?;
                reset(&s);
                drop(s);
                drop(peer);
                Ok(port)
            };
            let mut last = 0;
            for i in 0..n {
                match try_once() {
                    Ok(port) => {
                        let mut g = seen.lock().unwrap();
                        g.ok += 1;
                        g.top += u64::from(port == u16::MAX);
                        g.low = g.low.min(port);
                        g.high = g.high.max(port);
                        if t == 0 && i < 12 { g.sample.push(port); }
                        last = port;
                    }
                    Err(e) => {
                        let again = try_once();
                        let mut g = seen.lock().unwrap();
                        *g.errors.entry(format!("{:?}", e.raw_os_error())).or_default() += 1;
                        let next = *again.as_ref().unwrap_or(&0);
                        if again.is_ok() { g.retry_ok += 1 } else { g.retry_failed += 1 }
                        if g.around.len() < 30 { g.around.push((last, next)); }
                    }
                }
            }
        })
    }).collect();
    for h in all { h.join().unwrap(); }
    let g = seen.lock().unwrap();
    println!("{mode} threads={threads} ok={} errors={:?} retry_ok={} retry_failed={} port65535={} range={}..={} first={:?} (port before, after an error)={:?} {:.1}s",
        g.ok, g.errors, g.retry_ok, g.retry_failed, g.top, g.low, g.high, g.sample, g.around, start.elapsed().as_secs_f32());
}
