// rustc -O scan.rs -o scan
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn parse_cidr(s: &str) -> Vec<Ipv4Addr> {
    if let Some((ip, bits)) = s.split_once('/') {
        let base: Ipv4Addr = match ip.parse() { Ok(v)=>v, Err(_)=>return vec![] };
        let bits: u32 = match bits.parse() { Ok(v) if v<=32=>v, _=>return vec![] };
        let mask = if bits==0 {0} else { u32::MAX << (32-bits) };
        let start = u32::from(base) & mask;
        let end = start | !mask;
        return (start..=end).map(Ipv4Addr::from).collect();
    }
    match s.parse() { Ok(v)=>vec![v], Err(_)=>vec![] }
}

fn parse_ports(s: &str) -> Vec<u16> {
    let mut out = Vec::new();
    for part in s.split(',') {
        if let Some((a,b)) = part.split_once('-') {
            if let (Ok(a), Ok(b)) = (a.parse::<u16>(), b.parse::<u16>()) {
                if a <= b { out.extend(a..=b); }
            }
        } else if let Ok(p) = part.parse::<u16>() { out.push(p); }
    }
    out.sort_unstable(); out.dedup(); out
}

fn grab_banner(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<String> {
    let sa = SocketAddr::new(IpAddr::V4(ip), port);
    let mut stream = TcpStream::connect_timeout(&sa, timeout).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
    if matches!(port, 80|8080|8000|8888|3000|5000) {
        let _ = stream.write_all(b"HEAD / HTTP/1.0\r\nHost: x\r\n\r\n");
    }
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf).ok()?;
    if n == 0 { return None; }
    let bytes = &buf[..n];
    if bytes.len() >= 2 && bytes[0] == 0x16 && bytes[1] == 0x03 {
        return Some("TLS".into());
    }
    let line = bytes.split(|&b| b==b'\n' || b==b'\r').next().unwrap_or(bytes);
    let clean: String = line.iter()
        .filter(|&&b| (0x20..=0x7e).contains(&b))
        .take(120).map(|&b| b as char).collect();
    if clean.is_empty() { None } else { Some(clean) }
}

fn udp_probe(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(timeout)).ok()?;
    let sa = SocketAddr::new(IpAddr::V4(ip), port);
    sock.send_to(&[], sa).ok()?;
    let mut buf = [0u8; 256];
    match sock.recv_from(&mut buf) {
        Ok((n,_)) if n>0 => {
            let clean: String = buf[..n].iter()
                .filter(|&&b| (0x20..=0x7e).contains(&b))
                .take(80).map(|&b| b as char).collect();
            Some(if clean.is_empty() { "udp-reply".into() } else { clean })
        }
        Ok(_) => Some("udp-reply".into()),
        Err(_) => None,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 { std::process::exit(2); }
    let hosts = parse_cidr(&args[1]);
    let ports = parse_ports(&args[2]);
    if hosts.is_empty() || ports.is_empty() { std::process::exit(2); }

    let mut threads = 64usize;
    let mut timeout_ms = 300u64;
    let mut banner = false;
    let mut udp = false;
    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "-t" if i+1<args.len() => { threads = args[i+1].parse().unwrap_or(64); i+=2; }
            "-T" if i+1<args.len() => { timeout_ms = args[i+1].parse().unwrap_or(300); i+=2; }
            "--banner" => { banner = true; i+=1; }
            "--udp" => { udp = true; i+=1; }
            _ => i+=1,
        }
    }

    let targets: Arc<Vec<(Ipv4Addr,u16)>> = Arc::new(
        hosts.iter().flat_map(|h| ports.iter().map(move |p| (*h,*p))).collect()
    );
    let total = targets.len();
    let chunk = (total + threads - 1) / threads;
    let results = Arc::new(Mutex::new(Vec::<String>::new()));
    let mut handles = Vec::new();

    for t in 0..threads {
        let start = t*chunk;
        let end = (start+chunk).min(total);
        if start >= end { break; }
        let targets = Arc::clone(&targets);
        let results = Arc::clone(&results);
        let tmo = Duration::from_millis(timeout_ms);
        handles.push(std::thread::spawn(move || {
            for &(ip,port) in &targets[start..end] {
                if udp {
                    if let Some(b) = udp_probe(ip,port,tmo) {
                        results.lock().unwrap().push(format!("udp:{}:{}|{}",ip,port,b));
                    }
                } else {
                    let sa = SocketAddr::new(IpAddr::V4(ip), port);
                    if TcpStream::connect_timeout(&sa,tmo).is_ok() {
                        let line = if banner {
                            match grab_banner(ip,port,tmo) {
                                Some(b) => format!("{}:{}|{}",ip,port,b),
                                None => format!("{}:{}",ip,port),
                            }
                        } else { format!("{}:{}",ip,port) };
                        results.lock().unwrap().push(line);
                    }
                }
            }
        }));
    }
    for h in handles { let _ = h.join(); }
    let mut out = results.lock().unwrap().clone();
    out.sort();
    let stdout = std::io::stdout();
    let mut w = stdout.lock();
    for l in out { let _ = writeln!(w, "{}", l); }
}