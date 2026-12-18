//! Loopback-only test peer for tests/ssh.sh.
use std::{
    env,
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    time::Duration,
};
fn main() -> io::Result<()> {
    let args: Vec<_> = env::args().collect();
    let port = args.get(2).map_or(0, |s| s.parse::<u16>().unwrap());
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let timeout = Some(Duration::from_secs(1));
    match args[1].as_str() {
        "port" => println!("{}", TcpListener::bind(addr)?.local_addr()?.port()),
        "serve" => {
            for conn in TcpListener::bind(addr)?.incoming() {
                let mut sock = conn?;
                sock.set_read_timeout(timeout)?;
                let mut data = [0; 7];
                if sock.read_exact(&mut data).is_ok() && data == *b"fixture" {
                    let _ = sock.write_all(b"proxy:fixture");
                }
            }
        }
        "check" => {
            let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(1))?;
            sock.set_read_timeout(timeout)?;
            sock.write_all(b"fixture")?;
            let mut data = [0; 13];
            sock.read_exact(&mut data)?;
            assert_eq!(&data, b"proxy:fixture");
        }
        _ => panic!("expected port, serve or check"),
    }
    Ok(())
}
