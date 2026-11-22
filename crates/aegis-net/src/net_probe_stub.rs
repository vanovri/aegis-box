//! In-sandbox network isolation & egress proxy probe binary for Module M05 verification.

use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::exit;

const ENETUNREACH_CODE: i32 = 101;

fn main() {
    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map_or("", String::as_str);

    match mode {
        "isolated_probe" => {
            let host_ephemeral_port: u16 = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or(1);

            // 1. Verify private in-sandbox `lo` (`127.0.0.1`) brought up via binary Netlink works!
            let lo_srv = TcpListener::bind("127.0.0.1:0").expect("bind in-sandbox lo");
            let lo_addr = lo_srv.local_addr().expect("lo addr");
            let _lo_cli = TcpStream::connect(lo_addr).expect("connect in-sandbox lo");

            // 2. Host's `127.0.0.1:<host_ephemeral_port>` MUST be unreachable (`ECONNREFUSED`)!
            assert!(
                TcpStream::connect(("127.0.0.1", host_ephemeral_port)).is_err(),
                "host loopback leaked into CLONE_NEWNET!"
            );

            // 3. External public & IMDS routes MUST fail immediately with `ENETUNREACH (101)`!
            for ext in ["93.184.216.34:80", "169.254.169.254:80"] {
                let err = TcpStream::connect(ext).expect_err("external connect must fail");
                assert_eq!(
                    err.raw_os_error(),
                    Some(ENETUNREACH_CODE),
                    "expected ENETUNREACH (101) for {ext}, got {err:?}"
                );
            }

            println!("ISOLATED_NETNS_VERIFIED_OK");
            exit(0);
        }
        "proxy_connect" => {
            let sock_path = args.get(2).expect("sock_path");
            let authority = args.get(3).expect("authority");

            let mut stream = UnixStream::connect(sock_path).expect("connect proxy sock");
            let connect_req = format!(
                "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n"
            );
            stream.write_all(connect_req.as_bytes()).expect("write CONNECT");

            let mut reader = BufReader::new(stream);
            let mut status_line = String::new();
            reader.read_line(&mut status_line).expect("read status");
            let mut headers = String::new();
            loop {
                let mut h = String::new();
                let n = reader.read_line(&mut h).expect("read header");
                if n == 0 || h == "\r\n" || h == "\n" {
                    break;
                }
                headers.push_str(&h);
            }

            if !status_line.contains(" 200 ") {
                println!("BLOCKED_STATUS={}", status_line.trim());
                println!("BLOCKED_HEADERS={}", headers.trim());
                exit(43);
            }

            let mut raw = reader.into_inner();
            let http_get = format!(
                "GET /check HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
            );
            raw.write_all(http_get.as_bytes()).expect("write GET");
            let mut resp = Vec::new();
            raw.read_to_end(&mut resp).expect("read upstream response");
            println!("{}", String::from_utf8_lossy(&resp));
            exit(0);
        }
        _ => exit(2),
    }
}
