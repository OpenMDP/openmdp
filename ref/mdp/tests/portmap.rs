//! Integration tests for automatic local-router port mapping (`mdp::portmap`):
//! PCP v2 (IPv4 & IPv6), NAT-PMP v0, UPnP IGD (incl. error 725, 718, SSRF
//! guard), cascaded 2-hop Double-NAT, renewal, and clean unmap.

#![cfg(feature = "udp")]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mdp::portmap::{MapConfig, Protocol, map_udp_with_port};

fn loopback4() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

#[test]
fn pcp_v2_ipv4_map_renew_unmap() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    server.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let seen = Arc::new(Mutex::new(Vec::<(u32, [u8; 12])>::new()));
    let seen_bg = Arc::clone(&seen);

    let handle = thread::spawn(move || {
        let mut buf = [0u8; 128];
        for _ in 0..3 {
            let (len, src) = server.recv_from(&mut buf).unwrap();
            assert_eq!(len, 60);
            assert_eq!(buf[0], 2); // PCP v2
            assert_eq!(buf[1], 1); // MAP
            let life = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
            let nonce: [u8; 12] = buf[24..36].try_into().unwrap();
            seen_bg.lock().unwrap().push((life, nonce));
            let mut resp = buf[..60].to_vec();
            resp[1] = 0x81;
            resp[3] = 0; // success
            // Assigned external IP: 203.0.113.42 mapped in IPv6
            resp[44..60].copy_from_slice(&Ipv4Addr::new(203, 0, 113, 42).to_ipv6_mapped().octets());
            server.send_to(&resp, src).unwrap();
        }
    });

    let mut cfg = MapConfig::new(loopback4(), 45678);
    cfg.gateway = Some(loopback4());
    cfg.timeout = Duration::from_secs(2);
    let mut pm = map_udp_with_port(&cfg, port, None).unwrap();
    assert_eq!(pm.protocol(), Protocol::Pcp);
    assert!(pm.is_public());
    assert_eq!(pm.external_addr().to_socket(), "203.0.113.42:45678".parse::<SocketAddr>().unwrap());
    assert_eq!(pm.hops().len(), 1);

    let renewed = pm.renew().unwrap();
    assert_eq!(renewed.to_socket(), "203.0.113.42:45678".parse::<SocketAddr>().unwrap());

    pm.unmap();
    handle.join().unwrap();

    let log = seen.lock().unwrap();
    assert_eq!(log.len(), 3);
    assert!(log[0].0 > 0);
    assert!(log[1].0 > 0);
    assert_eq!(log[2].0, 0, "unmap must send lifetime=0");
    assert_eq!(log[0].1, log[1].1, "renew must reuse nonce");
    assert_eq!(log[0].1, log[2].1, "unmap must reuse nonce");
}

#[test]
fn pcp_v2_ipv6_firewall_pinhole() {
    let Ok(server) = UdpSocket::bind("[::1]:0") else {
        return; // IPv6 loopback disabled on host
    };
    let port = server.local_addr().unwrap().port();
    server.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let global_v6: Ipv6Addr = "2001:db8::cafe".parse().unwrap();

    let handle = thread::spawn(move || {
        let mut buf = [0u8; 128];
        let (len, src) = server.recv_from(&mut buf).unwrap();
        assert_eq!(len, 60);
        assert_eq!(buf[0], 2);
        let mut resp = buf[..60].to_vec();
        resp[1] = 0x81;
        resp[3] = 0;
        resp[44..60].copy_from_slice(&global_v6.octets());
        server.send_to(&resp, src).unwrap();
    });

    let mut cfg = MapConfig::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 51234);
    cfg.gateway = Some(IpAddr::V6(Ipv6Addr::LOCALHOST));
    cfg.timeout = Duration::from_secs(2);
    let mut pm = map_udp_with_port(&cfg, port, None).unwrap();
    assert_eq!(pm.protocol(), Protocol::Pcp);
    assert!(pm.is_public());
    assert_eq!(pm.external_addr().to_socket(), SocketAddr::new(IpAddr::V6(global_v6), 51234));
    pm.unmap();
    handle.join().unwrap();
}

#[test]
fn pcp_unsupported_falls_back_to_natpmp() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    server.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

    let handle = thread::spawn(move || {
        let mut buf = [0u8; 128];
        // 1. PCP request -> respond UNSUPP_VERSION (1)
        let (_, src) = server.recv_from(&mut buf).unwrap();
        assert_eq!(buf[0], 2);
        server.send_to(&[0, 0x80, 0, 1, 0, 0, 0, 10], src).unwrap();

        // 2. NAT-PMP external addr request
        let (len, src) = server.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], &[0, 0]);
        server.send_to(&[0, 0x80, 0, 0, 0, 0, 0, 10, 198, 51, 100, 7], src).unwrap();

        // 3. NAT-PMP map request
        let (len, src) = server.recv_from(&mut buf).unwrap();
        assert_eq!(len, 12);
        assert_eq!(&buf[..2], &[0, 1]);
        let int_port = u16::from_be_bytes([buf[4], buf[5]]);
        let mut resp = [0u8; 16];
        resp[0] = 0;
        resp[1] = 0x81;
        resp[8..10].copy_from_slice(&int_port.to_be_bytes());
        resp[10..12].copy_from_slice(&44001u16.to_be_bytes());
        resp[12..16].copy_from_slice(&3600u32.to_be_bytes());
        server.send_to(&resp, src).unwrap();

        // 4. NAT-PMP unmap
        let (len, _) = server.recv_from(&mut buf).unwrap();
        assert_eq!(len, 12);
        assert_eq!(&buf[8..12], &[0, 0, 0, 0]);
    });

    let mut cfg = MapConfig::new(loopback4(), 44000);
    cfg.gateway = Some(loopback4());
    cfg.timeout = Duration::from_secs(2);
    let mut pm = map_udp_with_port(&cfg, port, None).unwrap();
    assert_eq!(pm.protocol(), Protocol::NatPmp);
    assert!(pm.is_public());
    assert_eq!(pm.external_addr().to_socket(), "198.51.100.7:44001".parse::<SocketAddr>().unwrap());
    pm.unmap();
    handle.join().unwrap();
}

#[test]
fn double_nat_cascades_two_hops_with_snat_client_ip() {
    // Hop 1: NAT-PMP router returning private WAN IP 192.168.1.245
    // Hop 2: PCP v2 outer router checking that client_ip == 192.168.1.245!
    let hop1_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let hop_port = hop1_sock.local_addr().unwrap().port();
    let Ok(hop2_sock) = UdpSocket::bind(("127.0.0.2", hop_port)) else {
        return;
    };
    hop1_sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    hop2_sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

    let h1 = thread::spawn(move || {
        let mut buf = [0u8; 128];
        // PCP -> unsupported
        let (_, src) = hop1_sock.recv_from(&mut buf).unwrap();
        hop1_sock.send_to(&[0, 0x80, 0, 1, 0, 0, 0, 10], src).unwrap();
        // NAT-PMP addr -> 192.168.1.245
        let (_, src) = hop1_sock.recv_from(&mut buf).unwrap();
        hop1_sock.send_to(&[0, 0x80, 0, 0, 0, 0, 0, 10, 192, 168, 1, 245], src).unwrap();
        // NAT-PMP map -> ext port 50001
        let (_, src) = hop1_sock.recv_from(&mut buf).unwrap();
        let mut resp = [0u8; 16];
        resp[1] = 0x81;
        resp[8..10].copy_from_slice(&buf[4..6]);
        resp[10..12].copy_from_slice(&50001u16.to_be_bytes());
        resp[12..16].copy_from_slice(&3600u32.to_be_bytes());
        hop1_sock.send_to(&resp, src).unwrap();
        // Unmap
        let (len, _) = hop1_sock.recv_from(&mut buf).unwrap();
        assert_eq!(len, 12);
        assert_eq!(&buf[8..12], &[0, 0, 0, 0]);
    });

    let hop2_client = Arc::new(Mutex::new(None::<Ipv4Addr>));
    let hop2_int_port = Arc::new(Mutex::new(None::<u16>));
    let c_bg = Arc::clone(&hop2_client);
    let p_bg = Arc::clone(&hop2_int_port);
    let h2 = thread::spawn(move || {
        let mut buf = [0u8; 128];
        let (len, src) = hop2_sock.recv_from(&mut buf).unwrap();
        assert_eq!(len, 60);
        let octets: [u8; 16] = buf[8..24].try_into().unwrap();
        *c_bg.lock().unwrap() = Ipv6Addr::from(octets).to_ipv4_mapped();
        *p_bg.lock().unwrap() = Some(u16::from_be_bytes([buf[40], buf[41]]));
        let mut resp = buf[..60].to_vec();
        resp[1] = 0x81;
        resp[3] = 0;
        resp[42..44].copy_from_slice(&50002u16.to_be_bytes());
        resp[44..60].copy_from_slice(&Ipv4Addr::new(203, 0, 113, 99).to_ipv6_mapped().octets());
        hop2_sock.send_to(&resp, src).unwrap();
        // Unmap
        let (len, _) = hop2_sock.recv_from(&mut buf).unwrap();
        assert_eq!(len, 60);
        assert_eq!(&buf[4..8], &[0, 0, 0, 0]);
    });

    let mut cfg = MapConfig::new(loopback4(), 50000);
    cfg.gateway = Some(loopback4());
    cfg.outer_gateway = Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
    cfg.timeout = Duration::from_secs(2);
    let mut pm = map_udp_with_port(&cfg, hop_port, None).unwrap();
    assert_eq!(pm.hops().len(), 2);
    assert_eq!(pm.hops()[0].protocol, Protocol::NatPmp);
    assert_eq!(pm.hops()[1].protocol, Protocol::Pcp);
    assert!(pm.is_public());
    assert_eq!(pm.external_addr().to_socket(), "203.0.113.99:50002".parse::<SocketAddr>().unwrap());
    pm.unmap();
    h1.join().unwrap();
    h2.join().unwrap();
    assert_eq!(*hop2_client.lock().unwrap(), Some(Ipv4Addr::new(192, 168, 1, 245)));
    assert_eq!(*hop2_int_port.lock().unwrap(), Some(50001));
}

#[test]
fn upnp_handles_725_718_and_ssrf_guard() {
    // 1. SSRF guard refuses public IP URLs.
    let mut cfg = MapConfig::new(loopback4(), 46000);
    cfg.gateway = Some(loopback4());
    cfg.timeout = Duration::from_millis(500);
    let err = map_udp_with_port(&cfg, 1, Some("http://203.0.113.5:80/desc.xml")).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

    // 2. Mock UPnP server returning 718 (conflict) then 725 (permanent lease only), then 200 OK.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = listener.local_addr().unwrap().port();
    let saw_udp_desc = Arc::new(Mutex::new(false));
    let saw_delete = Arc::new(Mutex::new(false));
    let desc_bg = Arc::clone(&saw_udp_desc);
    let del_bg = Arc::clone(&saw_delete);

    let handle = thread::spawn(move || {
        let mut add_attempt = 0usize;
        for stream in listener.incoming().take(6) {
            let mut stream = stream.unwrap();
            let mut req_buf = [0u8; 4096];
            let n = stream.read(&mut req_buf).unwrap();
            let req = String::from_utf8_lossy(&req_buf[..n]);
            let reply = if req.starts_with("GET /desc.xml") {
                let xml = "<root><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl</controlURL></service></root>";
                format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{xml}", xml.len())
            } else if req.contains("GetExternalIPAddress") {
                let xml = "<NewExternalIPAddress>198.51.100.55</NewExternalIPAddress>";
                format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{xml}", xml.len())
            } else if req.contains("AddPortMapping") {
                add_attempt += 1;
                if req.contains("<NewPortMappingDescription>udp</NewPortMappingDescription>") {
                    *desc_bg.lock().unwrap() = true;
                }
                match add_attempt {
                    1 => {
                        let xml = "<errorCode>718</errorCode>";
                        format!("HTTP/1.0 500 Err\r\nContent-Length: {}\r\n\r\n{xml}", xml.len())
                    }
                    2 => {
                        let xml = "<errorCode>725</errorCode>";
                        format!("HTTP/1.0 500 Err\r\nContent-Length: {}\r\n\r\n{xml}", xml.len())
                    }
                    _ => {
                        assert!(req.contains("<NewLeaseDuration>0</NewLeaseDuration>"));
                        "HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n".to_string()
                    }
                }
            } else if req.contains("DeletePortMapping") {
                *del_bg.lock().unwrap() = true;
                "HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n".to_string()
            } else {
                "HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string()
            };
            stream.write_all(reply.as_bytes()).unwrap();
        }
    });

    let url = format!("http://127.0.0.1:{http_port}/desc.xml");
    let mut cfg = MapConfig::new(loopback4(), 46000);
    cfg.gateway = Some(loopback4());
    cfg.timeout = Duration::from_secs(2);
    let mut pm = map_udp_with_port(&cfg, 1, Some(&url)).unwrap();
    assert_eq!(pm.protocol(), Protocol::Upnp);
    assert!(pm.is_public());
    assert_eq!(pm.external_addr().to_socket(), "198.51.100.55:46001".parse::<SocketAddr>().unwrap());
    pm.unmap();
    handle.join().unwrap();
    assert!(*saw_udp_desc.lock().unwrap(), "description must be 'udp', never 'MDP'");
    assert!(*saw_delete.lock().unwrap(), "unmap must send DeletePortMapping");
}
