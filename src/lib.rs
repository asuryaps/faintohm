use pyo3::exceptions::{PyPermissionError, PyRuntimeError};
use pyo3::prelude::*;
use socket2::{Domain, Protocol, Socket, Type};
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

fn guess_service(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        110 => "pop3",
        143 => "imap",
        443 => "https",
        445 => "smb",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgres",
        6379 => "redis",
        8080 => "http-alt",
        8443 => "https-alt",
        27017 => "mongodb",
        _ => "unknown",
    }
}

async fn probe_port(ip: IpAddr, port: u16, timeout_ms: u64) -> Option<(u16, String, String)> {
    let addr = SocketAddr::new(ip, port);
    let dur = Duration::from_millis(timeout_ms);

    let mut stream = match timeout(dur, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        _ => return None,
    };

    let mut buf = [0u8; 512];
    let mut banner = String::new();

    if let Ok(Ok(n)) = timeout(Duration::from_millis(450), stream.read(&mut buf)).await {
        if n > 0 {
            banner = String::from_utf8_lossy(&buf[..n]).trim().to_string();
        }
    }

    if banner.is_empty() && matches!(port, 80 | 8080 | 8000 | 8888) {
        let _ = stream.write_all(b"HEAD / HTTP/1.0\r\n\r\n").await;
        if let Ok(Ok(n)) = timeout(Duration::from_millis(450), stream.read(&mut buf)).await {
            if n > 0 {
                banner = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
            }
        }
    }

    let clean_banner: String = banner
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(90)
        .collect();

    Some((port, guess_service(port).to_string(), clean_banner))
}

#[pyfunction]
fn scan_ports(
    target: String,
    ports: Vec<u16>,
    timeout_ms: u64,
    concurrency: usize,
) -> PyResult<Vec<(u16, String, String)>> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| PyRuntimeError::new_err(format!("runtime error: {e}")))?;

    rt.block_on(async move {
        let lookup_target = format!("{target}:0");
        let resolved_ip = lookup_host(&lookup_target)
            .await
            .map_err(|e| PyRuntimeError::new_err(format!("dns resolution failed: {e}")))?
            .map(|s| s.ip())
            .next()
            .ok_or_else(|| PyRuntimeError::new_err("no ip resolved for target"))?;

        let sem = Arc::new(Semaphore::new(concurrency.max(1)));
        let mut handles = Vec::with_capacity(ports.len());

        for port in ports {
            let permit = sem.clone().acquire_owned().await.unwrap();
            handles.push(tokio::spawn(async move {
                let res = probe_port(resolved_ip, port, timeout_ms).await;
                drop(permit);
                res
            }));
        }

        let mut open_ports = Vec::new();
        for h in handles {
            if let Ok(Some(entry)) = h.await {
                open_ports.push(entry);
            }
        }

        open_ports.sort_by_key(|k| k.0);
        Ok(open_ports)
    })
}

fn parse_ipv4_packet(pkt: &[u8]) -> Option<(String, String, u16, String, u16, String, usize)> {
    if pkt.len() < 20 {
        return None;
    }
    let version = pkt[0] >> 4;
    if version != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if pkt.len() < ihl {
        return None;
    }

    let proto_num = pkt[9];
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]).to_string();
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]).to_string();
    let payload = &pkt[ihl..];

    let (proto_name, src_port, dst_port, data_offset) = match proto_num {
        6 if payload.len() >= 20 => {
            let sp = u16::from_be_bytes([payload[0], payload[1]]);
            let dp = u16::from_be_bytes([payload[2], payload[3]]);
            let tcp_hdr_len = ((payload[12] >> 4) as usize) * 4;
            ("TCP", sp, dp, tcp_hdr_len.min(payload.len()))
        }
        17 if payload.len() >= 8 => {
            let sp = u16::from_be_bytes([payload[0], payload[1]]);
            let dp = u16::from_be_bytes([payload[2], payload[3]]);
            ("UDP", sp, dp, 8)
        }
        1 => ("ICMP", 0, 0, 8.min(payload.len())),
        _ => ("OTHER", 0, 0, 0),
    };

    let app_data = &payload[data_offset..];
    let preview: String = app_data
        .iter()
        .take(64)
        .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
        .collect();

    Some((
        proto_name.to_string(),
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        preview,
        pkt.len(),
    ))
}

#[pyfunction]
fn sniff_packets(
    bind_ip: Option<String>,
    duration_secs: u64,
    max_packets: usize,
) -> PyResult<Vec<(String, String, u16, String, u16, String, usize)>> {
    #[cfg(target_os = "windows")]
    let proto = Protocol::from(0);
    #[cfg(not(target_os = "windows"))]
    let proto = Protocol::TCP;

    let socket = Socket::new(Domain::IPV4, Type::RAW, Some(proto)).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            PyPermissionError::new_err(
                "raw socket denied: run with sudo (Linux/macOS/rooted Termux) or Administrator (Windows)",
            )
        } else {
            PyRuntimeError::new_err(format!("socket error: {e}"))
        }
    })?;

    if let Some(ip_str) = bind_ip {
        if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
            let addr = SocketAddr::new(IpAddr::V4(ip), 0);
            let _ = socket.bind(&addr.into());
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::io::AsRawSocket;
        const SIO_RCVALL: u32 = 0x98000001;
        let mut opt: u32 = 1;
        let mut bytes_ret: u32 = 0;
        unsafe {
            windows_sys_ioctl(socket.as_raw_socket(), SIO_RCVALL, &mut opt, &mut bytes_ret)?;
        }
    }

    socket
        .set_read_timeout(Some(Duration::from_millis(300)))
        .map_err(|e| PyRuntimeError::new_err(format!("timeout config failed: {e}")))?;

    let start = Instant::now();
    let max_dur = Duration::from_secs(duration_secs.max(1));
    let mut captured = Vec::new();
    let mut buf = [MaybeUninit::<u8>::uninit(); 65535];

    while start.elapsed() < max_dur && captured.len() < max_packets {
        if let Ok(n) = socket.recv(&mut buf) {
            if n > 0 {
                let slice = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) };
                if let Some(parsed) = parse_ipv4_packet(slice) {
                    captured.push(parsed);
                }
            }
        }
    }

    Ok(captured)
}

#[cfg(target_os = "windows")]
unsafe fn windows_sys_ioctl(
    sock: std::os::windows::io::RawSocket,
    code: u32,
    in_buf: *mut u32,
    out_bytes: *mut u32,
) -> PyResult<()> {
    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: usize,
            dwIoControlCode: u32,
            lpvInBuffer: *mut u32,
            cbInBuffer: u32,
            lpvOutBuffer: *mut std::ffi::c_void,
            cbOutBuffer: u32,
            lpcbBytesReturned: *mut u32,
            lpOverlapped: *mut std::ffi::c_void,
            lpCompletionRoutine: *mut std::ffi::c_void,
        ) -> i32;
    }
    let res = WSAIoctl(
        sock as usize,
        code,
        in_buf,
        4,
        std::ptr::null_mut(),
        0,
        out_bytes,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
    );
    if res != 0 {
        return Err(PyPermissionError::new_err(
            "WSAIoctl SIO_RCVALL failed: run terminal as Administrator and pass --bind-ip <local_ip>",
        ));
    }
    Ok(())
}

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(scan_ports, m)?)?;
    m.add_function(wrap_pyfunction!(sniff_packets, m)?)?;
    Ok(())
}
