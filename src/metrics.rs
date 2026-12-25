//! Prometheus metrics registry and a small HTTP exposition server.
//!
//! The server uses [`std::net::TcpListener`] on its own thread. Each client is
//! handled separately with read and write timeouts and a bounded request size,
//! so a slow or malformed scrape cannot stall capture, detection or shutdown.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::alert::{Alert, Severity};
use crate::pipeline::Counters;

/// Default listen address (`[output.metrics] listen`).
pub const DEFAULT_LISTEN: &str = "127.0.0.1:9184";

const READ_TIMEOUT: Duration = Duration::from_secs(2);
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const ACCEPT_POLL: Duration = Duration::from_millis(20);
const MAX_REQUEST: usize = 8192;
const MAX_CONNECTIONS: usize = 32;
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Detector, kind and severity triples the engine can emit.
const ALERT_SERIES: &[(&str, &str, Severity)] = &[
    ("portscan", "syn_scan", Severity::High),
    ("portscan", "host_sweep", Severity::Medium),
    ("portscan", "syn_rate", Severity::High),
    ("portscan", "fin_scan", Severity::High),
    ("portscan", "null_scan", Severity::High),
    ("portscan", "xmas_scan", Severity::High),
    ("arp", "arp_binding_change", Severity::High),
    ("arp", "arp_static_mismatch", Severity::Critical),
    ("arp", "arp_sender_mismatch", Severity::Medium),
    ("arp", "gratuitous_arp_flood", Severity::Medium),
    ("inventory", "new_device", Severity::Medium),
    ("inventory", "rogue_device", Severity::High),
    ("dns", "dns_long_name", Severity::Medium),
    ("dns", "dns_high_entropy", Severity::Medium),
    ("dns", "dns_nxdomain_burst", Severity::High),
    ("dhcp", "rogue_dhcp_server", Severity::High),
    ("ra", "rogue_router_advertisement", Severity::High),
    ("ra", "rogue_router_advertisement", Severity::Medium),
];

/// Label set for [`Registry::record_alert`].
type AlertKey = (&'static str, &'static str, Severity);

/// Live counters scraped by [`Server`].
#[derive(Debug)]
pub struct Registry {
    counters: Arc<Counters>,
    alerts: Mutex<BTreeMap<AlertKey, u64>>,
    devices: AtomicU64,
}

impl Registry {
    /// Empty registry backed by `counters`.
    #[must_use]
    pub fn new(counters: Arc<Counters>) -> Self {
        let mut alerts = BTreeMap::new();
        for &(detector, kind, severity) in ALERT_SERIES {
            alerts.insert((detector, kind, severity), 0);
        }
        Self {
            counters,
            alerts: Mutex::new(alerts),
            devices: AtomicU64::new(0),
        }
    }

    /// Counts one alert that passed the engine cooldown.
    pub fn record_alert(&self, alert: &Alert) {
        let mut map = self.lock_alerts();
        *map.entry((alert.detector, alert.kind, alert.severity))
            .or_insert(0) += 1;
    }

    /// Updates the inventory gauge.
    pub fn set_devices(&self, n: u64) {
        self.devices.store(n, Ordering::Relaxed);
    }

    /// Prometheus text exposition format 0.0.4.
    #[must_use]
    pub fn exposition(&self) -> String {
        let snap = self.counters.snapshot();
        let dropped = snap.capture_dropped.saturating_add(snap.parse_dropped);
        let devices = self.devices.load(Ordering::Relaxed);
        let alerts = self.lock_alerts().clone();
        let mut out = String::with_capacity(2048);
        write_counter(
            &mut out,
            "hnids_packets_captured_total",
            "Frames read from the capture source.",
            snap.captured,
        );
        write_counter(
            &mut out,
            "hnids_packets_dropped_total",
            "Frames or parsed packets dropped because a live queue was full.",
            dropped,
        );
        write_counter(
            &mut out,
            "hnids_parse_errors_total",
            "Frames that failed to parse.",
            snap.parse_errors,
        );
        let _ = writeln!(
            out,
            "# HELP hnids_alerts_total Alerts emitted by the detection engine after cooldown, independent of --min-severity."
        );
        let _ = writeln!(out, "# TYPE hnids_alerts_total counter");
        for ((detector, kind, severity), value) in &alerts {
            let _ = writeln!(
                out,
                "hnids_alerts_total{{detector=\"{}\",kind=\"{}\",severity=\"{}\"}} {value}",
                escape_label(detector),
                escape_label(kind),
                escape_label(severity.as_str()),
            );
        }
        write_counter(
            &mut out,
            "hnids_alerts_suppressed_total",
            "Alerts suppressed by the per-key cooldown.",
            snap.suppressed,
        );
        let _ = writeln!(
            out,
            "# HELP hnids_inventory_devices Devices currently known in the inventory."
        );
        let _ = writeln!(out, "# TYPE hnids_inventory_devices gauge");
        let _ = writeln!(out, "hnids_inventory_devices {devices}");
        let _ = writeln!(
            out,
            "# HELP hnids_build_info Build metadata; the value is always 1."
        );
        let _ = writeln!(out, "# TYPE hnids_build_info gauge");
        let _ = writeln!(
            out,
            "hnids_build_info{{version=\"{}\"}} 1",
            escape_label(VERSION)
        );
        out
    }

    fn lock_alerts(&self) -> MutexGuard<'_, BTreeMap<AlertKey, u64>> {
        self.alerts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn write_counter(out: &mut String, name: &str, help: &str, value: u64) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} counter");
    let _ = writeln!(out, "{name} {value}");
}

/// Escapes a Prometheus label value (`\`, `"` and newline).
#[must_use]
pub fn escape_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(c),
        }
    }
    out
}

/// Background HTTP server for `GET /metrics`.
#[derive(Debug)]
pub struct Server {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    local_addr: SocketAddr,
}

impl Server {
    /// Binds `addr` and serves `registry` until [`Server::shutdown`] or drop.
    ///
    /// # Errors
    ///
    /// Returns the OS error if the address cannot be bound or the thread
    /// cannot be spawned.
    pub fn bind(addr: SocketAddr, registry: Arc<Registry>) -> io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("hnids-metrics".into())
            .spawn(move || serve(&listener, &registry, &thread_stop))?;
        Ok(Self {
            stop,
            thread: Some(thread),
            local_addr,
        })
    }

    /// Address the listener actually bound to (useful when the port was 0).
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops accepting clients and waits for the server thread.
    pub fn shutdown(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

fn serve(listener: &TcpListener, registry: &Arc<Registry>, stop: &AtomicBool) {
    let active = Arc::new(AtomicUsize::new(0));
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        workers.retain(|h| !h.is_finished());
        match listener.accept() {
            Ok((stream, _)) => {
                if active.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                    drop(stream);
                    continue;
                }
                active.fetch_add(1, Ordering::Relaxed);
                let registry = Arc::clone(registry);
                let active_flag = Arc::clone(&active);
                match thread::Builder::new()
                    .name("hnids-metrics-conn".into())
                    .spawn(move || {
                        handle_client(stream, &registry);
                        active_flag.fetch_sub(1, Ordering::Relaxed);
                    }) {
                    Ok(handle) => workers.push(handle),
                    Err(_) => {
                        active.fetch_sub(1, Ordering::Relaxed);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(ACCEPT_POLL),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => thread::sleep(ACCEPT_POLL),
        }
    }
    for worker in workers {
        let _ = worker.join();
    }
}

fn handle_client(mut stream: TcpStream, registry: &Registry) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    let _ = stream.set_nodelay(true);
    match read_request(&mut stream) {
        Ok(req) => {
            let _ = respond(&mut stream, &req, registry);
        }
        Err(_) => {
            let _ = write_response(
                &mut stream,
                400,
                "Bad Request",
                "text/plain; charset=utf-8",
                "bad request\n",
                true,
                "",
            );
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
}

#[derive(Debug)]
struct Request {
    method: String,
    path: String,
}

fn read_request(stream: &mut TcpStream) -> io::Result<Request> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    // The socket timeout restarts on every read, so a trickling client also
    // needs an overall deadline or it could hold up shutdown.
    let deadline = Instant::now() + READ_TIMEOUT;
    loop {
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "request too slow"));
        }
        if buf.len() >= MAX_REQUEST {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request too large",
            ));
        }
        let room = (MAX_REQUEST - buf.len()).min(tmp.len());
        let n = stream.read(&mut tmp[..room])?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if headers_complete(&buf) {
            break;
        }
    }
    parse_request(&buf)
}

fn headers_complete(buf: &[u8]) -> bool {
    buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.windows(2).any(|w| w == b"\n\n")
}

fn parse_request(buf: &[u8]) -> io::Result<Request> {
    let text = std::str::from_utf8(buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "request is not UTF-8"))?;
    let line = text
        .split(['\r', '\n'])
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty request"))?;
    let mut parts = line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing method"))?;
    let target = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing path"))?;
    if method.is_empty() || target.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed request line",
        ));
    }
    let path = target.split('?').next().unwrap_or(target);
    if !path.starts_with('/') {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid path"));
    }
    Ok(Request {
        method: method.to_owned(),
        path: path.to_owned(),
    })
}

fn respond(stream: &mut TcpStream, req: &Request, registry: &Registry) -> io::Result<()> {
    let head = req.method.eq_ignore_ascii_case("HEAD");
    let get = req.method.eq_ignore_ascii_case("GET") || head;
    if !get {
        return write_response(
            stream,
            405,
            "Method Not Allowed",
            "text/plain; charset=utf-8",
            "method not allowed\n",
            !head,
            "Allow: GET, HEAD\r\n",
        );
    }
    if req.path != "/metrics" {
        return write_response(
            stream,
            404,
            "Not Found",
            "text/plain; charset=utf-8",
            "not found\n",
            !head,
            "",
        );
    }
    let body = registry.exposition();
    write_response(
        stream,
        200,
        "OK",
        "text/plain; version=0.0.4; charset=utf-8",
        &body,
        !head,
        "",
    )
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &str,
    include_body: bool,
    extra_headers: &str,
) -> io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n{extra_headers}\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    if include_body {
        stream.write_all(body.as_bytes())?;
    }
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert::Severity;
    use crate::time::Timestamp;
    use std::io::{Read, Write};
    use std::net::TcpStream;

    fn registry() -> Arc<Registry> {
        Arc::new(Registry::new(Arc::new(Counters::default())))
    }

    fn scrape(addr: SocketAddr, request: &[u8]) -> String {
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream.write_all(request).unwrap();
        let mut buf = String::new();
        stream.read_to_string(&mut buf).unwrap();
        buf
    }

    fn start() -> (Server, SocketAddr, Arc<Registry>) {
        let registry = registry();
        let server = Server::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&registry)).unwrap();
        let addr = server.local_addr();
        (server, addr, registry)
    }

    #[test]
    fn escapes_label_values() {
        assert_eq!(escape_label("plain"), "plain");
        assert_eq!(escape_label(r#"a\b"c"#), r#"a\\b\"c"#);
        assert_eq!(escape_label("a\nb"), "a\\nb");
    }

    #[test]
    fn exposition_has_help_type_and_labels() {
        let counters = Arc::new(Counters::default());
        counters.captured.store(7, Ordering::Relaxed);
        counters.capture_dropped.store(1, Ordering::Relaxed);
        counters.parse_dropped.store(2, Ordering::Relaxed);
        counters.parse_errors.store(3, Ordering::Relaxed);
        counters.suppressed.store(4, Ordering::Relaxed);
        let registry = Registry::new(Arc::clone(&counters));
        registry.set_devices(5);
        registry.record_alert(&Alert::new(
            Timestamp(0),
            "portscan",
            "syn_scan",
            Severity::High,
            "scan",
        ));
        let text = registry.exposition();
        assert!(text.contains("# HELP hnids_packets_captured_total"));
        assert!(text.contains("# TYPE hnids_packets_captured_total counter"));
        assert!(text.contains("hnids_packets_captured_total 7"));
        assert!(text.contains("hnids_packets_dropped_total 3"));
        assert!(text.contains("hnids_parse_errors_total 3"));
        assert!(text.contains("hnids_alerts_suppressed_total 4"));
        assert!(text.contains("hnids_inventory_devices 5"));
        assert!(text.contains("independent of --min-severity"));
        assert!(text.contains(
            "hnids_alerts_total{detector=\"portscan\",kind=\"syn_scan\",severity=\"high\"} 1"
        ));
        assert!(text.contains(&format!("hnids_build_info{{version=\"{VERSION}\"}} 1")));
        assert!(text.contains("# TYPE hnids_build_info gauge"));
    }

    #[test]
    fn get_metrics_ok_other_path_404_post_405() {
        let (_server, addr, _) = start();
        let ok = scrape(addr, b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        assert!(ok.contains("text/plain; version=0.0.4"));
        assert!(ok.contains("hnids_packets_captured_total"));

        let missing = scrape(addr, b"GET /nope HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");

        let post = scrape(
            addr,
            b"POST /metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(post.starts_with("HTTP/1.1 405"), "{post}");
        assert!(post.contains("Allow: GET, HEAD"));
    }

    #[test]
    fn head_omits_body() {
        let (_server, addr, _) = start();
        let resp = scrape(addr, b"HEAD /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        let (_, body) = resp.split_once("\r\n\r\n").unwrap();
        assert!(body.is_empty(), "{resp}");
        assert!(resp.contains("Content-Length:"));
    }

    #[test]
    fn garbage_does_not_crash_the_server() {
        let (_server, addr, _) = start();
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream.write_all(&[0xff, 0x00, b'\n', b'x', b'y']).unwrap();
        let mut junk = Vec::new();
        let _ = stream.read_to_end(&mut junk);
        let ok = scrape(addr, b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    }

    #[test]
    fn slow_client_does_not_block_another_scrape() {
        let (_server, addr, _) = start();
        let slow = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        let started = Instant::now();
        let ok = scrape(addr, b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "scrape waited on a slow client"
        );
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        drop(slow);
    }

    #[test]
    fn trickling_client_cannot_delay_shutdown() {
        let (server, addr, _) = start();
        let mut slow = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        let writer = thread::spawn(move || {
            for _ in 0..40 {
                if slow.write_all(b"G").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(250));
            }
        });
        thread::sleep(Duration::from_millis(100));
        let started = Instant::now();
        server.shutdown();
        assert!(started.elapsed() < Duration::from_secs(6));
        writer.join().unwrap();
    }

    #[test]
    fn query_string_is_ignored() {
        let (_server, addr, _) = start();
        let ok = scrape(
            addr,
            b"GET /metrics?foo=bar HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    }
}
