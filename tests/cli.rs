//! Tests of the `hnids` binary.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn hnids(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hnids"))
        .args(args)
        .output()
        .unwrap()
}

fn fixture(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
        .display()
        .to_string()
}

fn temp(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("hnids-cli-{}-{name}", std::process::id()))
}

#[test]
fn replay_prints_json_lines_and_summary() {
    let inv = temp("inv1.json");
    let out = hnids(&[
        "replay",
        &fixture("portscan.pcap"),
        "--inventory",
        inv.to_str().unwrap(),
    ]);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let kinds: Vec<String> = stdout
        .lines()
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l).unwrap()["kind"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert!(kinds.contains(&"syn_scan".to_owned()));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("129 packets, 0 parse errors"), "{stderr}");

    let listed = hnids(&["inventory", "--inventory", inv.to_str().unwrap()]);
    let table = String::from_utf8(listed.stdout).unwrap();
    assert!(
        table.contains("Raspberry Pi") && table.contains("5 device(s)"),
        "{table}"
    );
    let json = hnids(&["inventory", "--inventory", inv.to_str().unwrap(), "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(v["devices"].as_object().unwrap().len(), 5);
    std::fs::remove_file(inv).unwrap();
}

#[test]
fn min_severity_file_output_and_exit_code() {
    let inv = temp("inv2.json");
    let alerts = temp("alerts.jsonl");
    let out = hnids(&[
        "replay",
        &fixture("mixed.pcapng"),
        "--inventory",
        inv.to_str().unwrap(),
        "--min-severity",
        "high",
        "-o",
        alerts.to_str().unwrap(),
        "--fail-on-alert",
        "--quiet",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty() && out.stderr.is_empty());
    let text = std::fs::read_to_string(&alerts).unwrap();
    assert!(text.lines().count() >= 5);
    assert!(text
        .lines()
        .all(|l| l.contains("\"severity\":\"high\"") || l.contains("\"severity\":\"critical\"")));
    std::fs::remove_file(inv).unwrap();
    std::fs::remove_file(alerts).unwrap();
}

#[test]
fn config_commands() {
    let out = hnids(&["config", "default"]);
    assert!(out.status.success());
    let path = temp("cfg.toml");
    std::fs::write(&path, &out.stdout).unwrap();
    let check = hnids(&["config", "check", path.to_str().unwrap()]);
    assert!(check.status.success());
    std::fs::write(&path, "[portscan]\nwindow = 3\n").unwrap();
    let bad = hnids(&["config", "check", path.to_str().unwrap()]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8(bad.stderr)
        .unwrap()
        .contains("unknown field"));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn bad_inputs_fail_cleanly() {
    let junk = temp("junk.pcap");
    std::fs::write(&junk, b"definitely not a capture file").unwrap();
    let out = hnids(&["replay", junk.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8(out.stderr)
        .unwrap()
        .contains("unrecognised capture format"));
    std::fs::remove_file(junk).unwrap();

    let missing = hnids(&["replay", "/nonexistent/file.pcap"]);
    assert_eq!(missing.status.code(), Some(1));
    let speed = hnids(&["replay", &fixture("portscan.pcap"), "--speed", "0"]);
    assert_eq!(speed.status.code(), Some(1));
    let live = hnids(&["live", "-i", "hnids-missing0"]);
    assert_eq!(live.status.code(), Some(1));
    assert!(String::from_utf8(live.stderr)
        .unwrap()
        .contains("CAP_NET_RAW"));
}

fn free_listen() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

fn scrape(addr: &str) -> Option<String> {
    let sock = addr.parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&sock, Duration::from_millis(200)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .ok()?;
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .ok()?;
    let mut buf = String::new();
    stream.read_to_string(&mut buf).ok()?;
    Some(buf)
}

fn metric_value(body: &str, name: &str) -> Option<u64> {
    body.lines().find_map(|line| {
        let rest = line.trim().strip_prefix(name)?;
        rest.strip_prefix(' ')?.trim().parse().ok()
    })
}

#[test]
fn metrics_cli_and_config_errors() {
    let inv = temp("inv-metrics-err.json");
    let bad = hnids(&[
        "replay",
        &fixture("portscan.pcap"),
        "--inventory",
        inv.to_str().unwrap(),
        "--metrics",
        "not-an-address",
        "--quiet",
    ]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8(bad.stderr).unwrap().contains("ADDR:PORT"));

    let held = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = held.local_addr().unwrap().to_string();
    let busy = hnids(&[
        "replay",
        &fixture("portscan.pcap"),
        "--inventory",
        inv.to_str().unwrap(),
        "--metrics",
        &addr,
        "--quiet",
    ]);
    assert_eq!(busy.status.code(), Some(1));
    let err = String::from_utf8(busy.stderr).unwrap();
    assert!(err.contains("cannot bind metrics endpoint"), "{err}");
    drop(held);

    let path = temp("metrics-bad.toml");
    std::fs::write(&path, "[output.metrics]\nlisten = \"nope\"\n").unwrap();
    let check = hnids(&["config", "check", path.to_str().unwrap()]);
    assert_eq!(check.status.code(), Some(1));
    std::fs::remove_file(path).unwrap();
    let _ = std::fs::remove_file(inv);
}

#[test]
fn paced_replay_serves_metrics_then_exits() {
    let inv = temp("inv-metrics.json");
    let alerts = temp("metrics-alerts.jsonl");
    let mut last_err = String::new();
    for _ in 0..8 {
        let addr = free_listen();
        let mut child = Command::new(env!("CARGO_BIN_EXE_hnids"))
            .args([
                "replay",
                &fixture("mixed.pcapng"),
                "--inventory",
                inv.to_str().unwrap(),
                "-o",
                alerts.to_str().unwrap(),
                "--metrics",
                &addr,
                "--speed",
                "4",
                "--min-severity",
                "critical",
                "--quiet",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(20);
        let mut body = None;
        while Instant::now() < deadline {
            if let Some(text) = scrape(&addr) {
                let captured = metric_value(&text, "hnids_packets_captured_total").unwrap_or(0);
                let new_device = text.lines().find_map(|line| {
                    line.trim()
                        .strip_prefix(
                            "hnids_alerts_total{detector=\"inventory\",kind=\"new_device\",severity=\"medium\"} ",
                        )?
                        .parse::<u64>()
                        .ok()
                });
                if captured > 0 && new_device.unwrap_or(0) > 0 {
                    body = Some(text);
                    break;
                }
            }
            if child.try_wait().unwrap().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }

        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline + Duration::from_secs(10) {
                let _ = child.kill();
                panic!("replay with --metrics did not exit");
            }
            thread::sleep(Duration::from_millis(50));
        };

        if !status.success() {
            let mut stderr = String::new();
            if let Some(mut pipe) = child.stderr.take() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            last_err = stderr;
            if last_err.contains("cannot bind metrics endpoint") {
                continue;
            }
            panic!("replay failed: {last_err}");
        }

        let body = body.expect("metrics endpoint was not reachable during paced replay");
        assert!(body.contains("HTTP/1.1 200"), "{body}");
        assert!(body.contains("# TYPE hnids_packets_captured_total counter"));
        assert!(body.contains("independent of --min-severity"));
        assert!(metric_value(&body, "hnids_packets_captured_total").unwrap() > 0);
        assert_eq!(metric_value(&body, "hnids_parse_errors_total"), Some(0));
        assert!(metric_value(&body, "hnids_inventory_devices").unwrap() > 0);
        assert!(
            body.contains(
                "hnids_alerts_total{detector=\"inventory\",kind=\"new_device\",severity=\"medium\"}"
            ),
            "{body}"
        );
        assert!(body.contains("hnids_build_info{version=\""));
        assert!(
            scrape(&addr).is_none(),
            "metrics endpoint still accepted connections after replay ended"
        );
        let _ = std::fs::remove_file(&inv);
        let _ = std::fs::remove_file(&alerts);
        return;
    }
    panic!("could not bind a free metrics port: {last_err}");
}
