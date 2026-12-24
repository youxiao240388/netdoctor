use serde_json::Value;
use std::net::TcpListener;
use std::process::Command;

fn netdoctor() -> Command {
    Command::new(env!("CARGO_BIN_EXE_netdoctor"))
}

fn closed_local_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind temporary port");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);
    port
}

#[test]
fn help_lists_core_commands() {
    let output = netdoctor().arg("--help").output().expect("run --help");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    for name in ["doctor", "ping", "tcp", "dns", "https", "iface", "version"] {
        assert!(
            stdout.contains(name),
            "help missing command {name}: {stdout}"
        );
    }
}

#[test]
fn version_command_matches_cargo_version() {
    let output = netdoctor().arg("version").output().expect("run version");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout.trim(),
        format!("netdoctor {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn unknown_flag_is_usage_error_exit_code_2() {
    let output = netdoctor()
        .args(["ping", "127.0.0.1", "--definitely-not-a-flag"])
        .output()
        .expect("run with unknown flag");
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn tcp_reaches_local_listener() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let port = listener.local_addr().expect("local addr").port();
    let worker = std::thread::spawn(move || {
        let _ = listener.accept();
    });

    let output = netdoctor()
        .args([
            "tcp",
            "127.0.0.1",
            &port.to_string(),
            "--count",
            "1",
            "--timeout-ms",
            "2000",
            "--json",
        ])
        .output()
        .expect("run tcp");
    let _ = worker.join();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("valid json");
    assert_eq!(value["connected"], 1);
    assert_eq!(value["sent"], 1);
    assert_eq!(value["port"], port);
    assert_eq!(value["target"], "127.0.0.1");
}

#[test]
fn tcp_closed_port_exits_1() {
    let port = closed_local_port();
    let output = netdoctor()
        .args([
            "tcp",
            "127.0.0.1",
            &port.to_string(),
            "--count",
            "1",
            "--timeout-ms",
            "300",
            "--json",
        ])
        .output()
        .expect("run tcp");
    assert_eq!(output.status.code(), Some(1));
    let value: Value = serde_json::from_slice(&output.stdout).expect("valid json");
    assert_eq!(value["connected"], 0);
    assert_eq!(value["success_percent"], 0.0);
}

#[cfg(windows)]
#[test]
fn ping_loopback_returns_reply_without_admin() {
    let output = netdoctor()
        .args([
            "ping",
            "127.0.0.1",
            "--count",
            "1",
            "--interval-ms",
            "0",
            "--timeout-ms",
            "1000",
            "--json",
        ])
        .output()
        .expect("run ping");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("valid json");
    assert_eq!(value["sent"], 1);
    assert_eq!(value["received"], 1);
    assert_eq!(value["loss_percent"], 0.0);
    assert!(value["min_ms"].is_number());
}

#[cfg(windows)]
#[test]
fn doctor_closed_port_is_fail_and_skips_https() {
    let port = closed_local_port();
    let output = netdoctor()
        .args([
            "doctor",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--count",
            "1",
            "--timeout-ms",
            "300",
            "--json",
        ])
        .output()
        .expect("run doctor");
    assert_eq!(output.status.code(), Some(1));
    let value: Value = serde_json::from_slice(&output.stdout).expect("valid json");
    assert_eq!(value["status"], "fail");
    assert_eq!(value["target"], "127.0.0.1");
    assert_eq!(value["port"], port);
    let steps = value["steps"].as_array().expect("steps array");
    let ids: Vec<&str> = steps
        .iter()
        .map(|s| s["id"].as_str().expect("step id"))
        .collect();
    assert_eq!(ids, ["local", "dns", "ping", "tcp", "https"]);
    assert_eq!(value["steps"][4]["status"], "skip");
    let conclusion = value["conclusion"].as_str().unwrap_or_default();
    assert!(conclusion.contains("TCP"), "conclusion: {conclusion}");
}

#[cfg(windows)]
#[test]
fn doctor_writes_markdown_report() {
    let port = closed_local_port();
    let dir = std::env::temp_dir();
    let path = dir.join(format!("netdoctor-test-report-{}.md", std::process::id()));
    let _ = std::fs::remove_file(&path);

    let output = netdoctor()
        .args([
            "doctor",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--count",
            "1",
            "--timeout-ms",
            "300",
            "--report",
            path.to_str().expect("utf8 temp path"),
            "--json",
        ])
        .output()
        .expect("run doctor");
    assert_eq!(output.status.code(), Some(1));
    let value: Value = serde_json::from_slice(&output.stdout).expect("valid json");
    assert_eq!(
        value["report_file"].as_str(),
        Some(path.to_string_lossy().as_ref())
    );
    let text = std::fs::read_to_string(&path).expect("report file written");
    assert!(text.contains("# netdoctor 网络体检报告"));
    assert!(text.contains("## 结论"));
    assert!(text.contains("| 检查项 | 状态 | 耗时(ms) | 说明 |"));
    assert!(text.contains("```json"));
    let _ = std::fs::remove_file(&path);
}
