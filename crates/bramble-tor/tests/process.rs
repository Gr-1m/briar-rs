#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bramble_tor::{TorProcess, TorProcessConfig};

fn temp_dir() -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "bramble-tor-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&path).unwrap();
    path
}

#[test]
fn process_manager_starts_bootstraps_and_adds_onion() {
    let dir = temp_dir();
    let script = dir.join("fake-tor.py");
    fs::write(
        &script,
        r#"#!/usr/bin/env python3
import os, socket, sys, json
args = sys.argv[1:]
def value(name):
    return args[args.index(name) + 1]
control = value("--ControlPort").rsplit(":", 1)[1]
cookie = value("--CookieAuthFile")
open(cookie, "wb").write(b"0123456789abcdef0123456789abcdef")
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(control)))
s.listen(4)
while True:
    conn, _ = s.accept()
    f = conn.makefile("rwb", buffering=0)
    f.write(b"250-PROTOCOLINFO 1\r\n250-AUTH METHODS=COOKIE COOKIEFILE=\"" + cookie.encode() + b"\"\r\n250 OK\r\n")
    line = f.readline().decode()
    if not line:
        conn.close()
        continue
    assert line.startswith("AUTHENTICATE "), line
    f.write(b"250 OK\r\n")
    break
while True:
    line = f.readline().decode()
    if not line:
        break
    if line.startswith("GETINFO status/bootstrap-phase"):
        f.write(b"250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=done\r\n250 OK\r\n")
    elif line.startswith("ADD_ONION"):
        f.write(b"250-ServiceID=fakeonion\r\n250-PrivateKey=ED25519-V3:fake\r\n250 OK\r\n")
    elif line.startswith("DEL_ONION"):
        f.write(b"250 OK\r\n")
    else:
        f.write(b"250 OK\r\n")
"#,
    )
    .unwrap();
    let mut permissions = fs::metadata(&script).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&script, permissions).unwrap();

    let socks = free_port();
    let control = free_port();
    let config = TorProcessConfig {
        binary: script,
        data_dir: dir.join("data"),
        socks_port: socks,
        control_port: control,
        bootstrap_timeout: Duration::from_secs(10),
    };
    let mut process = TorProcess::spawn(&config).unwrap();
    assert_eq!(process.socks_config().proxy.port(), socks);
    let service = process.add_onion(8080).unwrap();
    assert_eq!(service.service_id, "fakeonion");
    process.remove_onion("fakeonion").unwrap();
    process.stop();
    fs::remove_dir_all(dir).unwrap();
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}
