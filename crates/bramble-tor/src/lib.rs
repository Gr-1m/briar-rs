//! Tor control-port and SOCKS5 building blocks for Bramble transports.
//!
//! The crate deliberately does not bundle or launch a Tor binary. The platform
//! adapter owns the Tor process (or an Arti-equivalent), then passes the
//! control and SOCKS endpoints to these clients. This keeps process lifecycle
//! and packaging out of the protocol crate.
#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Errors returned by the Tor control or SOCKS clients.
#[derive(Debug)]
pub enum TorError {
    Io(io::Error),
    Protocol(String),
    Authentication(String),
    Service(String),
}

impl fmt::Display for TorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "tor io error: {error}"),
            Self::Protocol(error) => write!(f, "tor protocol error: {error}"),
            Self::Authentication(error) => write!(f, "tor authentication error: {error}"),
            Self::Service(error) => write!(f, "tor service error: {error}"),
        }
    }
}

impl std::error::Error for TorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for TorError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Authentication accepted by a Tor control port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TorAuth {
    /// `AUTHENTICATE` with no credentials, for a control port with `NULL`
    /// authentication.
    Null,
    /// `AUTHENTICATE "password"`.
    Password(String),
    /// `AUTHENTICATE <hex cookie>` using Tor's `COOKIE` method.
    CookieFile(PathBuf),
}

/// Configuration for a running Tor process.
#[derive(Clone, Debug)]
pub struct TorConfig {
    pub control: SocketAddr,
    pub socks: SocketAddr,
    pub auth: TorAuth,
    pub timeout: Duration,
}

impl TorConfig {
    pub fn new(control: SocketAddr, socks: SocketAddr) -> Self {
        Self {
            control,
            socks,
            auth: TorAuth::Null,
            timeout: Duration::from_secs(30),
        }
    }
}

/// A hidden service created through `ADD_ONION`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HiddenService {
    pub service_id: String,
    pub private_key: Option<String>,
}

/// Minimal Tor control-port client.
pub struct TorController {
    stream: BufReader<TcpStream>,
}

impl TorController {
    /// Connects to the control port and authenticates.
    pub fn connect(config: &TorConfig) -> Result<Self, TorError> {
        let stream = TcpStream::connect_timeout(&config.control, config.timeout)?;
        stream.set_read_timeout(Some(config.timeout))?;
        stream.set_write_timeout(Some(config.timeout))?;
        let mut controller = Self {
            stream: BufReader::new(stream),
        };
        let greeting = controller.read_reply()?;
        if !greeting.starts_with("PROTOCOLINFO") {
            return Err(TorError::Protocol(format!(
                "unexpected control greeting: {greeting}"
            )));
        }
        match &config.auth {
            TorAuth::Null => controller.command("AUTHENTICATE")?,
            TorAuth::Password(password) => {
                controller.command(&format!("AUTHENTICATE \"{}\"", escape_quoted(password)))?
            }
            TorAuth::CookieFile(path) => {
                let cookie = fs::read(path).map_err(TorError::Io)?;
                controller.command(&format!("AUTHENTICATE {}", hex(&cookie)))?
            }
        }
        .ok_or_else(|| TorError::Authentication("control port rejected authentication".into()))?;
        Ok(controller)
    }

    /// Creates an ED25519 hidden service pointing at `local_port`.
    ///
    /// The returned service ID can be published as `.onion`; the private key
    /// must be persisted by the platform when the service should survive a
    /// Tor restart.
    pub fn add_onion(&mut self, local_port: u16) -> Result<HiddenService, TorError> {
        let command =
            format!("ADD_ONION NEW:ED25519-V3 Flags=Detach Port=80,127.0.0.1:{local_port}");
        let reply = self
            .command(&command)?
            .ok_or_else(|| TorError::Service("ADD_ONION was rejected".into()))?;
        let mut service_id = None;
        let mut private_key = None;
        for line in reply.lines() {
            if let Some(value) = line.strip_prefix("ServiceID=") {
                service_id = Some(value.to_owned());
            } else if let Some(value) = line.strip_prefix("PrivateKey=") {
                private_key = Some(value.to_owned());
            }
        }
        let service_id = service_id
            .ok_or_else(|| TorError::Service("ADD_ONION returned no ServiceID".into()))?;
        Ok(HiddenService {
            service_id,
            private_key,
        })
    }

    /// Queries a Tor control `GETINFO` key.
    pub fn get_info(&mut self, key: &str) -> Result<String, TorError> {
        self.command(&format!("GETINFO {key}"))?
            .ok_or_else(|| TorError::Service(format!("GETINFO {key} was rejected")))
    }

    /// Polls the bootstrap phase until Tor reports 100 percent or times out.
    pub fn wait_for_bootstrap(&mut self, timeout: Duration) -> Result<(), TorError> {
        let deadline = Instant::now() + timeout;
        loop {
            let phase = self.get_info("status/bootstrap-phase")?;
            if bootstrap_progress(&phase) == Some(100) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(TorError::Service(format!(
                    "Tor did not bootstrap before timeout: {phase}"
                )));
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    /// Removes a hidden service created by [`Self::add_onion`].
    pub fn remove_onion(&mut self, service_id: &str) -> Result<(), TorError> {
        let command = format!("DEL_ONION {}", service_id);
        if self.command(&command)?.is_none() {
            return Err(TorError::Service(format!(
                "DEL_ONION {service_id} was rejected"
            )));
        }
        Ok(())
    }

    /// Sends a command and returns the joined payload of a `250` reply.
    fn command(&mut self, command: &str) -> Result<Option<String>, TorError> {
        write!(self.stream.get_mut(), "{command}\r\n")?;
        self.stream.get_mut().flush()?;
        match self.read_reply() {
            Ok(reply) => Ok(Some(reply)),
            Err(TorError::Protocol(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }
    fn read_reply(&mut self) -> Result<String, TorError> {
        loop {
            let mut lines = Vec::new();
            let mut success = None;
            loop {
                let mut line = String::new();
                let read = self.stream.read_line(&mut line)?;
                if read == 0 {
                    return Err(TorError::Protocol("control connection closed".into()));
                }
                let line = line.trim_end_matches(['\r', '\n']).to_owned();
                if line.len() < 4 {
                    return Err(TorError::Protocol(format!("short control line: {line}")));
                }
                let code = &line[..3];
                let separator = line.as_bytes().get(3).copied();
                let payload = line[4..].to_owned();
                if code.starts_with('6') {
                    // Async event; consume its full (possibly multiline) reply.
                    if separator == Some(b' ') {
                        break;
                    }
                    continue;
                }
                if success.is_none() {
                    success = Some(code.starts_with('2'));
                }
                lines.push(payload);
                match separator {
                    Some(b' ') => break,
                    Some(b'-') => continue,
                    _ => return Err(TorError::Protocol(format!("bad control separator: {line}"))),
                }
            }
            if let Some(success) = success {
                if success {
                    return Ok(lines.join("\n"));
                }
                return Err(TorError::Protocol(lines.join("\n")));
            }
            // Only events were consumed; read the next command reply.
        }
    }
}

/// SOCKS5 client used to reach `.onion` services through Tor.
#[derive(Clone, Debug)]
pub struct Socks5Config {
    pub proxy: SocketAddr,
    pub username: Option<String>,
    pub password: Option<String>,
    pub timeout: Duration,
}

impl Socks5Config {
    pub fn new(proxy: SocketAddr) -> Self {
        Self {
            proxy,
            username: None,
            password: None,
            timeout: Duration::from_secs(30),
        }
    }
}

/// Opens a TCP stream to `host:port` through a SOCKS5 proxy.
pub fn socks5_connect(config: &Socks5Config, host: &str, port: u16) -> Result<TcpStream, TorError> {
    if host.is_empty() || host.len() > 255 {
        return Err(TorError::Protocol("invalid socks host".into()));
    }
    let mut stream = TcpStream::connect_timeout(&config.proxy, config.timeout)?;
    stream.set_read_timeout(Some(config.timeout))?;
    stream.set_write_timeout(Some(config.timeout))?;

    let use_auth = config.username.is_some() || config.password.is_some();
    stream.write_all(if use_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    })?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method)?;
    if method[0] != 0x05 {
        return Err(TorError::Protocol("not a SOCKS5 proxy".into()));
    }
    match method[1] {
        0x00 => {}
        0x02 => {
            let username = config.username.as_deref().unwrap_or("");
            let password = config.password.as_deref().unwrap_or("");
            if username.len() > 255 || password.len() > 255 {
                return Err(TorError::Authentication(
                    "SOCKS5 credentials exceed 255 bytes".into(),
                ));
            }
            let mut request = Vec::with_capacity(3 + username.len() + password.len());
            request.push(0x01);
            request.push(username.len() as u8);
            request.extend_from_slice(username.as_bytes());
            request.push(password.len() as u8);
            request.extend_from_slice(password.as_bytes());
            stream.write_all(&request)?;
            let mut response = [0u8; 2];
            stream.read_exact(&mut response)?;
            if response[1] != 0x00 {
                return Err(TorError::Authentication(
                    "SOCKS5 username/password rejected".into(),
                ));
            }
        }
        0xff => {
            return Err(TorError::Authentication(
                "SOCKS5 proxy accepted no authentication method".into(),
            ))
        }
        other => {
            return Err(TorError::Authentication(format!(
                "SOCKS5 proxy requires unsupported method {other}"
            )))
        }
    }

    let mut request = Vec::with_capacity(7 + host.len());
    request.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host.len() as u8]);
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request)?;

    let mut header = [0u8; 4];
    stream.read_exact(&mut header)?;
    if header[0] != 0x05 {
        return Err(TorError::Protocol("bad SOCKS5 reply version".into()));
    }
    if header[1] != 0x00 {
        return Err(TorError::Protocol(format!(
            "SOCKS5 connect failed with code {}",
            header[1]
        )));
    }
    match header[3] {
        0x01 => {
            let mut address = [0u8; 4];
            stream.read_exact(&mut address)?;
        }
        0x04 => {
            let mut address = [0u8; 16];
            stream.read_exact(&mut address)?;
        }
        0x03 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length)?;
            let mut address = vec![0u8; usize::from(length[0])];
            stream.read_exact(&mut address)?;
        }
        other => {
            return Err(TorError::Protocol(format!(
                "unknown SOCKS5 address type {other}"
            )))
        }
    }
    let mut port = [0u8; 2];
    stream.read_exact(&mut port)?;
    Ok(stream)
}

/// Resolves a host and opens a SOCKS5 stream, accepting `host:port` input.
pub fn socks5_connect_addr(config: &Socks5Config, address: &str) -> Result<TcpStream, TorError> {
    let (host, port) = address
        .rsplit_once(':')
        .ok_or_else(|| TorError::Protocol("expected host:port".into()))?;
    let port: u16 = port
        .parse()
        .map_err(|_| TorError::Protocol("invalid port".into()))?;
    socks5_connect(config, host, port)
}

/// Configuration for a Tor process owned by the platform adapter.
#[derive(Clone, Debug)]
pub struct TorProcessConfig {
    pub binary: PathBuf,
    pub data_dir: PathBuf,
    pub socks_port: u16,
    pub control_port: u16,
    pub bootstrap_timeout: Duration,
}

impl TorProcessConfig {
    pub fn new(
        binary: impl Into<PathBuf>,
        data_dir: impl Into<PathBuf>,
        socks_port: u16,
        control_port: u16,
    ) -> Self {
        Self {
            binary: binary.into(),
            data_dir: data_dir.into(),
            socks_port,
            control_port,
            bootstrap_timeout: Duration::from_secs(120),
        }
    }
}

/// Owns a `tor` child process and its authenticated control connection.
pub struct TorProcess {
    child: Option<Child>,
    controller: TorController,
    cookie_file: PathBuf,
    socks: SocketAddr,
    timeout: Duration,
}

impl TorProcess {
    /// Starts Tor, waits for its control port and full bootstrap, then
    /// authenticates with the generated cookie file.
    pub fn spawn(config: &TorProcessConfig) -> Result<Self, TorError> {
        fs::create_dir_all(&config.data_dir)?;
        let cookie_file = config.data_dir.join("control_auth_cookie");
        let log_file = config.data_dir.join("tor.log");
        let mut child = Command::new(&config.binary)
            .arg("--DataDirectory")
            .arg(&config.data_dir)
            .arg("--SocksPort")
            .arg(format!("127.0.0.1:{}", config.socks_port))
            .arg("--ControlPort")
            .arg(format!("127.0.0.1:{}", config.control_port))
            .arg("--CookieAuthentication")
            .arg("1")
            .arg("--CookieAuthFile")
            .arg(&cookie_file)
            .arg("--Log")
            .arg(format!("notice file {}", log_file.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(TorError::Io)?;

        let control = SocketAddr::from(([127, 0, 0, 1], config.control_port));
        let deadline = Instant::now() + config.bootstrap_timeout;
        loop {
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(TorError::Service("Tor control port did not open".into()));
            }
            if let Ok(stream) = TcpStream::connect_timeout(&control, Duration::from_millis(250)) {
                drop(stream);
                break;
            }
            if let Ok(Some(status)) = child.try_wait() {
                return Err(TorError::Service(format!(
                    "Tor exited before opening its control port: {status}"
                )));
            }
            thread::sleep(Duration::from_millis(100));
        }

        let tor_config = TorConfig {
            control,
            socks: SocketAddr::from(([127, 0, 0, 1], config.socks_port)),
            auth: TorAuth::CookieFile(cookie_file.clone()),
            timeout: Duration::from_secs(30),
        };
        let mut controller = match TorController::connect(&tor_config) {
            Ok(controller) => controller,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        };
        if let Err(error) = controller.wait_for_bootstrap(config.bootstrap_timeout) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }

        Ok(Self {
            child: Some(child),
            controller,
            cookie_file,
            socks: tor_config.socks,
            timeout: tor_config.timeout,
        })
    }

    /// SOCKS endpoint used by the Tor client.
    pub fn socks_config(&self) -> Socks5Config {
        let mut config = Socks5Config::new(self.socks);
        config.timeout = self.timeout;
        config
    }

    pub fn add_onion(&mut self, local_port: u16) -> Result<HiddenService, TorError> {
        self.controller.add_onion(local_port)
    }

    pub fn remove_onion(&mut self, service_id: &str) -> Result<(), TorError> {
        self.controller.remove_onion(service_id)
    }

    /// Cookie file generated by Tor, useful for diagnostics.
    pub fn cookie_file(&self) -> &Path {
        &self.cookie_file
    }

    /// Stops the child process and waits for it to exit.
    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for TorProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[usize::from(byte >> 4)] as char);
        output.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    output
}

fn bootstrap_progress(phase: &str) -> Option<u8> {
    phase
        .split_whitespace()
        .find_map(|part| part.strip_prefix("PROGRESS="))
        .and_then(|value| value.parse().ok())
}

fn escape_quoted(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Convenience wrapper for resolving a control endpoint from a string.
pub fn resolve_endpoint(endpoint: &str) -> Result<SocketAddr, TorError> {
    endpoint
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| TorError::Protocol(format!("could not resolve {endpoint}")))
}
