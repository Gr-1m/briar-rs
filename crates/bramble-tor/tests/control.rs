use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use bramble_tor::{socks5_connect, Socks5Config, TorAuth, TorConfig, TorController};

fn read_line(reader: &mut BufReader<TcpStream>) -> String {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    line.trim_end().to_owned()
}

#[test]
fn controller_authenticates_and_manages_onion() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let control = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        writer
            .write_all(
                b"250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n\
                  250-VERSION Tor=\"0.4.8\"\r\n250 OK\r\n",
            )
            .unwrap();
        assert_eq!(read_line(&mut reader), "AUTHENTICATE");
        writer.write_all(b"250 OK\r\n").unwrap();
        let add = read_line(&mut reader);
        assert!(add.starts_with("ADD_ONION NEW:ED25519-V3"));
        assert!(add.contains("Port=80,127.0.0.1:8080"));
        writer
            .write_all(
                b"250-ServiceID=exampleonion\r\n\
                  250-PrivateKey=ED25519-V3:secret\r\n250 OK\r\n",
            )
            .unwrap();
        assert_eq!(read_line(&mut reader), "DEL_ONION exampleonion");
        writer.write_all(b"250 OK\r\n").unwrap();
    });

    let config = TorConfig {
        control,
        socks: control,
        auth: TorAuth::Null,
        timeout: Duration::from_secs(5),
    };
    let mut controller = TorController::connect(&config).unwrap();
    let service = controller.add_onion(8080).unwrap();
    assert_eq!(service.service_id, "exampleonion");
    assert_eq!(service.private_key.as_deref(), Some("ED25519-V3:secret"));
    controller.remove_onion("exampleonion").unwrap();
    server.join().unwrap();
}

#[test]
fn controller_sends_password_authentication() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let control = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        writer
            .write_all(b"250-PROTOCOLINFO 1\r\n250-AUTH METHODS=HASHEDPASSWORD\r\n250 OK\r\n")
            .unwrap();
        assert_eq!(read_line(&mut reader), "AUTHENTICATE \"pa\\\"ss\"");
        writer.write_all(b"250 OK\r\n").unwrap();
    });
    let config = TorConfig {
        control,
        socks: control,
        auth: TorAuth::Password("pa\"ss".into()),
        timeout: Duration::from_secs(5),
    };
    TorController::connect(&config).unwrap();
    server.join().unwrap();
}

#[test]
fn socks5_connects_and_echoes() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut greeting = [0u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [0x05, 0x01, 0x00]);
        stream.write_all(&[0x05, 0x00]).unwrap();
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).unwrap();
        assert_eq!(&header[..4], &[0x05, 0x01, 0x00, 0x03]);
        let mut host = vec![0u8; usize::from(header[4])];
        stream.read_exact(&mut host).unwrap();
        assert_eq!(host, b"example.onion");
        let mut port = [0u8; 2];
        stream.read_exact(&mut port).unwrap();
        assert_eq!(u16::from_be_bytes(port), 443);
        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90])
            .unwrap();
        let mut payload = [0u8; 4];
        stream.read_exact(&mut payload).unwrap();
        assert_eq!(&payload, b"ping");
        stream.write_all(b"pong").unwrap();
    });

    let mut stream = socks5_connect(&Socks5Config::new(proxy), "example.onion", 443).unwrap();
    stream.write_all(b"ping").unwrap();
    let mut response = [0u8; 4];
    stream.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"pong");
    server.join().unwrap();
}
