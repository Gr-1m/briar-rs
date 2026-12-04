use std::io::Cursor;

use bramble_transport::record::{
    Record, RecordReader, RecordWriter, MAX_RECORD_PAYLOAD_BYTES, RECORD_HEADER_BYTES,
};
use bramble_transport::Error;

fn header(version: u8, record_type: u8, payload_len: u16) -> [u8; 4] {
    let len = payload_len.to_be_bytes();
    [version, record_type, len[0], len[1]]
}

fn record(payload: Vec<u8>) -> Record {
    Record::new(1, 2, payload).unwrap()
}

#[test]
fn record_accepts_max_payload_and_rejects_more() {
    assert_eq!(MAX_RECORD_PAYLOAD_BYTES, 48 * 1024);
    assert_eq!(RECORD_HEADER_BYTES, 4);
    assert!(Record::new(1, 2, vec![0; MAX_RECORD_PAYLOAD_BYTES]).is_ok());
    assert!(matches!(
        Record::new(1, 2, vec![0; MAX_RECORD_PAYLOAD_BYTES + 1]),
        Err(Error::PayloadTooLarge)
    ));
}

#[test]
fn reads_empty_payload() {
    let bytes = header(1, 2, 0);
    let mut reader = RecordReader::new(Cursor::new(bytes));
    let record = reader.read_record().unwrap();
    assert_eq!(record.protocol_version(), 1);
    assert_eq!(record.record_type(), 2);
    assert_eq!(record.payload(), &[]);
}

#[test]
fn reads_max_length_payload() {
    let payload = vec![0xA5; MAX_RECORD_PAYLOAD_BYTES];
    let mut bytes = header(1, 2, MAX_RECORD_PAYLOAD_BYTES as u16).to_vec();
    bytes.extend_from_slice(&payload);
    let mut reader = RecordReader::new(Cursor::new(bytes));
    assert_eq!(reader.read_record().unwrap().payload(), payload);
}

#[test]
fn rejects_payload_length_over_limit() {
    let bytes = header(1, 2, (MAX_RECORD_PAYLOAD_BYTES + 1) as u16);
    let mut reader = RecordReader::new(Cursor::new(bytes));
    assert!(matches!(reader.read_record(), Err(Error::PayloadTooLarge)));
}

#[test]
fn rejects_truncated_header_and_payload() {
    for bytes in [
        vec![],
        vec![1],
        vec![1, 2],
        vec![1, 2, 0],
        header(1, 2, 1).to_vec(),
    ] {
        let mut reader = RecordReader::new(Cursor::new(bytes));
        assert!(matches!(reader.read_record(), Err(Error::UnexpectedEof)));
    }
}

#[test]
fn read_record_matching_returns_none_on_clean_eof() {
    let mut reader = RecordReader::new(Cursor::new(Vec::<u8>::new()));
    assert!(matches!(
        reader.read_record_matching(|_| true, |_| true),
        Ok(None)
    ));
}

#[test]
fn read_record_matching_accepts_ignores_and_rejects() {
    let payload = vec![0x42; 123];
    let mut bytes = Vec::new();
    for (version, record_type) in [(0, 0), (0, 2), (0, 1)] {
        bytes.extend_from_slice(&header(version, record_type, payload.len() as u16));
        bytes.extend_from_slice(&payload);
    }
    let mut reader = RecordReader::new(Cursor::new(bytes));

    let accept =
        |r: &Record| r.protocol_version() == 0 && (r.record_type() == 0 || r.record_type() == 1);
    let ignore = |r: &Record| r.protocol_version() == 0 && r.record_type() == 2;

    assert_eq!(
        reader
            .read_record_matching(accept, ignore)
            .unwrap()
            .unwrap()
            .record_type(),
        0
    );
    assert_eq!(
        reader
            .read_record_matching(accept, ignore)
            .unwrap()
            .unwrap()
            .record_type(),
        1
    );
    assert!(matches!(
        reader.read_record_matching(accept, ignore),
        Ok(None)
    ));
}

#[test]
fn read_record_matching_rejects_unexpected_record() {
    let payload = vec![0x42; 123];
    let mut bytes = Vec::new();
    for (version, record_type) in [(0, 0), (1, 0)] {
        bytes.extend_from_slice(&header(version, record_type, payload.len() as u16));
        bytes.extend_from_slice(&payload);
    }
    let mut reader = RecordReader::new(Cursor::new(bytes));
    let accept = |r: &Record| r.protocol_version() == 0;
    let ignore = |r: &Record| r.protocol_version() == 0;
    assert_eq!(
        reader
            .read_record_matching(accept, ignore)
            .unwrap()
            .unwrap()
            .protocol_version(),
        0
    );
    assert!(matches!(
        reader.read_record_matching(accept, ignore),
        Err(Error::UnexpectedRecord)
    ));
}

#[test]
fn accept_wins_if_both_predicates_match() {
    let bytes = [header(0, 0, 0)].concat();
    let mut reader = RecordReader::new(Cursor::new(bytes));
    assert!(reader
        .read_record_matching(|_| true, |_| true)
        .unwrap()
        .is_some());
}

#[test]
fn writer_encodes_header_and_tracks_bytes() {
    let mut writer = RecordWriter::new(Vec::new());
    let payload = vec![0x11, 0x22, 0x33];
    writer.write_record(&record(payload.clone())).unwrap();
    assert_eq!(
        writer.bytes_written(),
        (RECORD_HEADER_BYTES + payload.len()) as u64
    );
    let out = writer.into_inner();
    assert_eq!(out[0], 1);
    assert_eq!(out[1], 2);
    assert_eq!(u16::from_be_bytes([out[2], out[3]]), payload.len() as u16);
    assert_eq!(&out[4..], payload.as_slice());
}

#[test]
fn writer_round_trips_empty_and_max_payload() {
    for payload in [Vec::new(), vec![0xAB; MAX_RECORD_PAYLOAD_BYTES]] {
        let mut writer = RecordWriter::new(Vec::new());
        writer.write_record(&record(payload.clone())).unwrap();
        let bytes = writer.into_inner();
        let mut reader = RecordReader::new(Cursor::new(bytes));
        assert_eq!(reader.read_record().unwrap().payload(), payload);
    }
}

#[test]
fn writer_flush_flushes_underlying_writer() {
    struct FlushCounter(Vec<u8>, bool);
    impl std::io::Write for FlushCounter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.1 = true;
            Ok(())
        }
    }
    let mut writer = RecordWriter::new(FlushCounter(Vec::new(), false));
    writer.flush().unwrap();
    assert!(writer.into_inner().1);
}

#[test]
fn rejects_max_u16_header_length() {
    let bytes = header(1, 2, u16::MAX);
    let mut reader = RecordReader::new(Cursor::new(bytes));
    assert!(matches!(reader.read_record(), Err(Error::PayloadTooLarge)));
}
