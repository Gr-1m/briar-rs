use std::io::Cursor;

use bramble_sync::{
    record_types, Ack, Error, GroupFactory, MessageFactory, MessageId, Offer, Priority, Request,
    SyncRecordReader, SyncRecordWriter, Versions, MAX_MESSAGE_BODY_LENGTH, MAX_MESSAGE_IDS,
    MAX_MESSAGE_LENGTH, MAX_SUPPORTED_VERSIONS, MESSAGE_HEADER_LENGTH, PRIORITY_NONCE_BYTES,
    PROTOCOL_VERSION,
};
use bramble_transport::record::{Record, RecordWriter};

fn id(start: u8) -> MessageId {
    let mut bytes = [0u8; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = start.wrapping_add(i as u8);
    }
    MessageId::from_bytes(bytes)
}

fn write_raw_record(version: u8, record_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut writer = RecordWriter::new(Vec::new());
    writer
        .write_record(&Record::new(version, record_type, payload.to_vec()).unwrap())
        .unwrap();
    writer.into_inner()
}

fn sync_reader(bytes: Vec<u8>) -> SyncRecordReader<Cursor<Vec<u8>>> {
    SyncRecordReader::new(Cursor::new(bytes))
}

#[test]
fn constants_match_bramble() {
    assert_eq!(PROTOCOL_VERSION, 0);
    assert_eq!(MAX_MESSAGE_BODY_LENGTH, 32 * 1024);
    assert_eq!(MESSAGE_HEADER_LENGTH, 40);
    assert_eq!(MAX_MESSAGE_LENGTH, 40 + 32 * 1024);
    assert_eq!(MAX_MESSAGE_IDS, 1536);
    assert_eq!(MAX_SUPPORTED_VERSIONS, 10);
    assert_eq!(PRIORITY_NONCE_BYTES, 16);
    assert_eq!(record_types::ACK, 0);
    assert_eq!(record_types::MESSAGE, 1);
    assert_eq!(record_types::OFFER, 2);
    assert_eq!(record_types::REQUEST, 3);
    assert_eq!(record_types::VERSIONS, 4);
    assert_eq!(record_types::PRIORITY, 5);
}

#[test]
fn writer_encodes_ack_offer_and_request() {
    let ids = vec![id(0), id(32)];
    let mut writer = SyncRecordWriter::new(Vec::new());
    writer.write_ack(&Ack::new(ids.clone())).unwrap();
    writer.write_offer(&Offer::new(ids.clone())).unwrap();
    writer.write_request(&Request::new(ids.clone())).unwrap();
    let bytes = writer.into_inner();

    let mut expected_payload = Vec::new();
    for message_id in &ids {
        expected_payload.extend_from_slice(message_id.as_bytes());
    }
    for (index, record_type) in [
        record_types::ACK,
        record_types::OFFER,
        record_types::REQUEST,
    ]
    .into_iter()
    .enumerate()
    {
        let offset = index * (4 + expected_payload.len());
        assert_eq!(bytes[offset], PROTOCOL_VERSION);
        assert_eq!(bytes[offset + 1], record_type);
        assert_eq!(
            u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize,
            expected_payload.len()
        );
        assert_eq!(
            &bytes[offset + 4..offset + 4 + expected_payload.len()],
            expected_payload
        );
    }
}

#[test]
fn writer_encodes_versions_and_priority() {
    let mut writer = SyncRecordWriter::new(Vec::new());
    writer
        .write_versions(&Versions::new(vec![0, 1, 4]))
        .unwrap();
    writer
        .write_priority(&Priority::new([0xAA; PRIORITY_NONCE_BYTES]))
        .unwrap();
    let bytes = writer.into_inner();
    assert_eq!(&bytes[..7], &[0, 4, 0, 3, 0, 1, 4]);
    assert_eq!(
        &bytes[7..],
        &[0, 5, 0, 16]
            .into_iter()
            .chain([0xAA; 16])
            .collect::<Vec<_>>()
    );
}

#[test]
fn writer_encodes_message_raw() {
    let group = GroupFactory::new()
        .create_group(
            &bramble_sync::ClientId::new("org.briarproject.test").unwrap(),
            1,
            b"descriptor",
        )
        .unwrap();
    let message = MessageFactory::new()
        .create_message(group.id(), 1_700_000_000_000, b"hello")
        .unwrap();
    let mut writer = SyncRecordWriter::new(Vec::new());
    writer.write_message(&message).unwrap();
    let bytes = writer.into_inner();
    let raw = MessageFactory::new().raw_message(&message);
    assert_eq!(bytes[0], 0);
    assert_eq!(bytes[1], 1);
    assert_eq!(u16::from_be_bytes([bytes[2], bytes[3]]) as usize, raw.len());
    assert_eq!(&bytes[4..], raw);
}

#[test]
fn writer_rejects_too_many_message_ids() {
    let ids = vec![id(0); MAX_MESSAGE_IDS + 1];
    let mut writer = SyncRecordWriter::new(Vec::new());
    assert!(matches!(
        writer.write_ack(&Ack::new(ids)),
        Err(Error::PayloadTooLarge)
    ));
}

#[test]
fn writer_tracks_bytes_written() {
    let mut writer = SyncRecordWriter::new(Vec::new());
    writer.write_versions(&Versions::new(vec![0])).unwrap();
    assert_eq!(writer.bytes_written(), 5);
}

#[test]
fn reader_reads_all_record_types_in_order() {
    let group = GroupFactory::new()
        .create_group(
            &bramble_sync::ClientId::new("org.briarproject.test").unwrap(),
            1,
            b"descriptor",
        )
        .unwrap();
    let message = MessageFactory::new()
        .create_message(group.id(), 1_700_000_000_000, b"hello")
        .unwrap();
    let ids = vec![id(0), id(32)];
    let mut writer = SyncRecordWriter::new(Vec::new());
    writer.write_ack(&Ack::new(ids.clone())).unwrap();
    writer.write_offer(&Offer::new(ids.clone())).unwrap();
    writer.write_request(&Request::new(ids.clone())).unwrap();
    writer.write_versions(&Versions::new(vec![0, 1])).unwrap();
    writer
        .write_priority(&Priority::new([0x55; PRIORITY_NONCE_BYTES]))
        .unwrap();
    writer.write_message(&message).unwrap();
    let bytes = writer.into_inner();

    let mut reader = sync_reader(bytes);
    assert!(reader.has_ack().unwrap());
    assert_eq!(reader.read_ack().unwrap().message_ids(), &ids);
    assert!(reader.has_offer().unwrap());
    assert_eq!(reader.read_offer().unwrap().message_ids(), &ids);
    assert!(reader.has_request().unwrap());
    assert_eq!(reader.read_request().unwrap().message_ids(), &ids);
    assert!(reader.has_versions().unwrap());
    assert_eq!(
        reader.read_versions().unwrap().supported_versions(),
        &[0, 1]
    );
    assert!(reader.has_priority().unwrap());
    assert_eq!(reader.read_priority().unwrap().nonce(), &[0x55; 16]);
    assert!(reader.has_message().unwrap());
    assert_eq!(reader.read_message().unwrap(), message);
    assert!(reader.eof().unwrap());
    assert!(reader.eof().unwrap());
}

#[test]
fn reader_skips_unknown_current_version_records() {
    let mut bytes = write_raw_record(PROTOCOL_VERSION, 9, b"ignored");
    bytes.extend_from_slice(&write_raw_record(
        PROTOCOL_VERSION,
        record_types::ACK,
        id(0).as_bytes(),
    ));
    let mut reader = sync_reader(bytes);
    assert!(reader.has_ack().unwrap());
    assert_eq!(reader.read_ack().unwrap().message_ids(), &[id(0)]);
    assert!(reader.eof().unwrap());
}

#[test]
fn reader_rejects_unknown_protocol_versions() {
    let bytes = write_raw_record(PROTOCOL_VERSION + 1, record_types::ACK, id(0).as_bytes());
    let mut reader = sync_reader(bytes);
    assert!(matches!(reader.eof(), Err(Error::Format)));
}

#[test]
fn reader_rejects_malformed_id_lists() {
    for payload in [vec![], vec![0u8; 33]] {
        let bytes = write_raw_record(PROTOCOL_VERSION, record_types::ACK, &payload);
        let mut reader = sync_reader(bytes);
        assert!(matches!(reader.read_ack(), Err(Error::Format)));
    }
}

#[test]
fn reader_accepts_max_id_list() {
    let mut payload = Vec::new();
    for i in 0..MAX_MESSAGE_IDS {
        payload.extend_from_slice(id(i as u8).as_bytes());
    }
    let bytes = write_raw_record(PROTOCOL_VERSION, record_types::ACK, &payload);
    let mut reader = sync_reader(bytes);
    assert_eq!(
        reader.read_ack().unwrap().message_ids().len(),
        MAX_MESSAGE_IDS
    );
}

#[test]
fn reader_rejects_malformed_versions_and_priority() {
    for payload in [vec![], vec![0u8; MAX_SUPPORTED_VERSIONS + 1]] {
        let bytes = write_raw_record(PROTOCOL_VERSION, record_types::VERSIONS, &payload);
        let mut reader = sync_reader(bytes);
        assert!(matches!(reader.read_versions(), Err(Error::Format)));
    }
    for payload in [
        vec![0u8; PRIORITY_NONCE_BYTES - 1],
        vec![0u8; PRIORITY_NONCE_BYTES + 1],
    ] {
        let bytes = write_raw_record(PROTOCOL_VERSION, record_types::PRIORITY, &payload);
        let mut reader = sync_reader(bytes);
        assert!(matches!(reader.read_priority(), Err(Error::Format)));
    }
}

#[test]
fn reader_rejects_malformed_messages() {
    // Too short: exactly the header length, no body.
    let payload = vec![0u8; MESSAGE_HEADER_LENGTH];
    let bytes = write_raw_record(PROTOCOL_VERSION, record_types::MESSAGE, &payload);
    let mut reader = sync_reader(bytes);
    assert!(matches!(reader.read_message(), Err(Error::Format)));

    // Too long.
    let payload = vec![0u8; MAX_MESSAGE_LENGTH + 1];
    let bytes = write_raw_record(PROTOCOL_VERSION, record_types::MESSAGE, &payload);
    let mut reader = sync_reader(bytes);
    assert!(matches!(reader.read_message(), Err(Error::Format)));

    // Valid length, but the timestamp has the sign bit set.
    let mut payload = vec![0u8; MESSAGE_HEADER_LENGTH + 1];
    payload[32..40].copy_from_slice(&u64::MAX.to_be_bytes());
    let bytes = write_raw_record(PROTOCOL_VERSION, record_types::MESSAGE, &payload);
    let mut reader = sync_reader(bytes);
    assert!(matches!(reader.read_message(), Err(Error::Format)));
}

#[test]
fn reader_accepts_min_and_max_messages() {
    for body_len in [1, MAX_MESSAGE_BODY_LENGTH] {
        let group = GroupFactory::new()
            .create_group(
                &bramble_sync::ClientId::new("org.briarproject.test").unwrap(),
                1,
                b"descriptor",
            )
            .unwrap();
        let message = MessageFactory::new()
            .create_message(group.id(), 42, &vec![0x42; body_len])
            .unwrap();
        let raw = MessageFactory::new().raw_message(&message);
        let bytes = write_raw_record(PROTOCOL_VERSION, record_types::MESSAGE, &raw);
        let mut reader = sync_reader(bytes);
        assert_eq!(reader.read_message().unwrap(), message);
    }
}

#[test]
fn reading_wrong_type_does_not_consume_the_record() {
    let ids = vec![id(0)];
    let mut writer = SyncRecordWriter::new(Vec::new());
    writer.write_offer(&Offer::new(ids.clone())).unwrap();
    let mut reader = sync_reader(writer.into_inner());
    assert!(matches!(reader.read_ack(), Err(Error::Format)));
    assert_eq!(reader.read_offer().unwrap().message_ids(), &ids);
}

#[test]
fn reader_clean_eof_and_wrong_read() {
    let mut reader = sync_reader(Vec::new());
    assert!(reader.eof().unwrap());
    assert!(!reader.has_ack().unwrap());
    assert!(matches!(reader.read_ack(), Err(Error::Format)));
}

#[test]
fn writer_flush_and_into_inner() {
    let mut writer = SyncRecordWriter::new(Vec::new());
    writer.flush().unwrap();
    let bytes = writer.into_inner();
    assert!(bytes.is_empty());
}

#[test]
fn malformed_ack_is_not_consumed() {
    let mut bytes = write_raw_record(PROTOCOL_VERSION, record_types::ACK, &[]);
    bytes.extend_from_slice(&write_raw_record(
        PROTOCOL_VERSION,
        record_types::ACK,
        id(0).as_bytes(),
    ));
    let mut reader = sync_reader(bytes);
    assert!(matches!(reader.read_ack(), Err(Error::Format)));
    assert!(!reader.eof().unwrap());
    assert!(matches!(reader.read_ack(), Err(Error::Format)));
}

#[test]
fn malformed_message_is_not_consumed() {
    let mut bytes = write_raw_record(
        PROTOCOL_VERSION,
        record_types::MESSAGE,
        &[0u8; MESSAGE_HEADER_LENGTH],
    );
    bytes.extend_from_slice(&write_raw_record(
        PROTOCOL_VERSION,
        record_types::ACK,
        id(0).as_bytes(),
    ));
    let mut reader = sync_reader(bytes);
    assert!(matches!(reader.read_message(), Err(Error::Format)));
    assert!(!reader.eof().unwrap());
    assert!(matches!(reader.read_message(), Err(Error::Format)));
}
