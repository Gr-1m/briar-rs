use std::collections::VecDeque;
use std::io::{Cursor, Read, Write};

use bramble_crypto::SecretKey;
use bramble_transport::stream::{
    encode_frame_nonce, FrameDecrypter, FrameEncrypter, FrameHeader, StreamDecrypter,
    StreamEncrypter, StreamReader, StreamWriter, FRAME_HEADER_LENGTH,
    FRAME_HEADER_PLAINTEXT_LENGTH, FRAME_NONCE_LENGTH, MAC_LENGTH, MAX_FRAME_LENGTH,
    MAX_PAYLOAD_LENGTH, PROTOCOL_VERSION, STREAM_HEADER_LENGTH, STREAM_HEADER_NONCE_LENGTH,
    TAG_LENGTH,
};
use bramble_transport::Error;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn key(hex_str: &str) -> SecretKey {
    SecretKey::from_slice(&hex(hex_str)).unwrap()
}

const STREAM_HEADER_KEY: &str = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";
const FRAME_KEY: &str = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
const STREAM_NONCE: &str = "000102030405060708090a0b0c0d0e0f1011121314151617";
const STREAM_TAG: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const EXPECTED_STREAM: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
000102030405060708090a0b0c0d0e0f1011121314151617\
2cbdc2a915b9cec47ff980bb18660ae6f43515cb34ce9ba87991ca78f7da6748\
6c1ef411da36466263d0a3caa6a238b46447b09ec20dde468f0e\
c060ee217bc9d0a70a7bd2b3ebb2e438684a3911\
3efc0b724a56d1bc609c3e8354802e6df763fb62f85989d2\
cb26d09fed88262101bc02d6c27939296f358a95\
592ee711d82705fa4e09d77338e7ee11";

fn keypair() -> (SecretKey, SecretKey, [u8; STREAM_HEADER_NONCE_LENGTH]) {
    (
        key(STREAM_HEADER_KEY),
        key(FRAME_KEY),
        hex(STREAM_NONCE).try_into().unwrap(),
    )
}

#[test]
fn constants_match_bramble() {
    assert_eq!(PROTOCOL_VERSION, 4);
    assert_eq!(TAG_LENGTH, 16);
    assert_eq!(STREAM_HEADER_NONCE_LENGTH, 24);
    assert_eq!(MAC_LENGTH, 16);
    assert_eq!(FRAME_NONCE_LENGTH, 24);
    assert_eq!(FRAME_HEADER_PLAINTEXT_LENGTH, 4);
    assert_eq!(FRAME_HEADER_LENGTH, 20);
    assert_eq!(MAX_FRAME_LENGTH, 1024);
    assert_eq!(MAX_PAYLOAD_LENGTH, 988);
    assert_eq!(STREAM_HEADER_LENGTH, 82);
}

#[test]
fn frame_header_encodes_and_decodes_boundaries() {
    let header = FrameHeader {
        final_frame: false,
        payload_length: MAX_PAYLOAD_LENGTH,
        padding_length: 0,
    };
    assert_eq!(header.encode().unwrap(), [0x03, 0xDC, 0x00, 0x00]);
    assert_eq!(FrameHeader::decode([0x03, 0xDC, 0x00, 0x00]), header);

    let header = FrameHeader {
        final_frame: true,
        payload_length: MAX_PAYLOAD_LENGTH - 1,
        padding_length: 1,
    };
    assert_eq!(header.encode().unwrap(), [0x83, 0xDB, 0x00, 0x01]);
    assert_eq!(FrameHeader::decode([0x83, 0xDB, 0x00, 0x01]), header);

    let too_big = FrameHeader {
        final_frame: false,
        payload_length: MAX_PAYLOAD_LENGTH,
        padding_length: 1,
    };
    assert!(matches!(too_big.encode(), Err(Error::PayloadTooLarge)));

    let padding_too_large = FrameHeader {
        final_frame: false,
        payload_length: 0,
        padding_length: MAX_PAYLOAD_LENGTH + 1,
    };
    assert!(matches!(
        padding_too_large.encode(),
        Err(Error::PayloadTooLarge)
    ));
}

#[test]
fn frame_nonce_encodes_frame_number_and_header_flag() {
    assert_eq!(encode_frame_nonce(0, false), [0u8; FRAME_NONCE_LENGTH]);
    let mut expected = [0u8; FRAME_NONCE_LENGTH];
    expected[..8].copy_from_slice(&1u64.to_be_bytes());
    assert_eq!(encode_frame_nonce(1, false), expected);
    expected[0] |= 0x80;
    assert_eq!(encode_frame_nonce(1, true), expected);

    let nonce = encode_frame_nonce(0x0102_0304_0506_0708, true);
    assert_eq!(
        &nonce[..8],
        &[0x81, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
    );
    assert_eq!(&nonce[8..], &[0u8; 16]);
}

#[test]
fn encrypts_exact_golden_stream() {
    let (header_key, frame_key, nonce) = keypair();
    let tag: [u8; TAG_LENGTH] = hex(STREAM_TAG).try_into().unwrap();
    let mut encrypter =
        FrameEncrypter::new(Vec::new(), 1234, Some(tag), nonce, header_key, frame_key);
    encrypter.write_frame(b"hello", 3, false).unwrap();
    encrypter.write_frame(b"", 0, true).unwrap();
    assert_eq!(encrypter.into_inner(), hex(EXPECTED_STREAM));
}

#[test]
fn decrypts_exact_golden_stream() {
    let (header_key, _, _) = keypair();
    let expected = hex(EXPECTED_STREAM);
    let mut decrypter = FrameDecrypter::new(Cursor::new(&expected[TAG_LENGTH..]), 1234, header_key);
    let mut payload = [0u8; MAX_PAYLOAD_LENGTH];
    assert_eq!(decrypter.read_frame(&mut payload).unwrap(), Some(5));
    assert_eq!(&payload[..5], b"hello");
    assert_eq!(decrypter.read_frame(&mut payload).unwrap(), Some(0));
    assert_eq!(decrypter.read_frame(&mut payload).unwrap(), None);
}

#[test]
fn decrypts_without_tag() {
    let (header_key, frame_key, nonce) = keypair();
    let mut encrypter = FrameEncrypter::new(Vec::new(), 77, None, nonce, header_key, frame_key);
    encrypter.write_frame(b"payload", 0, true).unwrap();
    let bytes = encrypter.into_inner();
    assert_eq!(
        bytes.len(),
        STREAM_HEADER_LENGTH + FRAME_HEADER_LENGTH + 7 + MAC_LENGTH
    );

    let (header_key, _, _) = keypair();
    let mut decrypter = FrameDecrypter::new(Cursor::new(bytes), 77, header_key);
    let mut payload = [0u8; MAX_PAYLOAD_LENGTH];
    assert_eq!(decrypter.read_frame(&mut payload).unwrap(), Some(7));
    assert_eq!(&payload[..7], b"payload");
    assert_eq!(decrypter.read_frame(&mut payload).unwrap(), None);
}

#[test]
fn rejects_wrong_stream_number_and_protocol_version() {
    let expected = hex(EXPECTED_STREAM);
    let (header_key, _, _) = keypair();

    let mut wrong_stream =
        FrameDecrypter::new(Cursor::new(&expected[TAG_LENGTH..]), 1235, header_key);
    let mut payload = [0u8; MAX_PAYLOAD_LENGTH];
    assert!(matches!(
        wrong_stream.read_frame(&mut payload),
        Err(Error::Format)
    ));

    // Craft a valid stream header with protocol version 5.
    let (header_key2, frame_key, nonce) = keypair();
    let mut plaintext = Vec::with_capacity(42);
    plaintext.extend_from_slice(&5u16.to_be_bytes());
    plaintext.extend_from_slice(&1234u64.to_be_bytes());
    plaintext.extend_from_slice(frame_key.as_bytes());
    let ciphertext = bramble_crypto::secretbox_encrypt(&header_key2, &nonce, &plaintext);
    let mut bytes = nonce.to_vec();
    bytes.extend_from_slice(&ciphertext);
    let mut decrypter = FrameDecrypter::new(Cursor::new(bytes), 1234, header_key2);
    assert!(matches!(
        decrypter.read_frame(&mut payload),
        Err(Error::Format)
    ));
}

#[test]
fn rejects_tampered_and_truncated_streams() {
    let expected = hex(EXPECTED_STREAM);

    for index in [
        TAG_LENGTH + 24,
        TAG_LENGTH + STREAM_HEADER_LENGTH,
        expected.len() - 1,
    ] {
        let mut tampered = expected.clone();
        tampered[index] ^= 1;
        let mut decrypter = FrameDecrypter::new(
            Cursor::new(&tampered[TAG_LENGTH..]),
            1234,
            key(stream_header_key_hex()),
        );
        let mut payload = [0u8; MAX_PAYLOAD_LENGTH];
        let mut saw_error = false;
        for _ in 0..2 {
            if decrypter.read_frame(&mut payload).is_err() {
                saw_error = true;
                break;
            }
        }
        assert!(saw_error, "tampered index {index}");
    }

    for length in [
        TAG_LENGTH,
        TAG_LENGTH + 10,
        TAG_LENGTH + STREAM_HEADER_LENGTH,
        TAG_LENGTH + STREAM_HEADER_LENGTH + 10,
    ] {
        let mut decrypter = FrameDecrypter::new(
            Cursor::new(&expected[..length]),
            1234,
            header_key_for_test(),
        );
        let mut payload = [0u8; MAX_PAYLOAD_LENGTH];
        assert!(
            decrypter.read_frame(&mut payload).is_err(),
            "truncated length {length}"
        );
    }
}

fn stream_header_key_hex() -> &'static str {
    STREAM_HEADER_KEY
}

fn header_key_for_test() -> SecretKey {
    key(STREAM_HEADER_KEY)
}

#[test]
fn rejects_buffer_smaller_than_max_payload() {
    let (header_key, _, _) = keypair();
    let mut decrypter = FrameDecrypter::new(Cursor::new(Vec::new()), 1234, header_key);
    let mut payload = [0u8; MAX_PAYLOAD_LENGTH - 1];
    assert!(matches!(
        decrypter.read_frame(&mut payload),
        Err(Error::BufferTooSmall)
    ));
}

#[test]
fn final_frame_ignores_following_bytes() {
    let expected = hex(EXPECTED_STREAM);
    let mut with_trailer = expected.clone();
    with_trailer.extend_from_slice(&[0xFF; 32]);
    let (header_key, _, _) = keypair();
    let mut decrypter =
        FrameDecrypter::new(Cursor::new(&with_trailer[TAG_LENGTH..]), 1234, header_key);
    let mut payload = [0u8; MAX_PAYLOAD_LENGTH];
    assert_eq!(decrypter.read_frame(&mut payload).unwrap(), Some(5));
    assert_eq!(decrypter.read_frame(&mut payload).unwrap(), Some(0));
    assert_eq!(decrypter.read_frame(&mut payload).unwrap(), None);
}

#[derive(Default)]
struct RecordingEncrypter {
    frames: Vec<(Vec<u8>, usize, bool)>,
    flushes: usize,
}

impl StreamEncrypter for RecordingEncrypter {
    fn write_frame(
        &mut self,
        payload: &[u8],
        padding_length: usize,
        final_frame: bool,
    ) -> Result<(), Error> {
        self.frames
            .push((payload.to_vec(), padding_length, final_frame));
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.flushes += 1;
        Ok(())
    }
}

#[test]
fn stream_writer_writes_final_empty_frame_on_finish() {
    let mut writer = StreamWriter::new(RecordingEncrypter::default());
    writer.finish().unwrap();
    let encrypter = writer.into_inner();
    assert_eq!(encrypter.frames, vec![(Vec::new(), 0, true)]);
    assert_eq!(encrypter.flushes, 1);
}

#[test]
fn stream_writer_flush_writes_empty_nonfinal_frame() {
    let mut writer = StreamWriter::new(RecordingEncrypter::default());
    writer.flush().unwrap();
    writer.finish().unwrap();
    let encrypter = writer.into_inner();
    assert_eq!(
        encrypter.frames,
        vec![(Vec::new(), 0, false), (Vec::new(), 0, true)]
    );
    assert_eq!(encrypter.flushes, 2);
}

#[test]
fn stream_writer_buffers_until_full_or_flush() {
    let mut writer = StreamWriter::new(RecordingEncrypter::default());
    writer.write_all(&[1, 2, 3]).unwrap();
    assert!(writer.encrypter().frames.is_empty());
    writer.flush().unwrap();
    assert_eq!(writer.encrypter().frames, vec![(vec![1, 2, 3], 0, false)]);
    writer.finish().unwrap();
    let encrypter = writer.into_inner();
    assert_eq!(encrypter.frames[1], (Vec::new(), 0, true));
}

#[test]
fn stream_writer_writes_full_frames_for_large_writes() {
    let mut writer = StreamWriter::new(RecordingEncrypter::default());
    let data = vec![0x5A; MAX_PAYLOAD_LENGTH * 2 + 1];
    writer.write_all(&data).unwrap();
    writer.finish().unwrap();
    let encrypter = writer.into_inner();
    assert_eq!(encrypter.frames.len(), 3);
    assert_eq!(encrypter.frames[0].0.len(), MAX_PAYLOAD_LENGTH);
    assert_eq!(encrypter.frames[1].0.len(), MAX_PAYLOAD_LENGTH);
    assert_eq!(encrypter.frames[2].0, vec![0x5A]);
    assert!(!encrypter.frames[0].2);
    assert!(!encrypter.frames[1].2);
    assert!(encrypter.frames[2].2);
}

#[test]
fn stream_writer_rejects_writes_after_finish() {
    let mut writer = StreamWriter::new(RecordingEncrypter::default());
    writer.finish().unwrap();
    assert!(writer.write_all(b"x").is_err());
}

struct ScriptedDecrypter {
    frames: VecDeque<Vec<u8>>,
}

impl StreamDecrypter for ScriptedDecrypter {
    fn read_frame(&mut self, payload: &mut [u8]) -> Result<Option<usize>, Error> {
        match self.frames.pop_front() {
            None => Ok(None),
            Some(frame) => {
                payload[..frame.len()].copy_from_slice(&frame);
                Ok(Some(frame.len()))
            }
        }
    }
}

#[test]
fn stream_reader_skips_empty_frames_and_reports_eof() {
    let decrypter = ScriptedDecrypter {
        frames: VecDeque::from(vec![Vec::new(), vec![1, 2], Vec::new()]),
    };
    let mut reader = StreamReader::new(decrypter);
    assert_eq!(reader.read(&mut [0u8; 8]).unwrap(), 2);
    assert_eq!(reader.read(&mut [0u8; 8]).unwrap(), 0);
    assert_eq!(reader.read(&mut [0u8; 8]).unwrap(), 0);
}

#[test]
fn stream_reader_supports_multiple_reads_per_frame_and_offsets() {
    let frame: Vec<u8> = (0..MAX_PAYLOAD_LENGTH).map(|i| (i % 256) as u8).collect();
    let decrypter = ScriptedDecrypter {
        frames: VecDeque::from(vec![frame.clone()]),
    };
    let mut reader = StreamReader::new(decrypter);
    let mut first = [0u8; 10];
    assert_eq!(reader.read(&mut first).unwrap(), 10);
    assert_eq!(&first, &frame[..10]);

    let mut rest = vec![0u8; MAX_PAYLOAD_LENGTH];
    let n = reader.read(&mut rest[3..]).unwrap();
    assert_eq!(n, MAX_PAYLOAD_LENGTH - 10);
    assert_eq!(&rest[3..3 + n], &frame[10..]);
    assert_eq!(reader.read(&mut rest).unwrap(), 0);
}

#[test]
fn stream_round_trip_with_real_crypto() {
    let (header_key, frame_key, nonce) = keypair();
    let tag: [u8; TAG_LENGTH] = hex(STREAM_TAG).try_into().unwrap();
    let encrypter = FrameEncrypter::new(Vec::new(), 1234, Some(tag), nonce, header_key, frame_key);
    let mut writer = StreamWriter::new(encrypter);
    writer.write_all(b"hello ").unwrap();
    writer.flush().unwrap();
    writer.write_all(b"world").unwrap();
    writer.finish().unwrap();
    let bytes = writer.into_inner().into_inner();
    assert_eq!(&bytes[..TAG_LENGTH], &tag);

    let (header_key, _, _) = keypair();
    let decrypter =
        FrameDecrypter::new(Cursor::new(bytes[TAG_LENGTH..].to_vec()), 1234, header_key);
    let mut reader = StreamReader::new(decrypter);
    let mut output = Vec::new();
    reader.read_to_end(&mut output).unwrap();
    assert_eq!(output, b"hello world");
}

#[test]
fn stream_reader_returns_zero_for_empty_buffer() {
    let decrypter = ScriptedDecrypter {
        frames: VecDeque::from(vec![vec![1, 2, 3]]),
    };
    let mut reader = StreamReader::new(decrypter);
    assert_eq!(reader.read(&mut []).unwrap(), 0);
    let mut buf = [0u8; 3];
    assert_eq!(reader.read(&mut buf).unwrap(), 3);
    assert_eq!(buf, [1, 2, 3]);
}

fn build_single_frame_stream(header: [u8; 4], payload_plaintext: &[u8]) -> Vec<u8> {
    let (header_key, frame_key, nonce) = keypair();
    let mut stream_header_plaintext = Vec::new();
    stream_header_plaintext.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    stream_header_plaintext.extend_from_slice(&1234u64.to_be_bytes());
    stream_header_plaintext.extend_from_slice(frame_key.as_bytes());
    let stream_header_ciphertext =
        bramble_crypto::secretbox_encrypt(&header_key, &nonce, &stream_header_plaintext);

    let mut bytes = nonce.to_vec();
    bytes.extend_from_slice(&stream_header_ciphertext);
    bytes.extend_from_slice(&bramble_crypto::secretbox_encrypt(
        &frame_key,
        &encode_frame_nonce(0, true),
        &header,
    ));
    bytes.extend_from_slice(&bramble_crypto::secretbox_encrypt(
        &frame_key,
        &encode_frame_nonce(0, false),
        payload_plaintext,
    ));
    bytes
}

#[test]
fn rejects_non_zero_padding_and_invalid_header_lengths() {
    // payload 1, padding 1, but the padding byte is non-zero.
    let mut bytes = build_single_frame_stream([0x00, 0x01, 0x00, 0x01], &[0x42, 0x01]);
    let (header_key, _, _) = keypair();
    let mut decrypter = FrameDecrypter::new(Cursor::new(&mut bytes), 1234, header_key);
    let mut payload = [0u8; MAX_PAYLOAD_LENGTH];
    assert!(matches!(
        decrypter.read_frame(&mut payload),
        Err(Error::Format)
    ));

    // payload 987 + padding 2 exceeds MAX_PAYLOAD_LENGTH.
    let bytes = build_single_frame_stream([0x03, 0xDB, 0x00, 0x02], &[]);
    let (header_key, _, _) = keypair();
    let mut decrypter = FrameDecrypter::new(Cursor::new(bytes), 1234, header_key);
    assert!(matches!(
        decrypter.read_frame(&mut payload),
        Err(Error::Format)
    ));
}

#[test]
fn accepts_and_round_trips_maximum_frame() {
    let (header_key, frame_key, nonce) = keypair();
    let mut encrypter = FrameEncrypter::new(Vec::new(), 1234, None, nonce, header_key, frame_key);
    let plaintext = vec![0x5A; MAX_PAYLOAD_LENGTH];
    encrypter.write_frame(&plaintext, 0, true).unwrap();
    let bytes = encrypter.into_inner();
    assert_eq!(
        bytes.len(),
        STREAM_HEADER_LENGTH + FRAME_HEADER_LENGTH + MAX_PAYLOAD_LENGTH + MAC_LENGTH
    );
    assert_eq!(bytes.len(), STREAM_HEADER_LENGTH + MAX_FRAME_LENGTH);

    let (header_key, _, _) = keypair();
    let mut decrypter = FrameDecrypter::new(Cursor::new(bytes), 1234, header_key);
    let mut payload = [0u8; MAX_PAYLOAD_LENGTH];
    assert_eq!(
        decrypter.read_frame(&mut payload).unwrap(),
        Some(MAX_PAYLOAD_LENGTH)
    );
    assert_eq!(&payload[..], plaintext.as_slice());
    assert_eq!(decrypter.read_frame(&mut payload).unwrap(), None);
}

#[test]
fn encrypter_flush_writes_prefix_before_any_frame() {
    let (header_key, frame_key, nonce) = keypair();
    let tag: [u8; TAG_LENGTH] = hex(STREAM_TAG).try_into().unwrap();
    let mut encrypter =
        FrameEncrypter::new(Vec::new(), 1234, Some(tag), nonce, header_key, frame_key);
    encrypter.flush().unwrap();
    let bytes = encrypter.into_inner();
    assert_eq!(bytes.len(), TAG_LENGTH + STREAM_HEADER_LENGTH);
    assert_eq!(&bytes[..TAG_LENGTH], &tag);
}
