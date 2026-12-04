use std::io::{Read, Write};

use bramble_crypto::{secretbox_decrypt, secretbox_encrypt, SecretKey};

use crate::error::Error;

pub const PROTOCOL_VERSION: u16 = 4;
pub const TAG_LENGTH: usize = 16;
pub const STREAM_HEADER_NONCE_LENGTH: usize = 24;
pub const MAC_LENGTH: usize = 16;
pub const STREAM_HEADER_PLAINTEXT_LENGTH: usize = 2 + 8 + 32;
pub const STREAM_HEADER_LENGTH: usize =
    STREAM_HEADER_NONCE_LENGTH + STREAM_HEADER_PLAINTEXT_LENGTH + MAC_LENGTH;
pub const FRAME_NONCE_LENGTH: usize = 24;
pub const FRAME_HEADER_PLAINTEXT_LENGTH: usize = 4;
pub const FRAME_HEADER_LENGTH: usize = FRAME_HEADER_PLAINTEXT_LENGTH + MAC_LENGTH;
pub const MAX_FRAME_LENGTH: usize = 1024;
pub const MAX_PAYLOAD_LENGTH: usize = MAX_FRAME_LENGTH - FRAME_HEADER_LENGTH - MAC_LENGTH;

/// A decrypted frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub final_frame: bool,
    pub payload_length: usize,
    pub padding_length: usize,
}

impl FrameHeader {
    /// Encodes the four-byte plaintext frame header.
    pub fn encode(&self) -> Result<[u8; FRAME_HEADER_PLAINTEXT_LENGTH], Error> {
        let total = self
            .payload_length
            .checked_add(self.padding_length)
            .ok_or(Error::PayloadTooLarge)?;
        if total > MAX_PAYLOAD_LENGTH
            || self.payload_length > u16::MAX as usize
            || self.padding_length > u16::MAX as usize
        {
            return Err(Error::PayloadTooLarge);
        }
        let mut payload = (self.payload_length as u16).to_be_bytes();
        let padding = (self.padding_length as u16).to_be_bytes();
        if self.final_frame {
            payload[0] |= 0x80;
        }
        Ok([payload[0], payload[1], padding[0], padding[1]])
    }

    /// Decodes the four-byte plaintext frame header.
    pub fn decode(header: [u8; FRAME_HEADER_PLAINTEXT_LENGTH]) -> Self {
        let payload_length = u16::from_be_bytes([header[0] & 0x7F, header[1]]) as usize;
        let padding_length = u16::from_be_bytes([header[2], header[3]]) as usize;
        Self {
            final_frame: header[0] & 0x80 != 0,
            payload_length,
            padding_length,
        }
    }
}

/// Encodes the 24-byte frame nonce. The first byte carries the header flag.
pub fn encode_frame_nonce(frame_number: u64, header: bool) -> [u8; FRAME_NONCE_LENGTH] {
    let mut nonce = [0u8; FRAME_NONCE_LENGTH];
    nonce[..8].copy_from_slice(&frame_number.to_be_bytes());
    if header {
        nonce[0] |= 0x80;
    }
    nonce
}

/// Writes encrypted frames to an output stream.
pub trait StreamEncrypter {
    fn write_frame(
        &mut self,
        payload: &[u8],
        padding_length: usize,
        final_frame: bool,
    ) -> Result<(), Error>;
    fn flush(&mut self) -> Result<(), Error>;
}

/// Reads encrypted frames from an input stream.
pub trait StreamDecrypter {
    /// Decrypts one frame into `payload`.
    ///
    /// Returns `Some(payload_length)`, or `None` after a final frame.
    fn read_frame(&mut self, payload: &mut [u8]) -> Result<Option<usize>, Error>;
}

/// A concrete [`StreamEncrypter`] using XSalsa20-Poly1305.
pub struct FrameEncrypter<W> {
    out: W,
    stream_number: u64,
    tag: Option<[u8; TAG_LENGTH]>,
    stream_header_nonce: [u8; STREAM_HEADER_NONCE_LENGTH],
    stream_header_key: SecretKey,
    frame_key: SecretKey,
    frame_number: u64,
    write_tag: bool,
    write_stream_header: bool,
}

impl<W: Write> FrameEncrypter<W> {
    pub fn new(
        out: W,
        stream_number: u64,
        tag: Option<[u8; TAG_LENGTH]>,
        stream_header_nonce: [u8; STREAM_HEADER_NONCE_LENGTH],
        stream_header_key: SecretKey,
        frame_key: SecretKey,
    ) -> Self {
        Self {
            out,
            stream_number,
            tag,
            stream_header_nonce,
            stream_header_key,
            frame_key,
            frame_number: 0,
            write_tag: tag.is_some(),
            write_stream_header: true,
        }
    }

    pub fn into_inner(self) -> W {
        self.out
    }

    fn write_prefix(&mut self) -> Result<(), Error> {
        if self.write_tag {
            if let Some(tag) = self.tag {
                self.out.write_all(&tag)?;
            }
            self.write_tag = false;
        }
        if self.write_stream_header {
            let mut plaintext = [0u8; STREAM_HEADER_PLAINTEXT_LENGTH];
            plaintext[..2].copy_from_slice(&PROTOCOL_VERSION.to_be_bytes());
            plaintext[2..10].copy_from_slice(&self.stream_number.to_be_bytes());
            plaintext[10..].copy_from_slice(self.frame_key.as_bytes());
            let ciphertext = secretbox_encrypt(
                &self.stream_header_key,
                &self.stream_header_nonce,
                &plaintext,
            );
            self.out.write_all(&self.stream_header_nonce)?;
            self.out.write_all(&ciphertext)?;
            self.write_stream_header = false;
        }
        Ok(())
    }
}

impl<W: Write> StreamEncrypter for FrameEncrypter<W> {
    fn write_frame(
        &mut self,
        payload: &[u8],
        padding_length: usize,
        final_frame: bool,
    ) -> Result<(), Error> {
        if payload.len().saturating_add(padding_length) > MAX_PAYLOAD_LENGTH {
            return Err(Error::PayloadTooLarge);
        }
        if self.frame_number > i64::MAX as u64 {
            return Err(Error::Format);
        }
        self.write_prefix()?;

        let header = FrameHeader {
            final_frame,
            payload_length: payload.len(),
            padding_length,
        };
        let header_nonce = encode_frame_nonce(self.frame_number, true);
        let header_ciphertext =
            secretbox_encrypt(&self.frame_key, &header_nonce, &header.encode()?);
        self.out.write_all(&header_ciphertext)?;

        let mut plaintext = Vec::with_capacity(payload.len() + padding_length);
        plaintext.extend_from_slice(payload);
        plaintext.resize(payload.len() + padding_length, 0);
        let payload_nonce = encode_frame_nonce(self.frame_number, false);
        let payload_ciphertext = secretbox_encrypt(&self.frame_key, &payload_nonce, &plaintext);
        self.out.write_all(&payload_ciphertext)?;

        self.frame_number += 1;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.write_prefix()?;
        self.out.flush().map_err(Error::Io)
    }
}

/// A concrete [`StreamDecrypter`] using XSalsa20-Poly1305.
pub struct FrameDecrypter<R> {
    inner: R,
    stream_number: u64,
    stream_header_key: SecretKey,
    frame_key: Option<SecretKey>,
    frame_number: u64,
    final_frame: bool,
}

impl<R: Read> FrameDecrypter<R> {
    pub fn new(inner: R, stream_number: u64, stream_header_key: SecretKey) -> Self {
        Self {
            inner,
            stream_number,
            stream_header_key,
            frame_key: None,
            frame_number: 0,
            final_frame: false,
        }
    }

    pub fn into_inner(self) -> R {
        self.inner
    }

    fn read_stream_header(&mut self) -> Result<(), Error> {
        let mut ciphertext = [0u8; STREAM_HEADER_LENGTH];
        self.inner.read_exact(&mut ciphertext)?;
        let nonce: [u8; STREAM_HEADER_NONCE_LENGTH] =
            ciphertext[..STREAM_HEADER_NONCE_LENGTH].try_into().unwrap();
        let plaintext = secretbox_decrypt(
            &self.stream_header_key,
            &nonce,
            &ciphertext[STREAM_HEADER_NONCE_LENGTH..],
        )
        .map_err(|_| Error::Format)?;
        if plaintext.len() != STREAM_HEADER_PLAINTEXT_LENGTH {
            return Err(Error::Format);
        }
        if u16::from_be_bytes([plaintext[0], plaintext[1]]) != PROTOCOL_VERSION {
            return Err(Error::Format);
        }
        if u64::from_be_bytes(plaintext[2..10].try_into().unwrap()) != self.stream_number {
            return Err(Error::Format);
        }
        let frame_key: [u8; 32] = plaintext[10..].try_into().unwrap();
        self.frame_key = Some(SecretKey::new(frame_key));
        Ok(())
    }
}

impl<R: Read> StreamDecrypter for FrameDecrypter<R> {
    fn read_frame(&mut self, payload: &mut [u8]) -> Result<Option<usize>, Error> {
        if payload.len() < MAX_PAYLOAD_LENGTH {
            return Err(Error::BufferTooSmall);
        }
        if self.final_frame {
            return Ok(None);
        }
        if self.frame_key.is_none() {
            self.read_stream_header()?;
        }
        let frame_key = self.frame_key.as_ref().ok_or(Error::Format)?;

        let mut header_ciphertext = [0u8; FRAME_HEADER_LENGTH];
        self.inner.read_exact(&mut header_ciphertext)?;
        let header_nonce = encode_frame_nonce(self.frame_number, true);
        let header = secretbox_decrypt(frame_key, &header_nonce, &header_ciphertext)
            .map_err(|_| Error::Format)?;
        if header.len() != FRAME_HEADER_PLAINTEXT_LENGTH {
            return Err(Error::Format);
        }
        let header = FrameHeader::decode(header.try_into().unwrap());
        let total = header
            .payload_length
            .checked_add(header.padding_length)
            .ok_or(Error::Format)?;
        if total > MAX_PAYLOAD_LENGTH {
            return Err(Error::Format);
        }
        self.final_frame = header.final_frame;

        let mut ciphertext = vec![0u8; total + MAC_LENGTH];
        self.inner.read_exact(&mut ciphertext)?;
        let payload_nonce = encode_frame_nonce(self.frame_number, false);
        let plaintext =
            secretbox_decrypt(frame_key, &payload_nonce, &ciphertext).map_err(|_| Error::Format)?;
        if plaintext.len() != total {
            return Err(Error::Format);
        }
        payload[..header.payload_length].copy_from_slice(&plaintext[..header.payload_length]);
        if plaintext[header.payload_length..]
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(Error::Format);
        }

        self.frame_number = self.frame_number.checked_add(1).ok_or(Error::Format)?;
        Ok(Some(header.payload_length))
    }
}

/// Buffers plaintext into transport frames.
///
/// `flush` writes a non-final frame even when the buffer is empty, matching
/// bramble-core's `StreamWriterImpl`. Call [`StreamWriter::finish`] to write
/// the final frame; dropping the writer does not send it.
pub struct StreamWriter<E> {
    encrypter: E,
    payload: [u8; MAX_PAYLOAD_LENGTH],
    length: usize,
    finished: bool,
}

impl<E: StreamEncrypter> StreamWriter<E> {
    pub fn new(encrypter: E) -> Self {
        Self {
            encrypter,
            payload: [0u8; MAX_PAYLOAD_LENGTH],
            length: 0,
            finished: false,
        }
    }

    pub fn encrypter(&self) -> &E {
        &self.encrypter
    }

    pub fn encrypter_mut(&mut self) -> &mut E {
        &mut self.encrypter
    }

    /// Writes a final frame containing any buffered data and flushes.
    pub fn send_end_of_stream(&mut self) -> Result<(), Error> {
        self.finish()
    }

    /// Writes a final frame containing any buffered data and flushes.
    pub fn finish(&mut self) -> Result<(), Error> {
        if self.finished {
            return Ok(());
        }
        self.encrypter
            .write_frame(&self.payload[..self.length], 0, true)?;
        self.length = 0;
        self.encrypter.flush()?;
        self.finished = true;
        Ok(())
    }

    pub fn into_inner(self) -> E {
        self.encrypter
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.finished {
            return Err(Error::Format);
        }
        let mut offset = 0;
        while offset < bytes.len() {
            let available = self.payload.len() - self.length;
            let take = available.min(bytes.len() - offset);
            self.payload[self.length..self.length + take]
                .copy_from_slice(&bytes[offset..offset + take]);
            self.length += take;
            offset += take;
            if self.length == self.payload.len() {
                self.encrypter.write_frame(&self.payload, 0, false)?;
                self.length = 0;
            }
        }
        Ok(())
    }
}

impl<E: StreamEncrypter> Write for StreamWriter<E> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.write_bytes(buf).map_err(error_to_io)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.finished {
            return Err(error_to_io(Error::Format));
        }
        self.encrypter
            .write_frame(&self.payload[..self.length], 0, false)
            .map_err(error_to_io)?;
        self.length = 0;
        self.encrypter.flush().map_err(error_to_io)
    }
}

/// Unpacks transport frames into plaintext, skipping empty frames.
pub struct StreamReader<D> {
    decrypter: D,
    payload: [u8; MAX_PAYLOAD_LENGTH],
    offset: usize,
    length: usize,
    eof: bool,
}

impl<D: StreamDecrypter> StreamReader<D> {
    pub fn new(decrypter: D) -> Self {
        Self {
            decrypter,
            payload: [0u8; MAX_PAYLOAD_LENGTH],
            offset: 0,
            length: 0,
            eof: false,
        }
    }

    pub fn decrypter(&self) -> &D {
        &self.decrypter
    }

    pub fn decrypter_mut(&mut self) -> &mut D {
        &mut self.decrypter
    }

    pub fn into_inner(self) -> D {
        self.decrypter
    }
}

impl<D: StreamDecrypter> Read for StreamReader<D> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.length == 0 {
            if self.eof {
                return Ok(0);
            }
            match self
                .decrypter
                .read_frame(&mut self.payload)
                .map_err(error_to_io)?
            {
                None => {
                    self.eof = true;
                    return Ok(0);
                }
                Some(0) => {}
                Some(length) => {
                    if length > self.payload.len() {
                        return Err(error_to_io(Error::Format));
                    }
                    self.offset = 0;
                    self.length = length;
                }
            }
        }
        let length = self.length.min(buf.len());
        buf[..length].copy_from_slice(&self.payload[self.offset..self.offset + length]);
        self.offset += length;
        self.length -= length;
        Ok(length)
    }
}

fn error_to_io(error: Error) -> std::io::Error {
    match error {
        Error::Io(error) => error,
        other => std::io::Error::new(std::io::ErrorKind::InvalidData, other.to_string()),
    }
}
