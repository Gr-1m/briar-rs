use std::io::{Read, Write};

use crate::error::Error;

pub const RECORD_HEADER_BYTES: usize = 4;
pub const MAX_RECORD_PAYLOAD_BYTES: usize = 48 * 1024;

/// A record with a protocol version, record type, and payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    protocol_version: u8,
    record_type: u8,
    payload: Vec<u8>,
}

impl Record {
    pub fn new(protocol_version: u8, record_type: u8, payload: Vec<u8>) -> Result<Self, Error> {
        if payload.len() > MAX_RECORD_PAYLOAD_BYTES {
            return Err(Error::PayloadTooLarge);
        }
        Ok(Self {
            protocol_version,
            record_type,
            payload,
        })
    }

    pub fn protocol_version(&self) -> u8 {
        self.protocol_version
    }

    pub fn record_type(&self) -> u8 {
        self.record_type
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

/// Reads length-prefixed records from a stream.
pub struct RecordReader<R> {
    inner: R,
}

impl<R: Read> RecordReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner }
    }

    pub fn read_record(&mut self) -> Result<Record, Error> {
        self.read_record_opt()?.ok_or(Error::UnexpectedEof)
    }

    pub fn read_record_matching<A, I>(
        &mut self,
        accept: A,
        ignore: I,
    ) -> Result<Option<Record>, Error>
    where
        A: Fn(&Record) -> bool,
        I: Fn(&Record) -> bool,
    {
        loop {
            let Some(record) = self.read_record_opt()? else {
                return Ok(None);
            };
            if accept(&record) {
                return Ok(Some(record));
            }
            if !ignore(&record) {
                return Err(Error::UnexpectedRecord);
            }
        }
    }

    pub fn into_inner(self) -> R {
        self.inner
    }

    fn read_record_opt(&mut self) -> Result<Option<Record>, Error> {
        let mut header = [0u8; RECORD_HEADER_BYTES];
        let mut offset = 0;
        while offset < header.len() {
            match self.inner.read(&mut header[offset..]) {
                Ok(0) if offset == 0 => return Ok(None),
                Ok(0) => return Err(Error::UnexpectedEof),
                Ok(read) => offset += read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(Error::Io(error)),
            }
        }
        let payload_length = u16::from_be_bytes([header[2], header[3]]) as usize;
        if payload_length > MAX_RECORD_PAYLOAD_BYTES {
            return Err(Error::PayloadTooLarge);
        }
        let mut payload = vec![0u8; payload_length];
        self.inner.read_exact(&mut payload)?;
        Ok(Some(Record {
            protocol_version: header[0],
            record_type: header[1],
            payload,
        }))
    }
}

/// Writes length-prefixed records to a stream.
pub struct RecordWriter<W> {
    inner: W,
    bytes_written: u64,
}

impl<W: Write> RecordWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            bytes_written: 0,
        }
    }

    pub fn write_record(&mut self, record: &Record) -> Result<(), Error> {
        let payload = record.payload();
        let payload_length = u16::try_from(payload.len()).map_err(|_| Error::PayloadTooLarge)?;
        let mut header = [record.protocol_version(), record.record_type(), 0, 0];
        header[2..].copy_from_slice(&payload_length.to_be_bytes());
        self.inner.write_all(&header)?;
        self.inner.write_all(payload)?;
        self.bytes_written += (RECORD_HEADER_BYTES + payload.len()) as u64;
        Ok(())
    }

    pub fn flush(&mut self) -> Result<(), Error> {
        self.inner.flush().map_err(Error::Io)
    }

    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    pub fn into_inner(self) -> W {
        self.inner
    }
}
