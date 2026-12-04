use std::io::Read;

use bramble_transport::record::{Record, RecordReader};
use bramble_transport::Error as TransportError;

use crate::constants::{
    MAX_MESSAGE_IDS, MAX_MESSAGE_LENGTH, MAX_SUPPORTED_VERSIONS, MESSAGE_HEADER_LENGTH,
    PRIORITY_NONCE_BYTES, PROTOCOL_VERSION,
};
use crate::error::Error;
use crate::ids::MessageId;
use crate::message::MessageFactory;
use crate::records::{record_types, Ack, Offer, Priority, Request, Versions};

/// Reads sync records from transport record framing.
pub struct SyncRecordReader<R> {
    reader: RecordReader<R>,
    next_record: Option<Record>,
    eof: bool,
}

impl<R: Read> SyncRecordReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            reader: RecordReader::new(inner),
            next_record: None,
            eof: false,
        }
    }

    pub fn eof(&mut self) -> Result<bool, Error> {
        if self.next_record.is_some() {
            return Ok(false);
        }
        if self.eof {
            return Ok(true);
        }
        let accept = |record: &Record| {
            record.protocol_version() == PROTOCOL_VERSION
                && is_known_record_type(record.record_type())
        };
        let ignore = |record: &Record| {
            record.protocol_version() == PROTOCOL_VERSION
                && !is_known_record_type(record.record_type())
        };
        match self.reader.read_record_matching(accept, ignore) {
            Ok(Some(record)) => {
                self.next_record = Some(record);
                Ok(false)
            }
            Ok(None) => {
                self.eof = true;
                Ok(true)
            }
            Err(TransportError::UnexpectedRecord) => Err(Error::Format),
            Err(error) => Err(Error::Transport(error)),
        }
    }

    pub fn has_ack(&mut self) -> Result<bool, Error> {
        self.has_record(record_types::ACK)
    }

    pub fn read_ack(&mut self) -> Result<Ack, Error> {
        Ok(Ack::new(self.read_message_ids(record_types::ACK)?))
    }

    pub fn has_message(&mut self) -> Result<bool, Error> {
        self.has_record(record_types::MESSAGE)
    }

    pub fn read_message(&mut self) -> Result<crate::message::Message, Error> {
        let (payload_len, timestamp) = {
            let payload = self.ensure_record(record_types::MESSAGE)?.payload();
            if payload.len() <= MESSAGE_HEADER_LENGTH || payload.len() > MAX_MESSAGE_LENGTH {
                return Err(Error::Format);
            }
            (
                payload.len(),
                u64::from_be_bytes(payload[32..40].try_into().unwrap()),
            )
        };
        if payload_len <= MESSAGE_HEADER_LENGTH || timestamp > i64::MAX as u64 {
            return Err(Error::Format);
        }
        let record = self.next_record.take().ok_or(Error::Format)?;
        MessageFactory::new()
            .create_message_from_raw(record.payload())
            .map_err(|_| Error::Format)
    }

    pub fn has_offer(&mut self) -> Result<bool, Error> {
        self.has_record(record_types::OFFER)
    }

    pub fn read_offer(&mut self) -> Result<Offer, Error> {
        Ok(Offer::new(self.read_message_ids(record_types::OFFER)?))
    }

    pub fn has_request(&mut self) -> Result<bool, Error> {
        self.has_record(record_types::REQUEST)
    }

    pub fn read_request(&mut self) -> Result<Request, Error> {
        Ok(Request::new(self.read_message_ids(record_types::REQUEST)?))
    }

    pub fn has_versions(&mut self) -> Result<bool, Error> {
        self.has_record(record_types::VERSIONS)
    }

    pub fn read_versions(&mut self) -> Result<Versions, Error> {
        let payload = self
            .ensure_record(record_types::VERSIONS)?
            .payload()
            .to_vec();
        if payload.is_empty() || payload.len() > MAX_SUPPORTED_VERSIONS {
            return Err(Error::Format);
        }
        self.next_record = None;
        Ok(Versions::new(payload))
    }

    pub fn has_priority(&mut self) -> Result<bool, Error> {
        self.has_record(record_types::PRIORITY)
    }

    pub fn read_priority(&mut self) -> Result<Priority, Error> {
        let payload = self
            .ensure_record(record_types::PRIORITY)?
            .payload()
            .to_vec();
        if payload.len() != PRIORITY_NONCE_BYTES {
            return Err(Error::Format);
        }
        let nonce: [u8; PRIORITY_NONCE_BYTES] = payload.try_into().unwrap();
        self.next_record = None;
        Ok(Priority::new(nonce))
    }

    pub fn into_inner(self) -> R {
        self.reader.into_inner()
    }

    fn has_record(&mut self, record_type: u8) -> Result<bool, Error> {
        if self.eof()? {
            return Ok(false);
        }
        Ok(self
            .next_record
            .as_ref()
            .is_some_and(|record| record.record_type() == record_type))
    }

    fn ensure_record(&mut self, record_type: u8) -> Result<&Record, Error> {
        if !self.has_record(record_type)? {
            return Err(Error::Format);
        }
        self.next_record.as_ref().ok_or(Error::Format)
    }

    fn read_message_ids(&mut self, record_type: u8) -> Result<Vec<MessageId>, Error> {
        let payload = self.ensure_record(record_type)?.payload().to_vec();
        if payload.is_empty()
            || payload.len() % MessageId::LENGTH != 0
            || payload.len() / MessageId::LENGTH > MAX_MESSAGE_IDS
        {
            return Err(Error::Format);
        }
        self.next_record = None;
        Ok(payload
            .as_chunks::<{ MessageId::LENGTH }>()
            .0
            .iter()
            .map(|bytes| MessageId::from_bytes(*bytes))
            .collect())
    }
}

fn is_known_record_type(record_type: u8) -> bool {
    matches!(
        record_type,
        record_types::ACK
            | record_types::MESSAGE
            | record_types::OFFER
            | record_types::REQUEST
            | record_types::VERSIONS
            | record_types::PRIORITY
    )
}
