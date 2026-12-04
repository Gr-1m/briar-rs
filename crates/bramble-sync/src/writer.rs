use std::io::Write;

use bramble_transport::record::{Record, RecordWriter, MAX_RECORD_PAYLOAD_BYTES};

use crate::constants::{MAX_MESSAGE_IDS, PROTOCOL_VERSION};
use crate::error::Error;
use crate::message::{Message, MessageFactory};
use crate::records::{record_types, Ack, Offer, Priority, Request, Versions};

/// Writes sync records over transport record framing.
pub struct SyncRecordWriter<W> {
    writer: RecordWriter<W>,
}

impl<W: Write> SyncRecordWriter<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer: RecordWriter::new(writer),
        }
    }

    pub fn write_ack(&mut self, ack: &Ack) -> Result<(), Error> {
        self.write_message_ids(record_types::ACK, ack.message_ids())
    }

    pub fn write_message(&mut self, message: &Message) -> Result<(), Error> {
        let raw = MessageFactory::new().raw_message(message);
        self.write_record(record_types::MESSAGE, &raw)
    }

    pub fn write_offer(&mut self, offer: &Offer) -> Result<(), Error> {
        self.write_message_ids(record_types::OFFER, offer.message_ids())
    }

    pub fn write_request(&mut self, request: &Request) -> Result<(), Error> {
        self.write_message_ids(record_types::REQUEST, request.message_ids())
    }

    pub fn write_versions(&mut self, versions: &Versions) -> Result<(), Error> {
        self.write_record(record_types::VERSIONS, versions.supported_versions())
    }

    pub fn write_priority(&mut self, priority: &Priority) -> Result<(), Error> {
        self.write_record(record_types::PRIORITY, priority.nonce())
    }

    pub fn flush(&mut self) -> Result<(), Error> {
        self.writer.flush().map_err(Error::Transport)
    }

    pub fn bytes_written(&self) -> u64 {
        self.writer.bytes_written()
    }

    pub fn into_inner(self) -> W {
        self.writer.into_inner()
    }

    fn write_message_ids(
        &mut self,
        record_type: u8,
        ids: &[crate::ids::MessageId],
    ) -> Result<(), Error> {
        if ids.len() > MAX_MESSAGE_IDS {
            return Err(Error::PayloadTooLarge);
        }
        let mut payload = Vec::with_capacity(ids.len() * 32);
        for id in ids {
            payload.extend_from_slice(id.as_bytes());
        }
        self.write_record(record_type, &payload)
    }

    fn write_record(&mut self, record_type: u8, payload: &[u8]) -> Result<(), Error> {
        if payload.len() > MAX_RECORD_PAYLOAD_BYTES {
            return Err(Error::PayloadTooLarge);
        }
        let record = Record::new(PROTOCOL_VERSION, record_type, payload.to_vec())
            .map_err(Error::Transport)?;
        self.writer.write_record(&record).map_err(Error::Transport)
    }
}
