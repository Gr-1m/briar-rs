//! Symmetric duplex sync session using OFFER/REQUEST/MESSAGE/ACK records.
//!
//! Each peer offers the message IDs it already has, requests IDs it lacks,
//! sends only requested messages, and acknowledges the messages it received.
//! Both peers know from the offers exactly what the other will request, so a
//! peer with nothing to send can close its outgoing side without waiting for
//! an optional request.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::sync::mpsc::{self, Sender};
use std::thread;

use crate::constants::MAX_MESSAGE_IDS;
use crate::error::Error;
use crate::ids::MessageId;
use crate::message::Message;
use crate::reader::SyncRecordReader;
use crate::records::{Ack, Offer, Request, Versions};
use crate::writer::SyncRecordWriter;

/// Result of one duplex sync session.
pub struct SyncSessionResult {
    pub peer_versions: Vec<u8>,
    pub peer_offer: Vec<MessageId>,
    pub requested: Vec<MessageId>,
    pub received: Vec<Message>,
    /// Messages the peer requested from us.
    pub sent: Vec<MessageId>,
    /// Peer acknowledgement of `sent`.
    pub acknowledged: Vec<MessageId>,
}

enum Command {
    Request(Vec<MessageId>),
    Send(Vec<MessageId>),
    Ack(Vec<MessageId>),
    Finish,
}

/// Runs a symmetric duplex sync session over separate read and write halves.
///
/// `local_messages` must be non-empty and contain unique message IDs. Messages
/// that both peers already have are not transmitted. The function spawns one
/// writer thread so outgoing messages cannot deadlock against incoming reads.
pub fn run_duplex_session<R, W>(
    reader: R,
    writer: W,
    local_messages: &[Message],
    supported_versions: &[u8],
) -> Result<SyncSessionResult, Error>
where
    R: Read,
    W: Write + Send,
{
    if local_messages.is_empty() {
        return Err(Error::InvalidMessage);
    }
    if supported_versions.is_empty() {
        return Err(Error::UnsupportedVersion);
    }
    let mut local_by_id = BTreeMap::new();
    let mut local_ids = Vec::with_capacity(local_messages.len());
    for message in local_messages {
        if local_by_id.insert(*message.id(), message).is_some() {
            return Err(Error::InvalidMessage);
        }
        local_ids.push(*message.id());
    }
    if local_ids.len() > MAX_MESSAGE_IDS {
        return Err(Error::PayloadTooLarge);
    }
    local_ids.sort_unstable();
    let local_id_set: BTreeSet<MessageId> = local_ids.iter().copied().collect();

    let (command_tx, command_rx) = mpsc::channel::<Command>();
    let versions = supported_versions.to_vec();

    thread::scope(|scope| {
        let writer_handle = scope.spawn(move || -> Result<(), Error> {
            let mut writer = SyncRecordWriter::new(writer);
            writer.write_versions(&Versions::new(versions))?;
            writer.write_offer(&Offer::new(local_ids))?;
            writer.flush()?;
            while let Ok(command) = command_rx.recv() {
                match command {
                    Command::Request(ids) => {
                        writer.write_request(&Request::new(ids))?;
                        writer.flush()?;
                    }
                    Command::Send(ids) => {
                        for id in ids {
                            let message = local_by_id.get(&id).ok_or(Error::InvalidRequest)?;
                            writer.write_message(message)?;
                        }
                        writer.flush()?;
                    }
                    Command::Ack(ids) => {
                        writer.write_ack(&Ack::new(ids))?;
                        writer.flush()?;
                    }
                    Command::Finish => break,
                }
            }
            writer.flush()?;
            Ok(())
        });

        let session_result = run_session(reader, &command_tx, &local_id_set, supported_versions);
        let _ = command_tx.send(Command::Finish);
        let writer_result = writer_handle.join().map_err(|_| Error::Session)?;
        let result = session_result?;
        writer_result?;
        Ok(result)
    })
}

fn run_session<R: Read>(
    reader: R,
    command_tx: &Sender<Command>,
    local_id_set: &BTreeSet<MessageId>,
    supported_versions: &[u8],
) -> Result<SyncSessionResult, Error> {
    let mut reader = SyncRecordReader::new(reader);
    if !reader.has_versions()? {
        return Err(Error::Format);
    }
    let peer_versions = reader.read_versions()?.supported_versions().to_vec();
    if !supported_versions
        .iter()
        .any(|version| peer_versions.contains(version))
    {
        return Err(Error::UnsupportedVersion);
    }
    if !reader.has_offer()? {
        return Err(Error::InvalidOffer);
    }
    let peer_offer = reader.read_offer()?.message_ids().to_vec();
    let peer_id_set: BTreeSet<MessageId> = peer_offer.iter().copied().collect();
    if peer_id_set.len() != peer_offer.len() {
        return Err(Error::InvalidOffer);
    }

    let our_missing: Vec<MessageId> = peer_id_set.difference(local_id_set).copied().collect();
    let their_missing: Vec<MessageId> = local_id_set.difference(&peer_id_set).copied().collect();

    if !our_missing.is_empty() {
        send(command_tx, Command::Request(our_missing.clone()))?;
    }

    let peer_requested = if their_missing.is_empty() {
        Vec::new()
    } else {
        if !reader.has_request()? {
            return Err(Error::InvalidRequest);
        }
        let request = reader.read_request()?;
        let requested: BTreeSet<MessageId> = request.message_ids().iter().copied().collect();
        if requested.len() != request.message_ids().len()
            || requested.iter().copied().collect::<Vec<_>>() != their_missing
        {
            return Err(Error::InvalidRequest);
        }
        send(command_tx, Command::Send(their_missing.clone()))?;
        their_missing.clone()
    };

    let mut received = Vec::with_capacity(our_missing.len());
    if !our_missing.is_empty() {
        let expected: BTreeSet<MessageId> = our_missing.iter().copied().collect();
        for _ in 0..expected.len() {
            if !reader.has_message()? {
                return Err(Error::Format);
            }
            let message = reader.read_message()?;
            if !expected.contains(message.id())
                || received
                    .iter()
                    .any(|seen: &Message| seen.id() == message.id())
            {
                return Err(Error::Format);
            }
            received.push(message);
        }
        let acknowledged = received.iter().map(|message| *message.id()).collect();
        send(command_tx, Command::Ack(acknowledged))?;
    }

    let acknowledged = if peer_requested.is_empty() {
        Vec::new()
    } else {
        if !reader.has_ack()? {
            return Err(Error::InvalidAck);
        }
        let ack = reader.read_ack()?;
        let acked: BTreeSet<MessageId> = ack.message_ids().iter().copied().collect();
        if acked.len() != ack.message_ids().len()
            || acked.iter().copied().collect::<Vec<_>>() != peer_requested
        {
            return Err(Error::InvalidAck);
        }
        acked.into_iter().collect()
    };

    Ok(SyncSessionResult {
        peer_versions,
        peer_offer,
        requested: our_missing,
        received,
        sent: peer_requested,
        acknowledged,
    })
}

fn send(tx: &Sender<Command>, command: Command) -> Result<(), Error> {
    tx.send(command).map_err(|_| Error::Session)
}
