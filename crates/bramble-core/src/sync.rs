use bramble_api::sync::{GroupFactory, MessageFactory};
use bramble_sync::{ClientId, Group, GroupId, Message};

/// Sync message factory backed by `bramble-sync`.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultMessageFactory;

impl MessageFactory for DefaultMessageFactory {
    fn create_message(
        &self,
        group_id: &GroupId,
        timestamp: u64,
        body: &[u8],
    ) -> Result<Message, bramble_sync::Error> {
        bramble_sync::MessageFactory::new().create_message(group_id, timestamp, body)
    }

    fn create_message_from_raw(&self, raw: &[u8]) -> Result<Message, bramble_sync::Error> {
        bramble_sync::MessageFactory::new().create_message_from_raw(raw)
    }

    fn raw_message(&self, message: &Message) -> Vec<u8> {
        bramble_sync::MessageFactory::new().raw_message(message)
    }
}

/// Sync group factory backed by `bramble-sync`.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultGroupFactory;

impl GroupFactory for DefaultGroupFactory {
    fn create_group(
        &self,
        client_id: &ClientId,
        major_version: u32,
        descriptor: &[u8],
    ) -> Result<Group, bramble_sync::Error> {
        bramble_sync::GroupFactory::new().create_group(client_id, major_version, descriptor)
    }
}
