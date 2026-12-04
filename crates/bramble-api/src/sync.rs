use bramble_sync::{ClientId, Error as SyncError, Group, GroupId, Message};

/// Creates and parses sync messages.
pub trait MessageFactory: Send + Sync {
    fn create_message(
        &self,
        group_id: &GroupId,
        timestamp: u64,
        body: &[u8],
    ) -> Result<Message, SyncError>;
    fn create_message_from_raw(&self, raw: &[u8]) -> Result<Message, SyncError>;
    fn raw_message(&self, message: &Message) -> Vec<u8>;
}

/// Creates sync groups.
pub trait GroupFactory: Send + Sync {
    fn create_group(
        &self,
        client_id: &ClientId,
        major_version: u32,
        descriptor: &[u8],
    ) -> Result<Group, SyncError>;
}
