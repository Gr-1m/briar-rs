use std::hash::{Hash, Hasher};

use crate::constants::{GROUP_FORMAT_VERSION, MAX_GROUP_DESCRIPTOR_LENGTH};
use crate::error::Error;
use crate::ids::{ClientId, GroupId};

/// A sync group.
#[derive(Clone, Debug)]
pub struct Group {
    id: GroupId,
    client_id: ClientId,
    major_version: u32,
    descriptor: Vec<u8>,
}

impl Group {
    pub const FORMAT_VERSION: u8 = GROUP_FORMAT_VERSION;

    pub fn new(
        id: GroupId,
        client_id: ClientId,
        major_version: u32,
        descriptor: Vec<u8>,
    ) -> Result<Self, Error> {
        if descriptor.len() > MAX_GROUP_DESCRIPTOR_LENGTH {
            return Err(Error::PayloadTooLarge);
        }
        Ok(Self {
            id,
            client_id,
            major_version,
            descriptor,
        })
    }

    pub fn id(&self) -> &GroupId {
        &self.id
    }

    pub fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    pub fn major_version(&self) -> u32 {
        self.major_version
    }

    pub fn descriptor(&self) -> &[u8] {
        &self.descriptor
    }
}

impl PartialEq for Group {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for Group {}

impl Hash for Group {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}

/// Creates groups and their identifiers.
#[derive(Clone, Copy, Debug, Default)]
pub struct GroupFactory;

impl GroupFactory {
    pub const fn new() -> Self {
        Self
    }

    pub fn create_group(
        &self,
        client_id: &ClientId,
        major_version: u32,
        descriptor: &[u8],
    ) -> Result<Group, Error> {
        if descriptor.len() > MAX_GROUP_DESCRIPTOR_LENGTH {
            return Err(Error::PayloadTooLarge);
        }
        let major_version_bytes = major_version.to_be_bytes();
        let hash = bramble_crypto::hash(
            GroupId::LABEL,
            &[
                &[Group::FORMAT_VERSION],
                client_id.as_str().as_bytes(),
                &major_version_bytes,
                descriptor,
            ],
        )?;
        let group = Group::new(
            GroupId::from_bytes(hash),
            client_id.clone(),
            major_version,
            descriptor.to_vec(),
        )?;
        Ok(group)
    }
}
