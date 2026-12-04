use bramble_crypto::{
    derive_key, derive_shared_secret, mac_raw, AgreementKeyPair, AgreementPublicKey, SecretKey,
};

use crate::error::Error;
use crate::reorder::REORDERING_WINDOW_SIZE;

pub const MAX_TRANSPORT_ID_LENGTH: usize = 100;
pub const TAG_LENGTH: usize = 16;
pub const PROTOCOL_VERSION: u16 = 4;

pub const STATIC_MASTER_KEY_LABEL: &str = "org.briarproject.bramble.transport/STATIC_MASTER_KEY";
pub const PENDING_CONTACT_ROOT_KEY_LABEL: &str =
    "org.briarproject.bramble.transport/PENDING_CONTACT_ROOT_KEY";
pub const CONTACT_ROOT_KEY_LABEL: &str = "org.briarproject.bramble.transport/CONTACT_ROOT_KEY";
pub const ALICE_TAG_LABEL: &str = "org.briarproject.bramble.transport/ALICE_TAG_KEY";
pub const BOB_TAG_LABEL: &str = "org.briarproject.bramble.transport/BOB_TAG_KEY";
pub const ALICE_HEADER_LABEL: &str = "org.briarproject.bramble.transport/ALICE_HEADER_KEY";
pub const BOB_HEADER_LABEL: &str = "org.briarproject.bramble.transport/BOB_HEADER_KEY";
pub const ROTATE_LABEL: &str = "org.briarproject.bramble.transport/ROTATE";
pub const ALICE_HANDSHAKE_TAG_LABEL: &str =
    "org.briarproject.bramble.transport/ALICE_HANDSHAKE_TAG_KEY";
pub const BOB_HANDSHAKE_TAG_LABEL: &str =
    "org.briarproject.bramble.transport/BOB_HANDSHAKE_TAG_KEY";
pub const ALICE_HANDSHAKE_HEADER_LABEL: &str =
    "org.briarproject.bramble.transport/ALICE_HANDSHAKE_HEADER_KEY";
pub const BOB_HANDSHAKE_HEADER_LABEL: &str =
    "org.briarproject.bramble.transport/BOB_HANDSHAKE_HEADER_KEY";

/// A namespaced transport identifier, at most 100 UTF-8 bytes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TransportId(String);

impl TransportId {
    pub fn new(id: impl Into<String>) -> Result<Self, Error> {
        let id = id.into();
        let length = id.len();
        if length == 0 || length > MAX_TRANSPORT_ID_LENGTH {
            return Err(Error::InvalidTransportId);
        }
        Ok(Self(id))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Keys for receiving streams in a time period.
pub struct IncomingKeys {
    tag_key: SecretKey,
    header_key: SecretKey,
    time_period: i64,
    window_base: u64,
    window_bitmap: [u8; REORDERING_WINDOW_SIZE / 8],
}

impl IncomingKeys {
    pub fn new(tag_key: SecretKey, header_key: SecretKey, time_period: i64) -> Self {
        Self {
            tag_key,
            header_key,
            time_period,
            window_base: 0,
            window_bitmap: [0u8; REORDERING_WINDOW_SIZE / 8],
        }
    }

    pub fn with_window(
        tag_key: SecretKey,
        header_key: SecretKey,
        time_period: i64,
        window_base: u64,
        window_bitmap: [u8; REORDERING_WINDOW_SIZE / 8],
    ) -> Self {
        Self {
            tag_key,
            header_key,
            time_period,
            window_base,
            window_bitmap,
        }
    }

    pub fn tag_key(&self) -> &SecretKey {
        &self.tag_key
    }

    pub fn header_key(&self) -> &SecretKey {
        &self.header_key
    }

    pub fn time_period(&self) -> i64 {
        self.time_period
    }

    pub fn window_base(&self) -> u64 {
        self.window_base
    }

    pub fn window_bitmap(&self) -> &[u8; REORDERING_WINDOW_SIZE / 8] {
        &self.window_bitmap
    }
}

/// Keys for sending streams in a time period.
pub struct OutgoingKeys {
    tag_key: SecretKey,
    header_key: SecretKey,
    time_period: i64,
    stream_counter: u64,
    active: bool,
}

impl OutgoingKeys {
    pub fn new(tag_key: SecretKey, header_key: SecretKey, time_period: i64, active: bool) -> Self {
        Self {
            tag_key,
            header_key,
            time_period,
            stream_counter: 0,
            active,
        }
    }

    pub fn with_counter(
        tag_key: SecretKey,
        header_key: SecretKey,
        time_period: i64,
        stream_counter: u64,
        active: bool,
    ) -> Self {
        Self {
            tag_key,
            header_key,
            time_period,
            stream_counter,
            active,
        }
    }

    pub fn tag_key(&self) -> &SecretKey {
        &self.tag_key
    }

    pub fn header_key(&self) -> &SecretKey {
        &self.header_key
    }

    pub fn time_period(&self) -> i64 {
        self.time_period
    }

    pub fn stream_counter(&self) -> u64 {
        self.stream_counter
    }

    pub fn is_active(&self) -> bool {
        self.active
    }
}

/// Transport keys for one contact or pending contact over one transport.
pub struct TransportKeys {
    transport_id: TransportId,
    in_prev: IncomingKeys,
    in_curr: IncomingKeys,
    in_next: IncomingKeys,
    out_curr: OutgoingKeys,
    root_key: Option<SecretKey>,
    alice: Option<bool>,
}

impl TransportKeys {
    pub fn rotation(
        transport_id: TransportId,
        in_prev: IncomingKeys,
        in_curr: IncomingKeys,
        in_next: IncomingKeys,
        out_curr: OutgoingKeys,
    ) -> Result<Self, Error> {
        Self::validate_periods(&in_prev, &in_curr, &in_next, &out_curr)?;
        Ok(Self {
            transport_id,
            in_prev,
            in_curr,
            in_next,
            out_curr,
            root_key: None,
            alice: None,
        })
    }

    pub fn handshake(
        transport_id: TransportId,
        in_prev: IncomingKeys,
        in_curr: IncomingKeys,
        in_next: IncomingKeys,
        out_curr: OutgoingKeys,
        root_key: SecretKey,
        alice: bool,
    ) -> Result<Self, Error> {
        Self::validate_periods(&in_prev, &in_curr, &in_next, &out_curr)?;
        Ok(Self {
            transport_id,
            in_prev,
            in_curr,
            in_next,
            out_curr,
            root_key: Some(root_key),
            alice: Some(alice),
        })
    }

    fn validate_periods(
        in_prev: &IncomingKeys,
        in_curr: &IncomingKeys,
        in_next: &IncomingKeys,
        out_curr: &OutgoingKeys,
    ) -> Result<(), Error> {
        let previous = out_curr
            .time_period
            .checked_sub(1)
            .ok_or(Error::InvalidKeyPeriods)?;
        let next = out_curr
            .time_period
            .checked_add(1)
            .ok_or(Error::InvalidKeyPeriods)?;
        if in_prev.time_period != previous
            || in_curr.time_period != out_curr.time_period
            || in_next.time_period != next
        {
            return Err(Error::InvalidKeyPeriods);
        }
        Ok(())
    }

    pub fn transport_id(&self) -> &TransportId {
        &self.transport_id
    }

    pub fn previous_incoming_keys(&self) -> &IncomingKeys {
        &self.in_prev
    }

    pub fn current_incoming_keys(&self) -> &IncomingKeys {
        &self.in_curr
    }

    pub fn next_incoming_keys(&self) -> &IncomingKeys {
        &self.in_next
    }

    pub fn current_outgoing_keys(&self) -> &OutgoingKeys {
        &self.out_curr
    }

    pub fn time_period(&self) -> i64 {
        self.out_curr.time_period
    }

    pub fn is_handshake_mode(&self) -> bool {
        self.root_key.is_some()
    }

    pub fn root_key(&self) -> Option<&SecretKey> {
        self.root_key.as_ref()
    }

    pub fn is_alice(&self) -> Option<bool> {
        self.alice
    }
}

/// Returns true if the local public key sorts before the remote public key.
pub fn is_alice(
    their_handshake_public_key: &AgreementPublicKey,
    our_handshake_keypair: &AgreementKeyPair,
) -> bool {
    our_handshake_keypair.public_key().as_bytes() < their_handshake_public_key.as_bytes()
}

/// Derives the static master key shared with a contact or pending contact.
pub fn derive_static_master_key(
    their_handshake_public_key: &AgreementPublicKey,
    our_handshake_keypair: &AgreementKeyPair,
) -> Result<SecretKey, Error> {
    let our_public = our_handshake_keypair.public_key().as_bytes();
    let their_public = their_handshake_public_key.as_bytes();
    let alice = our_public < their_public;
    let inputs: [&[u8]; 2] = if alice {
        [our_public, their_public]
    } else {
        [their_public, our_public]
    };
    Ok(derive_shared_secret(
        STATIC_MASTER_KEY_LABEL,
        their_handshake_public_key,
        our_handshake_keypair,
        &inputs,
    )?)
}

/// Derives the handshake root key from the static master key.
pub fn derive_handshake_root_key(
    static_master_key: &SecretKey,
    pending_contact: bool,
) -> Result<SecretKey, Error> {
    let label = if pending_contact {
        PENDING_CONTACT_ROOT_KEY_LABEL
    } else {
        CONTACT_ROOT_KEY_LABEL
    };
    Ok(derive_key(label, static_master_key, &[])?)
}

/// Derives initial rotation-mode keys for a transport and time period.
pub fn derive_rotation_keys(
    transport_id: &TransportId,
    root_key: &SecretKey,
    time_period: i64,
    we_are_alice: bool,
    active: bool,
) -> Result<TransportKeys, Error> {
    if time_period < 0 {
        return Err(Error::InvalidTimePeriod);
    }
    let in_tag_prev = derive_tag_key(root_key, transport_id, !we_are_alice)?;
    let in_header_prev = derive_header_key(root_key, transport_id, !we_are_alice)?;
    let out_tag_prev = derive_tag_key(root_key, transport_id, we_are_alice)?;
    let out_header_prev = derive_header_key(root_key, transport_id, we_are_alice)?;

    let in_tag_curr = rotate_key(&in_tag_prev, time_period)?;
    let in_header_curr = rotate_key(&in_header_prev, time_period)?;
    let next_period = time_period.checked_add(1).ok_or(Error::InvalidTimePeriod)?;
    let in_tag_next = rotate_key(&in_tag_curr, next_period)?;
    let in_header_next = rotate_key(&in_header_curr, next_period)?;
    let out_tag_curr = rotate_key(&out_tag_prev, time_period)?;
    let out_header_curr = rotate_key(&out_header_prev, time_period)?;

    let in_prev = IncomingKeys::new(in_tag_prev, in_header_prev, time_period - 1);
    let in_curr = IncomingKeys::new(in_tag_curr, in_header_curr, time_period);
    let in_next = IncomingKeys::new(in_tag_next, in_header_next, next_period);
    let out_curr = OutgoingKeys::new(out_tag_curr, out_header_curr, time_period, active);
    TransportKeys::rotation(transport_id.clone(), in_prev, in_curr, in_next, out_curr)
}

/// Derives initial handshake-mode keys for a transport and time period.
pub fn derive_handshake_keys(
    transport_id: &TransportId,
    root_key: &SecretKey,
    time_period: i64,
    we_are_alice: bool,
) -> Result<TransportKeys, Error> {
    if time_period < 1 {
        return Err(Error::InvalidKeyPeriods);
    }
    let in_prev =
        derive_incoming_handshake_keys(transport_id, root_key, we_are_alice, time_period - 1)?;
    let in_curr =
        derive_incoming_handshake_keys(transport_id, root_key, we_are_alice, time_period)?;
    let in_next = derive_incoming_handshake_keys(
        transport_id,
        root_key,
        we_are_alice,
        time_period.checked_add(1).ok_or(Error::InvalidTimePeriod)?,
    )?;
    let out_curr =
        derive_outgoing_handshake_keys(transport_id, root_key, we_are_alice, time_period)?;
    TransportKeys::handshake(
        transport_id.clone(),
        in_prev,
        in_curr,
        in_next,
        out_curr,
        SecretKey::new(*root_key.as_bytes()),
        we_are_alice,
    )
}

/// Updates keys to the given time period.
pub fn update_transport_keys(
    keys: TransportKeys,
    time_period: i64,
) -> Result<TransportKeys, Error> {
    if keys.time_period() >= time_period {
        return Ok(keys);
    }
    let TransportKeys {
        transport_id,
        in_prev,
        in_curr,
        in_next,
        out_curr,
        root_key,
        alice,
    } = keys;

    if let Some(root_key) = root_key {
        let alice = alice.ok_or(Error::InvalidKeyPeriods)?;
        let elapsed = time_period - out_curr.time_period;
        if elapsed == 1 {
            let new_in_next = derive_incoming_handshake_keys(
                &transport_id,
                &root_key,
                alice,
                time_period.checked_add(1).ok_or(Error::InvalidTimePeriod)?,
            )?;
            let new_out =
                derive_outgoing_handshake_keys(&transport_id, &root_key, alice, time_period)?;
            return TransportKeys::handshake(
                transport_id,
                in_curr,
                in_next,
                new_in_next,
                new_out,
                root_key,
                alice,
            );
        } else if elapsed == 2 {
            let new_in_curr =
                derive_incoming_handshake_keys(&transport_id, &root_key, alice, time_period)?;
            let new_in_next = derive_incoming_handshake_keys(
                &transport_id,
                &root_key,
                alice,
                time_period.checked_add(1).ok_or(Error::InvalidTimePeriod)?,
            )?;
            let new_out =
                derive_outgoing_handshake_keys(&transport_id, &root_key, alice, time_period)?;
            return TransportKeys::handshake(
                transport_id,
                in_next,
                new_in_curr,
                new_in_next,
                new_out,
                root_key,
                alice,
            );
        } else {
            return derive_handshake_keys(&transport_id, &root_key, time_period, alice);
        }
    }

    let mut in_prev = in_prev;
    let mut in_curr = in_curr;
    let mut in_next = in_next;
    let mut out_curr = out_curr;
    let active = out_curr.active;
    let mut period = out_curr
        .time_period
        .checked_add(1)
        .ok_or(Error::InvalidTimePeriod)?;
    while period <= time_period {
        let next_period = period.checked_add(1).ok_or(Error::InvalidTimePeriod)?;
        let next_tag = rotate_key(in_next.tag_key(), next_period)?;
        let next_header = rotate_key(in_next.header_key(), next_period)?;
        in_prev = in_curr;
        in_curr = in_next;
        in_next = IncomingKeys {
            tag_key: next_tag,
            header_key: next_header,
            time_period: next_period,
            window_base: 0,
            window_bitmap: [0u8; REORDERING_WINDOW_SIZE / 8],
        };

        let out_tag = rotate_key(out_curr.tag_key(), period)?;
        let out_header = rotate_key(out_curr.header_key(), period)?;
        out_curr = OutgoingKeys {
            tag_key: out_tag,
            header_key: out_header,
            time_period: period,
            stream_counter: 0,
            active,
        };
        period = next_period;
    }
    TransportKeys::rotation(transport_id, in_prev, in_curr, in_next, out_curr)
}

/// Encodes the 16-byte pseudo-random stream tag.
pub fn encode_tag(
    tag_key: &SecretKey,
    protocol_version: u16,
    stream_number: u64,
) -> Result<[u8; TAG_LENGTH], Error> {
    if stream_number > u32::MAX as u64 {
        return Err(Error::InvalidStreamNumber);
    }
    let mut input = [0u8; 10];
    input[..2].copy_from_slice(&protocol_version.to_be_bytes());
    input[2..].copy_from_slice(&stream_number.to_be_bytes());
    let mac = mac_raw(tag_key, &input);
    let mut tag = [0u8; TAG_LENGTH];
    tag.copy_from_slice(&mac[..TAG_LENGTH]);
    Ok(tag)
}

fn derive_tag_key(
    root_key: &SecretKey,
    transport_id: &TransportId,
    belongs_to_alice: bool,
) -> Result<SecretKey, Error> {
    let label = if belongs_to_alice {
        ALICE_TAG_LABEL
    } else {
        BOB_TAG_LABEL
    };
    Ok(derive_key(
        label,
        root_key,
        &[transport_id.as_str().as_bytes()],
    )?)
}

fn derive_header_key(
    root_key: &SecretKey,
    transport_id: &TransportId,
    belongs_to_alice: bool,
) -> Result<SecretKey, Error> {
    let label = if belongs_to_alice {
        ALICE_HEADER_LABEL
    } else {
        BOB_HEADER_LABEL
    };
    Ok(derive_key(
        label,
        root_key,
        &[transport_id.as_str().as_bytes()],
    )?)
}

fn rotate_key(key: &SecretKey, time_period: i64) -> Result<SecretKey, Error> {
    if time_period < 0 {
        return Err(Error::InvalidTimePeriod);
    }
    let period = (time_period as u64).to_be_bytes();
    Ok(derive_key(ROTATE_LABEL, key, &[&period])?)
}

fn derive_incoming_handshake_keys(
    transport_id: &TransportId,
    root_key: &SecretKey,
    we_are_alice: bool,
    time_period: i64,
) -> Result<IncomingKeys, Error> {
    if time_period < 0 {
        return Err(Error::InvalidTimePeriod);
    }
    let belongs_to_alice = !we_are_alice;
    let period = (time_period as u64).to_be_bytes();
    let tag_label = if belongs_to_alice {
        ALICE_HANDSHAKE_TAG_LABEL
    } else {
        BOB_HANDSHAKE_TAG_LABEL
    };
    let header_label = if belongs_to_alice {
        ALICE_HANDSHAKE_HEADER_LABEL
    } else {
        BOB_HANDSHAKE_HEADER_LABEL
    };
    let tag = derive_key(
        tag_label,
        root_key,
        &[transport_id.as_str().as_bytes(), &period],
    )?;
    let header = derive_key(
        header_label,
        root_key,
        &[transport_id.as_str().as_bytes(), &period],
    )?;
    Ok(IncomingKeys::new(tag, header, time_period))
}

fn derive_outgoing_handshake_keys(
    transport_id: &TransportId,
    root_key: &SecretKey,
    we_are_alice: bool,
    time_period: i64,
) -> Result<OutgoingKeys, Error> {
    if time_period < 0 {
        return Err(Error::InvalidTimePeriod);
    }
    let period = (time_period as u64).to_be_bytes();
    let tag_label = if we_are_alice {
        ALICE_HANDSHAKE_TAG_LABEL
    } else {
        BOB_HANDSHAKE_TAG_LABEL
    };
    let header_label = if we_are_alice {
        ALICE_HANDSHAKE_HEADER_LABEL
    } else {
        BOB_HANDSHAKE_HEADER_LABEL
    };
    let tag = derive_key(
        tag_label,
        root_key,
        &[transport_id.as_str().as_bytes(), &period],
    )?;
    let header = derive_key(
        header_label,
        root_key,
        &[transport_id.as_str().as_bytes(), &period],
    )?;
    Ok(OutgoingKeys::new(tag, header, time_period, true))
}
