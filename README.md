# Briar-rs

**English** | [简体中文](README_zh.md)

A Rust reimplementation of the Briar/Bramble core, layered as
"protocol crates → core/API → UI contract".

## Crate layering

```mermaid
flowchart TB
  UI["Android / desktop / iOS / headless UI"] --> FFI["briar-ffi<br/>UniFFI bindings"]
  FFI --> BAPI["briar-api<br/>BriarClient + DTOs + events"]
  BAPI --> BCORE["briar-core<br/>implementation"]
  BCORE --> API["bramble-api<br/>service ports"]
  BCORE --> PROTO["protocol crates<br/>bramble-bdf / crypto / transport / sync"]
  BAPI --> PROTO
  BCORE --> CORE["bramble-core<br/>adapters"]
  CORE --> API
  CORE --> PROTO
```

- `bramble-bdf`: BDF reader/writer.
- `bramble-crypto`: hash/MAC, Ed25519, X25519, XSalsa20-Poly1305, scrypt, onion, armour.
- `bramble-transport`: record framing, transport streams, transport keys, reordering window.
- `bramble-tor`: Tor control-port authentication, `ADD_ONION`/`DEL_ONION`, SOCKS5 connections, plus a managed tor subprocess with bootstrap waiting and cookie authentication; `briar-core::complete_tor_handshake` runs BQP → BHP → contact exchange over SOCKS.
- `bramble-sync`: sync records, message/group factories, sync identifiers, duplex Offer/Request/Message/Ack sessions.
- `bramble-api`: core service ports, shared identity/event contracts, and BQP key agreement.
- `bramble-core`: default implementations of `bramble-api` and the composition root.
- `briar-api`: **the only layer UIs depend on**. Contains `BriarClient`, DTOs, events, and capability declarations; depends on no concrete core.
- `briar-core`: the `briar-api` implementation. Currently a reference core: identity/contacts/conversations/text messaging already speak real Briar author, group, and message formats; supports encrypted BDF file persistence and a simplex sync stream.
- `briar-ffi`: UniFFI adapter. Generated Kotlin/Swift/... bindings expose only the `briar-api` contract.

## UI integration

UIs depend only on `briar-api`:

```rust
let client: Arc<dyn BriarClient> = Arc::new(InMemoryBriar::new("alice")?);
let listener: Arc<dyn EventListener> = ...;
let _subscription = client.subscribe(listener);
client.start()?;

let contact = client.add_contact(author, Some("Bob".into()), true)?;
client.send_message(contact.id, "hello")?;
```

- `Capabilities` is used for capability detection; the current implementation declares `messaging`, `attachments`, `blogs`, `forums`, `private_groups`, `introductions`, `avatars`, `feeds`, `sharing`, and `auto_delete`.
- Events are managed through the `Subscription` lifetime returned by `subscribe()`.
- DTOs and commands are owned data; `briar-ffi` already generates UniFFI scaffolding.

### FFI bindings

```bash
cargo build -p briar-ffi
cargo run -p briar-ffi --bin uniffi-bindgen -- \
  generate --library target/debug/libbriar_ffi.so \
  --language kotlin --out-dir target/uniffi-kotlin
```

Verified: generates `target/uniffi-kotlin/uniffi/briar_ffi/briar_ffi.kt` (6409 lines).

## Current status

- The protocol layer has complete wire-format tests: BDF, crypto, transport, sync.
- core/API separation is done: `bramble-api` ↔ `bramble-core`, `briar-api` ↔ `briar-core`.
- A reference vertical slice for identity, contacts, conversations, and text messages is implemented, with real ID computation for groups and messages verified.
- Encrypted BDF file persistence (scrypt + XSalsa20-Poly1305) and a simplex sync stream (wrappable in a `bramble-transport` encrypted stream) are implemented.
- The UniFFI adapter is implemented and has actually generated Kotlin bindings.
- BQP v4 key agreement is implemented: QR payload (commitment + BDF transport descriptors), KEY/CONFIRM/ABORT records, X25519 derivation, mutual confirmation MACs, master key derivation; two-party handshake tests and commitment-tampering tests pass.
- BHP contact master key derivation (2DH: ee/se/es) and role-bound ownership proofs are implemented; both sides' derivation and proof verification tests pass.
- BHP record exchange (minor version, ephemeral public key, proof, wire version 0) and static master/handshake-root/handshake-mode transport key derivation are implemented; a BQP → BHP → transport keys integration test verifies the shared secret and matching tag/header keys in both directions.
- Duplex sync sessions are implemented: both sides exchange Versions/Offer, Request only missing messages, send Messages on request, and exchange Acks; the offer diff decides whether the peer will Request, avoiding the "both sides have nothing missing" write-close deadlock; a writer thread runs alongside the reader so large messages do not block each other.
- Per-contact auto-delete is implemented: the retention duration can be set and disabled, expired messages are purged on the conversations/messages/send/mark_read paths, and a `ConversationMessageRemoved` event is emitted; the policy is persisted with the encrypted file, and older store files without the field default to disabled.
- The attachment client is implemented: Briar-compatible attachment message body (BDF `[1, contentType]` + payload), private message attachment headers (BDF `[0, text, [[id, contentType]]]`), local read/write/delete, sync transfer, and encrypted persistence; the size limit follows the 32 KiB message body.
- The blog client is implemented: `org.briarproject.briar.blog` group, `[author, rssFeed]` descriptor, signed blog post body `[0, text, sig]`, signed comment body `[1, text, parent, parent, sig]`, posting/commenting/listing/read state, encrypted persistence, signature re-verification on reopen, and remote post/comment sync after a sharing invitation; cross-blog wrapped comments and remote blog discovery are not implemented; RSS ingestion writes into the feed blog via the feed client.
- The forum client is implemented: `org.briarproject.briar.forum` group, `[name, salt]` descriptor, signed post body `[parent, author, text, sig]`, thread parents, posting/listing/read state, forum deletion, encrypted persistence, signature re-verification on reopen, and remote post sync after an invitation.
- The avatar client is implemented: per-author avatar group (descriptor = author ID), a single update message (BDF `[0, version, contentType]` + image bytes), monotonically increasing versions, contact sync transfer, peer avatar storage/events, and encrypted persistence; avatar size is limited to a single sync message body.
- The feed client is implemented: RSS 2.0 / Atom parsing (title/link/summary/published/guid), add/remove/refresh, entry persistence, and a signed blog with `rssFeed=true` for each feed; new entries become signed blog posts automatically, and repeated refreshes de-duplicate by entry ID. Documents are downloaded by the platform layer and passed in; the core makes no network requests.
- The private group client is implemented: `org.briarproject.briar.privategroup` group, `[creator, name, salt]` descriptor, member sets, signed post body `[1, author, parent, previous, text, sig]`, encrypted persistence, signature re-verification on reopen, and remote post sync after a sharing invitation; join/invite tokens and member sync remain simplified.
- Introduction wire/crypto and three-party sessions are implemented: REQUEST/ACCEPT/DECLINE/AUTH/ACTIVATE/ABORT, session IDs, X25519 master keys, ALICE/BOB MAC keys, AUTH MACs/signatures, and ACTIVATE MACs; the introducer forwards Accept/Auth/Activate between the two contact groups, and the introducee adds the peer as a contact after verifying Activate; sessions, ephemeral keys, and pending/received messages persist with the file/SQLCipher store and survive reopen.
- Java-style sharing wire is implemented: each shareable client uses its own contact group (`blog.sharing`, `forum.sharing`, `privategroup.invitation`); INVITE is `[0, previous, descriptor, text]`, ACCEPT/DECLINE/LEAVE/ABORT are `[type, shareableId, previous]`; blog/forum descriptors use the real blog/forum group descriptors.
- Sharing state enums are implemented and persisted: `Start / LocalInvited / RemoteInvited / Sharing / LocalLeft / RemoteHanging`.
- Private group invitations: creator signature over `[timestamp, contactGroupId, privateGroupId]`, JOIN message signature over `[groupId, timestamp, member, invite]`, join message persistence/sync, and member updates; tests cover invite → accept → join propagation.
- Contact exchange is implemented: contact-exchange header/nonce keys derived from the BHP master key, `bramble-transport` stream encryption plus BDF contact info exchanging author/transport properties/timestamp, with signature verification; `add_contact_from_exchange` stores the negotiated timestamp.
- The transport stream manager is implemented: handshake/rotation keys, stream number allocation, tag/header/frame material, and time-period rotation.
- A two-instance TCP LAN test was added: BQP → BHP → contact exchange → add contact over real `TcpListener`/`TcpStream`, then message sync over a second TCP connection; verifies contact/author and message content on both sides.
- The `briar-desktop` adapter crate was added: wraps `briar-api`, provides event polling, command delegation, and subscription lifetimes; tested against the real core with events.
- The SQLCipher store was added: `InMemoryBriar::open_sqlcipher` / FFI `open_sqlcipher`, SQLCipher page encryption with transactional writes; the schema is split into entity tables for identity/contact/message/attachment/blog/forum/private group/share and more.
- The `briar-headless` contract harness was added: it exercises the API paths for contacts/messages/attachments/blog/forum/private group/introduction/share/feed; this is the CI smoke baseline for platform UIs.
- The Android adapter builds with AGP 8.7.3 / Kotlin 2.0.21 / compileSdk 35 and runs `testDebugUnitTest`; SQLCipher does not read the old snapshot schema.

## Java interop vectors

`interop/java/BriarVectors.java` is an independent Java implementation of the
Bramble BLAKE2b framing, BQP commitment/confirmation derivation,
contact-exchange header/nonce derivation, and BHP 2DH master-key derivation.
It uses JDK X25519 and no Rust or Bouncy Castle code.

```bash
javac -d /tmp interop/java/BriarVectors.java
java -cp /tmp BriarVectors
```

`crates/bramble-core/tests/java_vectors.rs` pins the Java output:

- BQP commitment `a47ae1cd31f30bf500a36dac00076298`
- contact-exchange header `a3f46f56...d0ff41`
- contact-exchange nonce `5158432f...1ec02f`
- confirmation MAC `a0f98999...b0e2f9`
- BHP master key `8ebaad4c...991889`

This is a cross-implementation vector check, not a run of the full Briar Java
state machine.

## Out of scope and explicit boundaries

The following Java Briar features are not implemented in this repository. They
are follow-up protocol/platform work; the current core should not be treated as
a complete product.

- **Bluetooth/mailbox plugins**: the BlueZ/Android Bluetooth transport and the
  mailbox protocol are not implemented. Tor already has control/SOCKS, process
  lifecycle, hidden service, and BQP/BHP-over-SOCKS tests (against fake
  SOCKS/control services, without a real Tor daemon).
- **Blog wrapped comments / remote discovery**: same-blog comments and RSS
  entries as blog posts are implemented; cross-blog wrapped comments and remote
  blog discovery are not.
- **Android native artifacts**: the Android adapter compiles and runs JVM unit
  tests, but the AAR does not contain ABI builds of `libbriar_ffi.so`; running on
  a device needs the NDK plus Rust Android targets.

These boundaries do not affect UI integration through the `briar-api` contract,
but they do affect full feature parity with Java Briar.

## Storage choice

`briar-core` keeps `EncryptedFileStore` (BDF + scrypt + XSalsa20-Poly1305,
whole-snapshot, atomic rename) as a compatibility/portable backend, with
`SqlCipherStore` (SQLCipher page encryption + transactions + entity tables) as
the production candidate.

The SQLCipher schema uses entity tables: `identity`, `contacts`, `messages`,
`attachments`, `sharing_messages`, `blogs`, `blog_posts`, `blog_comments`,
`forums`, `forum_posts`, `private_groups`, `private_group_members`,
`private_group_messages`, `private_group_joins`, `avatars`, `feeds`,
`feed_entries`, `introductions`, `introduction_sessions`, `shares`,
`sharing_invitations`, `sharing_states`, plus `meta` for cursors. The old
`briar_state(version, data)` snapshot is no longer read; BDF is only used for
small nested values such as authors and for raw sync messages.
`storage::tests::sqlcipher_schema_uses_entity_tables` checks the table layout.

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
