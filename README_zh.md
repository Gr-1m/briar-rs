# Briar-rs

[English](README.md) | **简体中文**

Rust 重构中的 Briar/Bramble 核心，按“协议层 → core/API → UI 契约”分层。

## Crate 分层

```mermaid
flowchart TB
  UI["Android / desktop / iOS / headless UI"] --> FFI["briar-ffi<br/>UniFFI bindings"]
  FFI --> BAPI["briar-api<br/>BriarClient + DTO + events"]
  BAPI --> BCORE["briar-core<br/>implementation"]
  BCORE --> API["bramble-api<br/>service ports"]
  BCORE --> PROTO["protocol crates<br/>bramble-bdf / crypto / transport / sync"]
  BAPI --> PROTO
  BCORE --> CORE["bramble-core<br/>adapters"]
  CORE --> API
  CORE --> PROTO
```

- `bramble-bdf`：BDF reader/writer。
- `bramble-crypto`：hash/MAC、Ed25519、X25519、XSalsa20-Poly1305、scrypt、onion、armour。
- `bramble-transport`：record framing、transport stream、transport key、reordering window。
- `bramble-tor`：Tor control-port 认证/`ADD_ONION`/`DEL_ONION`、SOCKS5 连接，以及受控 tor 子进程的启动、bootstrap 等待和 cookie 认证；`briar-core::complete_tor_handshake` 通过 SOCKS 完成 BQP → BHP → contact exchange。
- `bramble-sync`：sync record、message/group factory、sync 标识符、duplex Offer/Request/Message/Ack session。
- `bramble-api`：core service ports、共享 identity/event 契约，以及 BQP key agreement。
- `bramble-core`：`bramble-api` 的默认实现与组合根。
- `briar-api`：**UI 只依赖这一层**。包含 `BriarClient`、DTO、事件、能力声明，不依赖具体 core。
- `briar-core`：`briar-api` 的实现。当前为 reference core，identity/contact/conversation/text messaging 已跑通真实 Briar 作者/分组/消息格式；支持加密 BDF 文件持久化和 simplex sync stream。
- `briar-ffi`：UniFFI adapter。生成的 Kotlin/Swift/... bindings 只暴露 `briar-api` 契约。

## UI 接入方式

UI 侧只依赖 `briar-api`：

```rust
let client: Arc<dyn BriarClient> = Arc::new(InMemoryBriar::new("alice")?);
let listener: Arc<dyn EventListener> = ...;
let _subscription = client.subscribe(listener);
client.start()?;

let contact = client.add_contact(author, Some("Bob".into()), true)?;
client.send_message(contact.id, "hello")?;
```

- `Capabilities` 用于能力探测；当前声明 `messaging`、`attachments`、`blogs`、`forums`、`private_groups`、`introductions`、`avatars`、`feeds`、`sharing` 和 `auto_delete`。
- 事件通过 `subscribe()` 返回的 `Subscription` 生命周期管理。
- DTO 与命令均为拥有所有权的数据，`briar-ffi` 已生成 UniFFI scaffolding。

### FFI bindings

```bash
cargo build -p briar-ffi
cargo run -p briar-ffi --bin uniffi-bindgen -- \
  generate --library target/debug/libbriar_ffi.so \
  --language kotlin --out-dir target/uniffi-kotlin
```

已验证生成 `target/uniffi-kotlin/uniffi/briar_ffi/briar_ffi.kt`（6409 行）。

## 当前状态

- 协议层已有完整 wire-format 测试：BDF、crypto、transport、sync。
- core/API 分离已完成：`bramble-api` ↔ `bramble-core`，`briar-api` ↔ `briar-core`。
- 已实现 identity、contacts、conversations、text messages 的 reference vertical slice，并验证 group/message 的真实 ID 计算。
- 已实现加密 BDF 文件持久化（scrypt + XSalsa20-Poly1305）和 simplex sync stream（可包在 `bramble-transport` 加密流上）。
- 已实现 UniFFI adapter，并实际生成 Kotlin bindings。
- 已实现 BQP v4 key agreement：QR payload（commitment + BDF transport descriptors）、KEY/CONFIRM/ABORT record、X25519 派生、双方 confirmation MAC、master key 派生；两方握手测试和 commitment 篡改测试通过。
- 已实现 BHP contact master key 派生（2DH：ee/se/es）和角色绑定的 ownership proof；双方派生与 proof 校验测试通过。
- 已实现 BHP record exchange（minor version、ephemeral public key、proof，wire 版本 0）和 static master/handshake root/handshake-mode transport keys 派生；BQP → BHP → transport keys 集成测试验证双方共享 secret 和双向 tag/header key 对齐。
- 已实现 duplex sync session：双方交换 Versions/Offer，只 Request 缺失消息，按请求发送 Message，交换 Ack；通过 offer 差集判断对端是否会 Request，避免“双方都无缺失”时关闭写端死锁；writer 线程与 reader 并行，避免大消息互相阻塞。
- 已实现 per-contact auto-delete：可设置/关闭保留时长，超期消息在 conversations/messages/send/mark_read 路径清理，发送 `ConversationMessageRemoved` 事件；策略随加密文件持久化，旧 store 文件缺少该字段时默认为关闭。
- 已实现 attachment client：Briar 兼容的 attachment message body（BDF `[1, contentType]` + payload）、private message attachment headers（BDF `[0, text, [[id, contentType]]]`）、本地读写/删除、同步传输、加密持久化；记录大小上限沿用 32 KiB message body。
- 已实现 blog client：`org.briarproject.briar.blog` group、`[author, rssFeed]` descriptor、签名 blog post body `[0, text, sig]`、签名 comment body `[1, text, parent, parent, sig]`、发帖/评论/列表/read 状态、加密持久化、reopen 时重新验签，以及经 sharing invitation 后的远端 post/comment 同步；尚未实现跨 blog wrapped comment 和 remote blog discovery；RSS ingestion 由 feed client 写入 feed blog。
- 已实现 forum client：`org.briarproject.briar.forum` group、`[name, salt]` descriptor、签名 post body `[parent, author, text, sig]`、thread parent、发帖/列表/read 状态、删除 forum、加密持久化、reopen 时重新验签，以及经邀请后的远端 post 同步。
- 已实现 avatar client：按 author ID 的 avatar group（descriptor = author ID）、单条 update message（BDF `[0, version, contentType]` + 图片字节）、version 单调更新、contact sync 传输、对端头像落库/事件、加密持久化；头像大小限制为单条 sync message body。
- 已实现 feed client：RSS 2.0 / Atom 解析（title/link/summary/published/guid）、add/remove/refresh、条目持久化，并为每个 feed 创建 `rssFeed=true` 的签名 blog；新条目自动转成 signed blog post，重复 refresh 按 entry ID 去重。文档由平台层下载后传入，core 不发起网络请求。
- 已实现 private group client：`org.briarproject.briar.privategroup` group、`[creator, name, salt]` descriptor、成员集合、签名 post body `[1, author, parent, previous, text, sig]`、加密持久化、reopen 时重新验签，以及经 sharing invitation 后的远端 post 同步；join/invite token 和成员同步仍是简化实现。
- 已实现 introduction wire/crypto + 三方 session：REQUEST/ACCEPT/DECLINE/AUTH/ACTIVATE/ABORT、session ID、X25519 master key、ALICE/BOB MAC key、AUTH MAC/签名、ACTIVATE MAC；introducer 在两条 contact-group 之间转发 Accept/Auth/Activate，introducee 在 Activate 验证后加入对方 contact；session、ephemeral key 和待发/已收消息随文件/SQLCipher 持久化，reopen 后可继续。
- 已实现 Java-style sharing wire：按 shareable client 使用独立 contact group（`blog.sharing`、`forum.sharing`、`privategroup.invitation`），INVITE 为 `[0, previous, descriptor, text]`，ACCEPT/DECLINE/LEAVE/ABORT 为 `[type, shareableId, previous]`；blog/forum descriptor 使用真实 blog/forum group descriptor。
- 已实现 sharing 状态枚举并持久化：`Start / LocalInvited / RemoteInvited / Sharing / LocalLeft / RemoteHanging`。
- private group invitation：creator signature over `[timestamp, contactGroupId, privateGroupId]`、JOIN message signature over `[groupId, timestamp, member, invite]`、join 消息持久化/同步和成员更新；测试覆盖 invite → accept → join 传播。
- 已实现 contact exchange：从 BHP master key 派生 contact-exchange header/nonce keys，使用 `bramble-transport` stream encryption + BDF contact info 交换 author/transport properties/timestamp，签名验证通过；`add_contact_from_exchange` 使用协商 timestamp 落库。
- 已实现 transport stream manager：handshake/rotation keys、stream number 分配、tag/header/frame material、time-period rotation。
- 新增 TCP LAN 两实例测试：真实 `TcpListener`/`TcpStream` 上跑 BQP → BHP → contact exchange → add contact，再用第二条 TCP 连接同步消息；验证双端 contact/author 和消息内容。
- 新增 desktop adapter crate `briar-desktop`：包装 `briar-api`，提供事件轮询、命令委托和 subscription 生命周期；已用真实 core + event 测试。
- 新增 SQLCipher store：`InMemoryBriar::open_sqlcipher` / FFI `open_sqlcipher`，SQLCipher page encryption + 事务写入；schema 已拆为 identity/contact/message/attachment/blog/forum/private group/share 等实体表。
- 新增 `briar-headless` contract harness，实际跑通 contacts/messages/attachments/blog/forum/private group/introduction/share/feed 的 API 路径；这是平台 UI 的 CI smoke baseline。
- Android adapter 已用 AGP 8.7.3 / Kotlin 2.0.21 / compileSdk 35 构建通过，并运行 `testDebugUnitTest`；SQLCipher 不读取旧 snapshot schema。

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

## 未覆盖范围与明确边界

以下 Java Briar 功能尚未在本仓库实现，属于后续协议/平台工作，不应把当前 core 当作完整产品：

- **Bluetooth/mailbox 插件**：BlueZ/Android Bluetooth transport 和 mailbox 协议未实现。Tor 已有 control/SOCKS、进程生命周期、hidden service 与 BQP/BHP 经 SOCKS 的测试（用 fake SOCKS/control 服务，不依赖真实 Tor daemon）。
- **Blog wrapped comment / remote discovery**：同 blog 评论和 RSS 条目转 blog post 已实现；跨 blog wrapped comment、远端 blog 发现未实现。
- **Android native 产物**：Android adapter 已编译并跑 JVM 单测，但 AAR 不含 `libbriar_ffi.so` 的 ABI 版本；真机运行需要 NDK + Rust Android targets。

这些边界不影响 `briar-api` 契约的 UI 接入，但影响与 Java Briar 的完整功能对等。

## 存储选择

`briar-core` 保留 `EncryptedFileStore`（BDF + scrypt + XSalsa20-Poly1305，整体快照、原子 rename）作为兼容/便携后端；`SqlCipherStore`（SQLCipher page encryption + transaction + 实体表）作为生产候选。

SQLCipher schema 使用实体表：`identity`、`contacts`、`messages`、`attachments`、`sharing_messages`、`blogs`、`blog_posts`、`blog_comments`、`forums`、`forum_posts`、`private_groups`、`private_group_members`、`private_group_messages`、`private_group_joins`、`avatars`、`feeds`、`feed_entries`、`introductions`、`introduction_sessions`、`shares`、`sharing_invitations`、`sharing_states`，另有 `meta` 保存游标。旧 `briar_state(version, data)` snapshot 不再读取；BDF 仅用于 author 等小型嵌套值和 raw sync message。`storage::tests::sqlcipher_schema_uses_entity_tables` 校验表结构。

## 验证

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## 许可证

GPL-3.0-or-later，见 [LICENSE](LICENSE)。
