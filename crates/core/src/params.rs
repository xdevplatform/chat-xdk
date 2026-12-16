//! Parameter structs for the SDK methods that encrypt, decrypt, and sign.
//!
//! Each struct is `#[non_exhaustive]`: build it with `new()`, which takes the
//! required fields, and set the optional ones with its `with_*` methods, so
//! call sites name every value they set and new optional protocol fields can
//! be added without breaking existing callers. The fields stay public to
//! read and to assign:
//!
//! ```rust,no_run
//! # use chat_xdk_core::{ChatCore, EncryptMessageParams, SetIdentityParams};
//! # fn example(
//! #     chat: &ChatCore,
//! #     signing_key_version: &str,
//! #     conversation_id: &str,
//! # ) -> Result<(), chat_xdk_core::error::SdkError> {
//! chat.set_identity(&SetIdentityParams::new("1876543210", signing_key_version))?;
//! let params = EncryptMessageParams::new(conversation_id, "Hello").with_ttl_msec(86_400_000);
//! // The SDK generates the message id; read it back from the result.
//! let payload = chat.encrypt_message(&params)?;
//! let message_id = payload.message_id;
//! # Ok(())
//! # }
//! ```
//!
//! A message with files is built before its files are encrypted: each file's
//! attachment names the media hash key its upload started with, and each
//! file is then encrypted with [`EncryptFileParams`] or
//! [`FileEncryptorParams`] from the returned payload's `event_b64`. Upload
//! each file for one message only: reusing another message's uploads can give
//! this message that message's id.
//!
//! Identity fields (`sender_id`, `signing_key_version`) and key fields
//! (`conversation_key`, `conversation_key_version`) are optional overrides:
//! when unset they resolve from the session identity and the opt-in key
//! cache. An unset override and an explicit value produce byte-identical
//! signed output for the same logical inputs.

use std::collections::HashMap;

use zeroize::Zeroize;

use crate::crypto::keys::XChatConversationKey;
use crate::types::{
    AttachmentDescriptor, CallToAction, ConversationKeyRecord, EntityDescriptor, PublicKeyInput,
    PublicKeyRecord, QuickReply, ScreenCaptureChange, SendProblem, SigningKeyEntry,
};

/// Convert an override string into storage form: an empty string means
/// "not set", so FFI layers that cannot express `Option` can pass `""`.
fn non_empty(s: impl Into<String>) -> Option<String> {
    let s = s.into();
    (!s.is_empty()).then_some(s)
}

/// Parameters for [`crate::ChatCore::set_identity`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SetIdentityParams {
    /// Your user id (or the app owner's user id in connected-app mode).
    pub user_id: String,
    /// The `public_key_version` the X API returned when your keys were
    /// registered.
    pub signing_key_version: String,
    /// Client application ID. When set, turns on connected-app mode for this
    /// session: non-self 1:1 and group sends, actions, and key changes sign
    /// with the app owner's key on behalf of the authorized connected user.
    pub client_app_id: Option<String>,
}

impl SetIdentityParams {
    /// Create params with `user_id` and `signing_key_version`.
    pub fn new(user_id: impl Into<String>, signing_key_version: impl Into<String>) -> Self {
        Self {
            user_id: user_id.into(),
            signing_key_version: signing_key_version.into(),
            client_app_id: None,
        }
    }

    /// Enable connected-app mode for this session using `client_app_id`.
    pub fn with_client_app_id(mut self, client_app_id: impl Into<String>) -> Self {
        self.client_app_id = non_empty(client_app_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::import_keys`].
///
/// The key bytes are zeroized when the params are dropped and are redacted
/// from `Debug` output.
#[derive(Clone)]
#[non_exhaustive]
pub struct ImportKeysParams {
    /// The key blob from `export_keys`: 32 bytes (the identity key) or 64
    /// (the identity and signing keys).
    pub keys: Vec<u8>,
    /// The `public_key_version` the X API returned when the keys were
    /// registered. When set, it becomes the signing-key version, as with
    /// `set_identity`; when unset, the chat has no signing-key version until
    /// `set_identity` sets one.
    pub signing_key_version: Option<String>,
}

impl ImportKeysParams {
    /// Create params with the key blob; `signing_key_version` defaults to
    /// `None`.
    pub fn new(keys: impl Into<Vec<u8>>) -> Self {
        Self {
            keys: keys.into(),
            signing_key_version: None,
        }
    }

    /// Set the registered `public_key_version` of the keys.
    pub fn with_signing_key_version(mut self, signing_key_version: impl Into<String>) -> Self {
        self.signing_key_version = non_empty(signing_key_version);
        self
    }
}

impl Drop for ImportKeysParams {
    fn drop(&mut self) {
        self.keys.zeroize();
    }
}

impl std::fmt::Debug for ImportKeysParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportKeysParams")
            .field("keys", &"[REDACTED]")
            .field("signing_key_version", &self.signing_key_version)
            .finish()
    }
}

/// Parameters for [`crate::ChatCore::encrypt_message`].
///
/// The conversation key is zeroized when the params are dropped and is
/// redacted from `Debug` output. No `PartialEq` is derived:
/// equality would byte-compare the key non-constant-time.
#[derive(Clone)]
#[non_exhaustive]
pub struct EncryptMessageParams {
    /// ID of the conversation the message belongs to.
    pub conversation_id: String,
    /// The plaintext message text.
    pub text: String,
    /// User ID of the sender; resolves from the session identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the message; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
    /// Raw 32-byte conversation key used to encrypt the message content;
    /// resolves from the key cache when unset (set together with
    /// `conversation_key_version`).
    pub conversation_key: Option<Vec<u8>>,
    /// Version of the conversation key used for encryption; resolves from the
    /// key cache when unset (set together with `conversation_key`).
    pub conversation_key_version: Option<String>,
    /// Rich-text entities (URLs, mentions, hashtags, cashtags, emails) to
    /// embed. Extracted automatically from `text` when unset (`None`); an
    /// explicit list overrides extraction, and an empty list sends none.
    pub entities: Option<Vec<EntityDescriptor>>,
    /// Optional attachments: posts, links, and files (media, and link-card
    /// images), each file named by the media hash key its upload started
    /// with.
    pub attachments: Option<Vec<AttachmentDescriptor>>,
    /// Optional quick reply: a request offering selectable options, or a
    /// response selecting one.
    pub quick_reply: Option<QuickReply>,
    /// Optional call-to-action buttons (label plus URL) attached to the message.
    pub ctas: Option<Vec<CallToAction>>,
    /// Whether to send a push notification. `None` defaults to `true`.
    pub should_notify: Option<bool>,
    /// Optional TTL in milliseconds for disappearing messages.
    pub ttl_msec: Option<i64>,
}

impl EncryptMessageParams {
    /// Create params with required fields; all optional fields default to `None`.
    pub fn new(conversation_id: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            text: text.into(),
            sender_id: None,
            signing_key_version: None,
            conversation_key: None,
            conversation_key_version: None,
            entities: None,
            attachments: None,
            quick_reply: None,
            ctas: None,
            should_notify: None,
            ttl_msec: None,
        }
    }

    /// Set the rich-text entities (URLs, mentions, etc.) to embed.
    pub fn with_entities(mut self, entities: Vec<EntityDescriptor>) -> Self {
        self.entities = Some(entities);
        self
    }

    /// Set the attachments: posts, links, and files, each file named by the
    /// media hash key its upload started with.
    pub fn with_attachments(mut self, attachments: Vec<AttachmentDescriptor>) -> Self {
        self.attachments = Some(attachments);
        self
    }

    /// Set the quick reply: a request offering options, or a response
    /// selecting one.
    pub fn with_quick_reply(mut self, quick_reply: QuickReply) -> Self {
        self.quick_reply = Some(quick_reply);
        self
    }

    /// Set the call-to-action buttons (label plus URL) attached to the message.
    pub fn with_ctas(mut self, ctas: Vec<CallToAction>) -> Self {
        self.ctas = Some(ctas);
        self
    }

    /// Set whether to send a push notification.
    pub fn with_should_notify(mut self, should_notify: bool) -> Self {
        self.should_notify = Some(should_notify);
        self
    }

    /// Set the TTL in milliseconds of a disappearing message.
    pub fn with_ttl_msec(mut self, ttl_msec: i64) -> Self {
        self.ttl_msec = Some(ttl_msec);
        self
    }

    /// Set the explicit conversation key and its version.
    ///
    /// The two travel together: the version names the key the recipients use
    /// to decrypt, so setting one without the other is rejected at encrypt
    /// time.
    pub fn with_conversation_key(
        mut self,
        conversation_key: Vec<u8>,
        conversation_key_version: impl Into<String>,
    ) -> Self {
        self.conversation_key = Some(conversation_key);
        self.conversation_key_version = Some(conversation_key_version.into());
        self
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required in connected-app mode when both
    /// participants authorize this app).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

impl Drop for EncryptMessageParams {
    fn drop(&mut self) {
        self.conversation_key.zeroize();
    }
}

impl std::fmt::Debug for EncryptMessageParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptMessageParams")
            .field("conversation_id", &self.conversation_id)
            .field("text", &self.text)
            .field("sender_id", &self.sender_id)
            .field("signing_key_version", &self.signing_key_version)
            .field(
                "conversation_key",
                &self.conversation_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("conversation_key_version", &self.conversation_key_version)
            .field("entities", &self.entities)
            .field("attachments", &self.attachments)
            .field("quick_reply", &self.quick_reply)
            .field("ctas", &self.ctas)
            .field("should_notify", &self.should_notify)
            .field("ttl_msec", &self.ttl_msec)
            .finish()
    }
}

/// Parameters for [`crate::ChatCore::encrypt_forward`].
///
/// A forward is a new message in `conversation_id` that carries another
/// message: its full text and entities as `forwarded_text` and
/// `forwarded_entities`, and its attachments, uploaded again for this
/// conversation, as `attachments`. `text` is the sender's optional comment.
/// A forward with no `forwarded_text` needs `attachments`.
///
/// The conversation key is zeroized when the params are dropped and is
/// redacted from `Debug` output. No `PartialEq` is derived:
/// equality would byte-compare the key non-constant-time.
#[derive(Clone)]
#[non_exhaustive]
pub struct EncryptForwardParams {
    /// ID of the conversation the message is forwarded to.
    pub conversation_id: String,
    /// The full text of the message being forwarded; empty when it has none.
    pub forwarded_text: String,
    /// Rich-text entities of the message being forwarded, as offsets into
    /// `forwarded_text`. Extracted automatically from `forwarded_text` when
    /// unset (`None`); an explicit list overrides extraction, and an empty
    /// list sends none.
    pub forwarded_entities: Option<Vec<EntityDescriptor>>,
    /// Optional comment sent with the forward.
    pub text: Option<String>,
    /// Rich-text entities of the comment, as offsets into `text`. Extracted
    /// automatically from `text` when unset (`None`) and `text` is present; an
    /// explicit list overrides extraction, and an empty list sends none.
    pub entities: Option<Vec<EntityDescriptor>>,
    /// Optional attachments of the message being forwarded, each file
    /// uploaded again to this conversation and named by the media hash key
    /// that upload started with.
    pub attachments: Option<Vec<AttachmentDescriptor>>,
    /// User ID of the sender; resolves from the session identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the message; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
    /// Raw 32-byte conversation key used to encrypt the message content;
    /// resolves from the key cache when unset (set together with
    /// `conversation_key_version`).
    pub conversation_key: Option<Vec<u8>>,
    /// Version of the conversation key used for encryption; resolves from the
    /// key cache when unset (set together with `conversation_key`).
    pub conversation_key_version: Option<String>,
    /// Whether to send a push notification. `None` defaults to `true`.
    pub should_notify: Option<bool>,
    /// Optional TTL in milliseconds for disappearing messages.
    pub ttl_msec: Option<i64>,
}

impl EncryptForwardParams {
    /// Create params with required fields; all optional fields default to
    /// `None`. `forwarded_text` is the full text of the message being
    /// forwarded; pass an empty string for one without text and set
    /// `attachments`.
    pub fn new(conversation_id: impl Into<String>, forwarded_text: impl Into<String>) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            forwarded_text: forwarded_text.into(),
            forwarded_entities: None,
            text: None,
            entities: None,
            attachments: None,
            sender_id: None,
            signing_key_version: None,
            conversation_key: None,
            conversation_key_version: None,
            should_notify: None,
            ttl_msec: None,
        }
    }

    /// Set the rich-text entities of the message being forwarded.
    pub fn with_forwarded_entities(mut self, forwarded_entities: Vec<EntityDescriptor>) -> Self {
        self.forwarded_entities = Some(forwarded_entities);
        self
    }

    /// Set the comment sent with the forward.
    pub fn with_text(mut self, text: impl Into<String>) -> Self {
        self.text = non_empty(text);
        self
    }

    /// Set the rich-text entities of the comment.
    pub fn with_entities(mut self, entities: Vec<EntityDescriptor>) -> Self {
        self.entities = Some(entities);
        self
    }

    /// Set the attachments of the message being forwarded, each file
    /// uploaded again to this conversation.
    pub fn with_attachments(mut self, attachments: Vec<AttachmentDescriptor>) -> Self {
        self.attachments = Some(attachments);
        self
    }

    /// Set whether to send a push notification.
    pub fn with_should_notify(mut self, should_notify: bool) -> Self {
        self.should_notify = Some(should_notify);
        self
    }

    /// Set the TTL in milliseconds of a disappearing message.
    pub fn with_ttl_msec(mut self, ttl_msec: i64) -> Self {
        self.ttl_msec = Some(ttl_msec);
        self
    }

    /// Set the explicit conversation key and its version.
    ///
    /// The two travel together: the version names the key the recipients use
    /// to decrypt, so setting one without the other is rejected at encrypt
    /// time.
    pub fn with_conversation_key(
        mut self,
        conversation_key: Vec<u8>,
        conversation_key_version: impl Into<String>,
    ) -> Self {
        self.conversation_key = Some(conversation_key);
        self.conversation_key_version = Some(conversation_key_version.into());
        self
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required in connected-app mode when both
    /// participants authorize this app).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

impl Drop for EncryptForwardParams {
    fn drop(&mut self) {
        self.conversation_key.zeroize();
    }
}

impl std::fmt::Debug for EncryptForwardParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptForwardParams")
            .field("conversation_id", &self.conversation_id)
            .field("forwarded_text", &self.forwarded_text)
            .field("forwarded_entities", &self.forwarded_entities)
            .field("text", &self.text)
            .field("entities", &self.entities)
            .field("attachments", &self.attachments)
            .field("sender_id", &self.sender_id)
            .field("signing_key_version", &self.signing_key_version)
            .field(
                "conversation_key",
                &self.conversation_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("conversation_key_version", &self.conversation_key_version)
            .field("should_notify", &self.should_notify)
            .field("ttl_msec", &self.ttl_msec)
            .finish()
    }
}

/// Parameters for [`crate::ChatCore::encrypt_reply`].
///
/// The preferred form passes `reply_to_event` — the base64 raw signed event
/// being replied to — and lets the SDK derive the reply preview from it. The
/// `reply_to_*` field overrides remain for callers that no longer hold the
/// raw event.
///
/// When `reply_to_event` is set, recipients validate each preview field
/// against the decrypted original, so an override that diverges from the
/// original (a non-prefix text, a different sender id) produces a preview
/// every recipient flags as invalid.
///
/// The conversation key is zeroized when the params are dropped and is
/// redacted from `Debug` output. No `PartialEq` is derived:
/// equality would byte-compare the key non-constant-time.
#[derive(Clone)]
#[non_exhaustive]
pub struct EncryptReplyParams {
    /// ID of the conversation the reply belongs to.
    pub conversation_id: String,
    /// The plaintext reply text.
    pub text: String,
    /// Base64 of the raw signed event being replied to. The reply preview
    /// (sequence id, message id, sender, text, entities, attachments) is
    /// derived from it and the raw event is embedded so recipients can
    /// validate the preview.
    pub reply_to_event: Option<String>,
    /// Base64 of every raw event held for the target message, in any order
    /// (original message, edits, and any key-change events; extra events are
    /// ignored). The SDK identifies the original message, selects the latest
    /// edit of that target by the original's sender (highest `sequence_id`),
    /// and uses any key-change events as fallback keys after the cache.
    /// Explicit `reply_to_event`, `reply_to_edit_event`, and `reply_to_ckces`
    /// override what `reply_to_events` derives.
    pub reply_to_events: Option<Vec<String>>,
    /// Base64 of the raw signed edit event, when the original was edited.
    pub reply_to_edit_event: Option<String>,
    /// Base64 raw key-change events needed to decrypt the original when it
    /// was encrypted under a different key version than this reply.
    pub reply_to_ckces: Option<Vec<String>>,
    /// User ID of the sender; resolves from the session identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the message; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
    /// Raw 32-byte conversation key used to encrypt the message content;
    /// resolves from the key cache when unset (set together with
    /// `conversation_key_version`).
    pub conversation_key: Option<Vec<u8>>,
    /// Version of the conversation key used for encryption; resolves from the
    /// key cache when unset (set together with `conversation_key`).
    pub conversation_key_version: Option<String>,
    /// The `sequence_id` of the message being replied to; derived from
    /// `reply_to_event` when unset.
    pub reply_to_sequence_id: Option<String>,
    /// The signed `message_id` of the message being replied to; derived from
    /// `reply_to_event` when unset. A reply built without `reply_to_event`
    /// needs it: recipients treat a v1 reply that names no original as
    /// invalid. With `reply_to_event`, one that is not the id the event
    /// carries fails the call with an `InvalidInput` error.
    pub reply_to_message_id: Option<String>,
    /// The user ID of the message's sender, as digits (for the preview);
    /// derived from `reply_to_event` when unset.
    pub reply_to_sender_id: Option<String>,
    /// The text of the message being replied to (for preview); derived from
    /// `reply_to_event` when unset.
    pub reply_to_text: Option<String>,
    /// Rich-text entities (URLs, mentions, hashtags, cashtags, emails) to
    /// embed in the outgoing reply. Extracted automatically from `text` when
    /// unset (`None`); an explicit list overrides extraction, and an empty
    /// list sends none.
    pub entities: Option<Vec<EntityDescriptor>>,
    /// Optional attachments of the outgoing message: posts, links, and files
    /// (media, and link-card images), each file named by the media hash key
    /// its upload started with.
    pub attachments: Option<Vec<AttachmentDescriptor>>,
    /// Optional rich-text entities from the original message (for the reply
    /// preview); derived from `reply_to_event` when unset.
    pub reply_to_entities: Option<Vec<EntityDescriptor>>,
    /// Optional attachments from the original message (for the reply
    /// preview); derived from `reply_to_event` when unset.
    pub reply_to_attachments: Option<Vec<AttachmentDescriptor>>,
    /// `attachment_id` of the one attachment of the original being replied
    /// to; unset replies to the whole message. Requires `reply_to_event`,
    /// which the SDK decrypts to find the attachment and quote only it in
    /// the preview, so `reply_to_attachments` must stay unset.
    pub reply_to_attachment_id: Option<String>,
    /// Optional quick reply: a request offering selectable options, or a
    /// response selecting one.
    pub quick_reply: Option<QuickReply>,
    /// Optional call-to-action buttons (label plus URL) attached to the message.
    pub ctas: Option<Vec<CallToAction>>,
    /// Whether to send a push notification. `None` defaults to `true`.
    pub should_notify: Option<bool>,
    /// Optional TTL in milliseconds for disappearing messages.
    pub ttl_msec: Option<i64>,
}

impl EncryptReplyParams {
    /// Create params with required fields; all optional fields default to
    /// `None`. `reply_to_event` is the base64 raw signed event being replied
    /// to; pass an empty string only when supplying the `reply_to_*` fields
    /// directly instead.
    pub fn new(
        conversation_id: impl Into<String>,
        text: impl Into<String>,
        reply_to_event: impl Into<String>,
    ) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            text: text.into(),
            reply_to_event: non_empty(reply_to_event),
            reply_to_events: None,
            reply_to_edit_event: None,
            reply_to_ckces: None,
            sender_id: None,
            signing_key_version: None,
            conversation_key: None,
            conversation_key_version: None,
            reply_to_sequence_id: None,
            reply_to_message_id: None,
            reply_to_sender_id: None,
            reply_to_text: None,
            entities: None,
            attachments: None,
            reply_to_entities: None,
            reply_to_attachments: None,
            reply_to_attachment_id: None,
            quick_reply: None,
            ctas: None,
            should_notify: None,
            ttl_msec: None,
        }
    }

    /// Set the raw events held for the target message (original, edits, and
    /// any key-change events), in any order.
    pub fn with_reply_to_events(mut self, reply_to_events: Vec<String>) -> Self {
        self.reply_to_events = Some(reply_to_events);
        self
    }

    /// Set the base64 raw signed edit event, when the original was edited.
    pub fn with_reply_to_edit_event(mut self, reply_to_edit_event: impl Into<String>) -> Self {
        self.reply_to_edit_event = non_empty(reply_to_edit_event);
        self
    }

    /// Set the base64 raw key-change events needed to decrypt the original
    /// when it was encrypted under a different key version than this reply.
    pub fn with_reply_to_ckces(mut self, reply_to_ckces: Vec<String>) -> Self {
        self.reply_to_ckces = Some(reply_to_ckces);
        self
    }

    /// Set the `sequence_id` of the message being replied to, overriding
    /// the one `reply_to_event` carries.
    pub fn with_reply_to_sequence_id(mut self, reply_to_sequence_id: impl Into<String>) -> Self {
        self.reply_to_sequence_id = non_empty(reply_to_sequence_id);
        self
    }

    /// Set the signed `message_id` of the message being replied to, for a
    /// reply built without `reply_to_event`.
    pub fn with_reply_to_message_id(mut self, reply_to_message_id: impl Into<String>) -> Self {
        self.reply_to_message_id = non_empty(reply_to_message_id);
        self
    }

    /// Set the preview's sender id, overriding the one `reply_to_event`
    /// carries.
    pub fn with_reply_to_sender_id(mut self, reply_to_sender_id: impl Into<String>) -> Self {
        self.reply_to_sender_id = non_empty(reply_to_sender_id);
        self
    }

    /// Set the preview's text, overriding the one `reply_to_event` carries.
    pub fn with_reply_to_text(mut self, reply_to_text: impl Into<String>) -> Self {
        self.reply_to_text = non_empty(reply_to_text);
        self
    }

    /// Reply to one attachment of the original: the `attachment_id` of an
    /// attachment `reply_to_event` carries.
    pub fn with_reply_to_attachment_id(
        mut self,
        reply_to_attachment_id: impl Into<String>,
    ) -> Self {
        self.reply_to_attachment_id = non_empty(reply_to_attachment_id);
        self
    }

    /// Set the preview's rich-text entities, overriding the ones
    /// `reply_to_event` carries.
    pub fn with_reply_to_entities(mut self, reply_to_entities: Vec<EntityDescriptor>) -> Self {
        self.reply_to_entities = Some(reply_to_entities);
        self
    }

    /// Set the preview's attachments, overriding the ones `reply_to_event`
    /// carries.
    pub fn with_reply_to_attachments(
        mut self,
        reply_to_attachments: Vec<AttachmentDescriptor>,
    ) -> Self {
        self.reply_to_attachments = Some(reply_to_attachments);
        self
    }

    /// Set the rich-text entities (URLs, mentions, etc.) to embed.
    pub fn with_entities(mut self, entities: Vec<EntityDescriptor>) -> Self {
        self.entities = Some(entities);
        self
    }

    /// Set the attachments: posts, links, and files, each file named by the
    /// media hash key its upload started with.
    pub fn with_attachments(mut self, attachments: Vec<AttachmentDescriptor>) -> Self {
        self.attachments = Some(attachments);
        self
    }

    /// Set the quick reply: a request offering options, or a response
    /// selecting one.
    pub fn with_quick_reply(mut self, quick_reply: QuickReply) -> Self {
        self.quick_reply = Some(quick_reply);
        self
    }

    /// Set the call-to-action buttons (label plus URL) attached to the message.
    pub fn with_ctas(mut self, ctas: Vec<CallToAction>) -> Self {
        self.ctas = Some(ctas);
        self
    }

    /// Set whether to send a push notification.
    pub fn with_should_notify(mut self, should_notify: bool) -> Self {
        self.should_notify = Some(should_notify);
        self
    }

    /// Set the TTL in milliseconds of a disappearing message.
    pub fn with_ttl_msec(mut self, ttl_msec: i64) -> Self {
        self.ttl_msec = Some(ttl_msec);
        self
    }

    /// Set the explicit conversation key and its version.
    ///
    /// The two travel together: the version names the key the recipients use
    /// to decrypt, so setting one without the other is rejected at encrypt
    /// time.
    pub fn with_conversation_key(
        mut self,
        conversation_key: Vec<u8>,
        conversation_key_version: impl Into<String>,
    ) -> Self {
        self.conversation_key = Some(conversation_key);
        self.conversation_key_version = Some(conversation_key_version.into());
        self
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required in connected-app mode when both
    /// participants authorize this app).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

impl Drop for EncryptReplyParams {
    fn drop(&mut self) {
        self.conversation_key.zeroize();
    }
}

impl std::fmt::Debug for EncryptReplyParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptReplyParams")
            .field("conversation_id", &self.conversation_id)
            .field("text", &self.text)
            .field("reply_to_event", &self.reply_to_event)
            .field("reply_to_events", &self.reply_to_events)
            .field("reply_to_edit_event", &self.reply_to_edit_event)
            .field("reply_to_ckces", &self.reply_to_ckces)
            .field("sender_id", &self.sender_id)
            .field("signing_key_version", &self.signing_key_version)
            .field(
                "conversation_key",
                &self.conversation_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("conversation_key_version", &self.conversation_key_version)
            .field("reply_to_sequence_id", &self.reply_to_sequence_id)
            .field("reply_to_message_id", &self.reply_to_message_id)
            .field("reply_to_sender_id", &self.reply_to_sender_id)
            .field("reply_to_text", &self.reply_to_text)
            .field("entities", &self.entities)
            .field("attachments", &self.attachments)
            .field("reply_to_entities", &self.reply_to_entities)
            .field("reply_to_attachments", &self.reply_to_attachments)
            .field("reply_to_attachment_id", &self.reply_to_attachment_id)
            .field("quick_reply", &self.quick_reply)
            .field("ctas", &self.ctas)
            .field("should_notify", &self.should_notify)
            .field("ttl_msec", &self.ttl_msec)
            .finish()
    }
}

/// Parameters for [`crate::ChatCore::encrypt_add_reaction`] and
/// [`crate::ChatCore::encrypt_remove_reaction`].
///
/// The preferred form passes `target_event` — the base64 raw event being
/// reacted to — and lets the SDK derive the conversation id and target
/// sequence id from it. The explicit field overrides remain for callers that
/// no longer hold the raw event. The same params value can be passed to both
/// methods to add and later remove the same reaction.
///
/// The conversation key is zeroized when the params are dropped and is
/// redacted from `Debug` output. No `PartialEq` is derived:
/// equality would byte-compare the key non-constant-time.
#[derive(Clone)]
#[non_exhaustive]
pub struct EncryptReactionParams {
    /// Base64 of the raw event being reacted to. The conversation id and
    /// target sequence id are derived from it.
    pub target_event: Option<String>,
    /// The reaction emoji.
    pub emoji: String,
    /// ID of the conversation the reaction belongs to; derived from
    /// `target_event` when unset.
    pub conversation_id: Option<String>,
    /// The `sequence_id` of the message being reacted to; derived from
    /// `target_event` when unset.
    pub target_message_sequence_id: Option<String>,
    /// User ID of the sender; resolves from the session identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the message; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
    /// Raw 32-byte conversation key used to encrypt the reaction content;
    /// resolves from the key cache when unset (set together with
    /// `conversation_key_version`).
    pub conversation_key: Option<Vec<u8>>,
    /// Version of the conversation key used for encryption; resolves from the
    /// key cache when unset (set together with `conversation_key`).
    pub conversation_key_version: Option<String>,
    /// `attachment_id` of the attachment in the target message the reaction
    /// is for; unset reacts to the whole message. Requires `target_event`,
    /// which the SDK decrypts to check the attachment belongs to it.
    pub target_attachment_id: Option<String>,
}

impl EncryptReactionParams {
    /// Create params with required fields; all optional fields default to
    /// `None`. `target_event` is the base64 raw event being reacted to; pass
    /// an empty string only when supplying `conversation_id` and
    /// `target_message_sequence_id` directly instead.
    pub fn new(target_event: impl Into<String>, emoji: impl Into<String>) -> Self {
        Self {
            target_event: non_empty(target_event),
            emoji: emoji.into(),
            conversation_id: None,
            target_message_sequence_id: None,
            sender_id: None,
            signing_key_version: None,
            conversation_key: None,
            conversation_key_version: None,
            target_attachment_id: None,
        }
    }

    /// Set the conversation id, overriding the one `target_event` carries.
    pub fn with_conversation_id(mut self, conversation_id: impl Into<String>) -> Self {
        self.conversation_id = non_empty(conversation_id);
        self
    }

    /// Set the `sequence_id` of the message being reacted to, overriding
    /// the one `target_event` carries.
    pub fn with_target_message_sequence_id(
        mut self,
        target_message_sequence_id: impl Into<String>,
    ) -> Self {
        self.target_message_sequence_id = non_empty(target_message_sequence_id);
        self
    }

    /// React to one attachment of the target: the `attachment_id` of an
    /// attachment `target_event` carries.
    pub fn with_target_attachment_id(mut self, target_attachment_id: impl Into<String>) -> Self {
        self.target_attachment_id = non_empty(target_attachment_id);
        self
    }

    /// Set the explicit conversation key and its version.
    ///
    /// The two travel together: the version names the key the recipients use
    /// to decrypt, so setting one without the other is rejected at encrypt
    /// time.
    pub fn with_conversation_key(
        mut self,
        conversation_key: Vec<u8>,
        conversation_key_version: impl Into<String>,
    ) -> Self {
        self.conversation_key = Some(conversation_key);
        self.conversation_key_version = Some(conversation_key_version.into());
        self
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required in connected-app mode when both
    /// participants authorize this app).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

impl Drop for EncryptReactionParams {
    fn drop(&mut self) {
        self.conversation_key.zeroize();
    }
}

impl std::fmt::Debug for EncryptReactionParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptReactionParams")
            .field("target_event", &self.target_event)
            .field("emoji", &self.emoji)
            .field("conversation_id", &self.conversation_id)
            .field(
                "target_message_sequence_id",
                &self.target_message_sequence_id,
            )
            .field("sender_id", &self.sender_id)
            .field("signing_key_version", &self.signing_key_version)
            .field(
                "conversation_key",
                &self.conversation_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("conversation_key_version", &self.conversation_key_version)
            .field("target_attachment_id", &self.target_attachment_id)
            .finish()
    }
}

/// Parameters for [`crate::ChatCore::encrypt_edit`].
///
/// The preferred form passes `target_event` — the base64 raw event of the
/// message being edited — and lets the SDK derive the conversation id and
/// target sequence id from it. The explicit field overrides remain for
/// callers that no longer hold the raw event.
///
/// The conversation key is zeroized when the params are dropped and is
/// redacted from `Debug` output. No `PartialEq` is derived:
/// equality would byte-compare the key non-constant-time.
#[derive(Clone)]
#[non_exhaustive]
pub struct EncryptEditParams {
    /// Base64 of the raw event being edited. The conversation id and target
    /// sequence id are derived from it.
    pub target_event: Option<String>,
    /// The replacement message text.
    pub updated_text: String,
    /// Rich-text entities for the replacement text. Extracted automatically
    /// from `updated_text` when unset (`None`); an explicit list overrides
    /// extraction, and an empty list sends none (clearing any entities the
    /// original carried).
    pub entities: Option<Vec<EntityDescriptor>>,
    /// ID of the conversation the edit belongs to; derived from
    /// `target_event` when unset.
    pub conversation_id: Option<String>,
    /// The `sequence_id` of the message being edited; derived from
    /// `target_event` when unset.
    pub target_message_sequence_id: Option<String>,
    /// The signed `message_id` of the message being edited; derived from
    /// `target_event` when unset. A v1 edit names the message it edits, so a
    /// v1 edit built without `target_event` needs it; a v0 edit names none.
    /// With `target_event`, one that is not the id the event carries fails
    /// the call with an `InvalidInput` error.
    pub target_message_id: Option<String>,
    /// User ID of the sender; resolves from the session identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the edit; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
    /// Raw 32-byte conversation key used to encrypt the edit content;
    /// resolves from the key cache when unset (set together with
    /// `conversation_key_version`).
    pub conversation_key: Option<Vec<u8>>,
    /// Version of the conversation key used for encryption; resolves from the
    /// key cache when unset (set together with `conversation_key`).
    pub conversation_key_version: Option<String>,
}

impl EncryptEditParams {
    /// Create params with required fields; all optional fields default to
    /// `None`. `target_event` is the base64 raw event being edited; pass an
    /// empty string only when supplying `conversation_id` and
    /// `target_message_sequence_id` directly instead.
    pub fn new(target_event: impl Into<String>, updated_text: impl Into<String>) -> Self {
        Self {
            target_event: non_empty(target_event),
            updated_text: updated_text.into(),
            entities: None,
            conversation_id: None,
            target_message_sequence_id: None,
            target_message_id: None,
            sender_id: None,
            signing_key_version: None,
            conversation_key: None,
            conversation_key_version: None,
        }
    }

    /// Set the rich-text entities of the replacement text.
    pub fn with_entities(mut self, entities: Vec<EntityDescriptor>) -> Self {
        self.entities = Some(entities);
        self
    }

    /// Set the conversation id, overriding the one `target_event` carries.
    pub fn with_conversation_id(mut self, conversation_id: impl Into<String>) -> Self {
        self.conversation_id = non_empty(conversation_id);
        self
    }

    /// Set the `sequence_id` of the message being edited, overriding the
    /// one `target_event` carries.
    pub fn with_target_message_sequence_id(
        mut self,
        target_message_sequence_id: impl Into<String>,
    ) -> Self {
        self.target_message_sequence_id = non_empty(target_message_sequence_id);
        self
    }

    /// Set the signed `message_id` of the message being edited, for an edit
    /// built without `target_event`.
    pub fn with_target_message_id(mut self, target_message_id: impl Into<String>) -> Self {
        self.target_message_id = non_empty(target_message_id);
        self
    }

    /// Set the explicit conversation key and its version.
    ///
    /// The two travel together: the version names the key the recipients use
    /// to decrypt, so setting one without the other is rejected at encrypt
    /// time.
    pub fn with_conversation_key(
        mut self,
        conversation_key: Vec<u8>,
        conversation_key_version: impl Into<String>,
    ) -> Self {
        self.conversation_key = Some(conversation_key);
        self.conversation_key_version = Some(conversation_key_version.into());
        self
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required in connected-app mode when both
    /// participants authorize this app).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

impl Drop for EncryptEditParams {
    fn drop(&mut self) {
        self.conversation_key.zeroize();
    }
}

impl std::fmt::Debug for EncryptEditParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptEditParams")
            .field("target_event", &self.target_event)
            .field("updated_text", &self.updated_text)
            .field("entities", &self.entities)
            .field("conversation_id", &self.conversation_id)
            .field(
                "target_message_sequence_id",
                &self.target_message_sequence_id,
            )
            .field("target_message_id", &self.target_message_id)
            .field("sender_id", &self.sender_id)
            .field("signing_key_version", &self.signing_key_version)
            .field(
                "conversation_key",
                &self.conversation_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("conversation_key_version", &self.conversation_key_version)
            .finish()
    }
}

/// Parameters for [`crate::ChatCore::prepare_message_delete`].
///
/// A delete is a signed plaintext event, not an encrypted message, so no
/// conversation key is involved: the result is an action signature the
/// caller submits alongside the delete request.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct MessageDeleteParams {
    /// ID of the conversation the messages belong to.
    pub conversation_id: String,
    /// The `sequence_id`s of the messages to delete.
    pub sequence_ids: Vec<String>,
    /// Delete for every participant (`true`, own messages only) or only from
    /// the caller's view (`false`).
    pub delete_for_all: bool,
    /// User ID of the sender signing the delete; resolves from the session
    /// identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the delete; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
}

impl MessageDeleteParams {
    /// Create params with required fields; all optional fields default to `None`.
    pub fn new(
        conversation_id: impl Into<String>,
        sequence_ids: Vec<String>,
        delete_for_all: bool,
    ) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            sequence_ids,
            delete_for_all,
            sender_id: None,
            signing_key_version: None,
        }
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required in connected-app mode when both
    /// participants authorize this app).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::prepare_mark_conversation_read`].
///
/// A read receipt is a signed plaintext event, not an encrypted message, so
/// no conversation key is involved: the result is an action signature the
/// caller submits alongside the mark-read request.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct MarkConversationReadParams {
    /// ID of the conversation being marked read.
    pub conversation_id: String,
    /// The `sequence_id` of the newest event read.
    pub seen_until_sequence_id: String,
    /// When the conversation was read, in milliseconds since the Unix epoch;
    /// the current time when unset.
    pub seen_at_msec: Option<i64>,
    /// User ID of the sender signing the read receipt; resolves from the
    /// session identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the read receipt; resolves
    /// from the session identity when unset.
    pub signing_key_version: Option<String>,
}

impl MarkConversationReadParams {
    /// Create params with required fields; all optional fields default to `None`.
    pub fn new(
        conversation_id: impl Into<String>,
        seen_until_sequence_id: impl Into<String>,
    ) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            seen_until_sequence_id: seen_until_sequence_id.into(),
            seen_at_msec: None,
            sender_id: None,
            signing_key_version: None,
        }
    }

    /// Set when the conversation was read, in milliseconds since the Unix
    /// epoch.
    pub fn with_seen_at_msec(mut self, seen_at_msec: i64) -> Self {
        self.seen_at_msec = Some(seen_at_msec);
        self
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required in connected-app mode when both
    /// participants authorize this app).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::prepare_conversation_key_change`].
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct ConversationKeyChangeParams {
    /// Identity public keys for every participant the new key is encrypted
    /// for. Leave it empty to take them from the stored public keys
    /// ([`crate::ChatCore::add_public_keys`]) of `member_ids`, or, for a
    /// one-to-one `conversation_id`, of its two users.
    pub public_keys: Vec<PublicKeyInput>,
    /// User ID of the sender signing the change; resolves from the session
    /// identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the change; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
    /// Conversation the change applies to. `None` — or an empty string —
    /// derives the canonical one-to-one id from the two participants; pass
    /// the existing id for a group key rotation.
    pub conversation_id: Option<String>,
    /// User IDs of every participant the new key is encrypted for, the
    /// sender included: read only when `public_keys` is empty, to take each
    /// one's key from the stored public keys.
    pub member_ids: Vec<String>,
}

impl ConversationKeyChangeParams {
    /// Create params with required fields; all optional fields default to
    /// `None`. An empty `public_keys` takes the keys from the stored public
    /// keys.
    pub fn new(public_keys: Vec<PublicKeyInput>) -> Self {
        Self {
            public_keys,
            sender_id: None,
            signing_key_version: None,
            conversation_id: None,
            member_ids: Vec::new(),
        }
    }

    /// Name every participant the new key is encrypted for, the sender
    /// included, for a call whose `public_keys` is empty.
    pub fn with_member_ids(mut self, member_ids: Vec<String>) -> Self {
        self.member_ids = member_ids;
        self
    }

    /// Set the conversation the change applies to: the existing id of a
    /// group whose key rotates.
    pub fn with_conversation_id(mut self, conversation_id: impl Into<String>) -> Self {
        self.conversation_id = non_empty(conversation_id);
        self
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required for group sends/actions in connected-app
    /// mode, and when multiple members authorize the app on key changes).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::prepare_group_members_change`].
///
/// The `current_*` fields snapshot the group state the change is made
/// against. `current_title` and `current_description` are plaintext: the
/// call encrypts each under the new conversation key it generates and signs
/// the ciphertext. `current_avatar_url` is the avatar's media URL, signed as
/// is. An empty string or negative TTL in an optional field is treated as
/// unset, and an unset value signs the null sentinel, so every binding
/// produces identical signed bytes.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct GroupMembersChangeParams {
    /// Identity public keys for every participant of the updated roster.
    /// Leave it empty to take them from the stored public keys
    /// ([`crate::ChatCore::add_public_keys`]) of `current_member_ids` and
    /// `new_member_ids`.
    pub public_keys: Vec<PublicKeyInput>,
    /// ID of the group conversation being changed.
    pub conversation_id: String,
    /// User IDs being added to the group.
    pub new_member_ids: Vec<String>,
    /// User IDs of the current members.
    pub current_member_ids: Vec<String>,
    /// User IDs of the current admins.
    pub current_admin_ids: Vec<String>,
    /// User IDs of members whose join is still pending.
    pub current_pending_member_ids: Vec<String>,
    /// User ID of the sender signing the change; resolves from the session
    /// identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the change; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
    /// The group's current title, as plaintext, if set.
    pub current_title: Option<String>,
    /// The group's current avatar media URL, if set.
    pub current_avatar_url: Option<String>,
    /// The group's current description, as plaintext, if set.
    pub current_description: Option<String>,
    /// The group's current message TTL in milliseconds, if set.
    pub current_ttl_msec: Option<i64>,
    /// The group's current screen-capture-blocking state; `None` when unset.
    pub current_screen_capture_blocking_enabled: Option<bool>,
}

impl GroupMembersChangeParams {
    /// Create params with required fields; all optional fields default to `None`.
    pub fn new(
        public_keys: Vec<PublicKeyInput>,
        conversation_id: impl Into<String>,
        new_member_ids: Vec<String>,
        current_member_ids: Vec<String>,
        current_admin_ids: Vec<String>,
        current_pending_member_ids: Vec<String>,
    ) -> Self {
        Self {
            public_keys,
            conversation_id: conversation_id.into(),
            new_member_ids,
            current_member_ids,
            current_admin_ids,
            current_pending_member_ids,
            sender_id: None,
            signing_key_version: None,
            current_title: None,
            current_avatar_url: None,
            current_description: None,
            current_ttl_msec: None,
            current_screen_capture_blocking_enabled: None,
        }
    }

    /// Set the group's current title, as plaintext; the call encrypts it.
    pub fn with_current_title(mut self, current_title: impl Into<String>) -> Self {
        self.current_title = non_empty(current_title);
        self
    }

    /// Set the group's current avatar media URL.
    pub fn with_current_avatar_url(mut self, current_avatar_url: impl Into<String>) -> Self {
        self.current_avatar_url = non_empty(current_avatar_url);
        self
    }

    /// Set the group's current description, as plaintext; the call encrypts
    /// it.
    pub fn with_current_description(mut self, current_description: impl Into<String>) -> Self {
        self.current_description = non_empty(current_description);
        self
    }

    /// Set the group's current message TTL in milliseconds.
    pub fn with_current_ttl_msec(mut self, current_ttl_msec: i64) -> Self {
        self.current_ttl_msec = Some(current_ttl_msec);
        self
    }

    /// Set the group's current screen-capture-blocking state.
    pub fn with_current_screen_capture_blocking_enabled(
        mut self,
        current_screen_capture_blocking_enabled: bool,
    ) -> Self {
        self.current_screen_capture_blocking_enabled =
            Some(current_screen_capture_blocking_enabled);
        self
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required for group sends/actions in connected-app
    /// mode, and when multiple members authorize the app on key changes).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::prepare_group_create`].
///
/// `title` is the group's plaintext title: the create encrypts it under the
/// new conversation key and signs the ciphertext. A create sets no avatar;
/// set it afterwards with [`crate::ChatCore::prepare_group_avatar_change`].
/// An empty string or negative TTL in an optional field is treated as unset,
/// and an unset value signs the null sentinel, so every binding produces
/// identical signed bytes.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct GroupCreateParams {
    /// Identity public keys for every participant of the new group. Leave
    /// it empty to take them from the stored public keys
    /// ([`crate::ChatCore::add_public_keys`]) of `member_ids` and
    /// `admin_ids`.
    pub public_keys: Vec<PublicKeyInput>,
    /// ID of the new group conversation (the `g…` id minted by the
    /// initialize endpoint).
    pub conversation_id: String,
    /// User IDs of the group's members.
    pub member_ids: Vec<String>,
    /// User IDs of the group's admins.
    pub admin_ids: Vec<String>,
    /// User ID of the sender signing the create; resolves from the session
    /// identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the create; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
    /// The group's title, as plaintext, if set.
    pub title: Option<String>,
    /// The group's message TTL in milliseconds, if set.
    pub ttl_msec: Option<i64>,
}

impl GroupCreateParams {
    /// Create params with required fields; all optional fields default to `None`.
    pub fn new(
        public_keys: Vec<PublicKeyInput>,
        conversation_id: impl Into<String>,
        member_ids: Vec<String>,
        admin_ids: Vec<String>,
    ) -> Self {
        Self {
            public_keys,
            conversation_id: conversation_id.into(),
            member_ids,
            admin_ids,
            sender_id: None,
            signing_key_version: None,
            title: None,
            ttl_msec: None,
        }
    }

    /// Set the group's title, as plaintext; the create encrypts it.
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = non_empty(title);
        self
    }

    /// Set the group's message TTL in milliseconds.
    pub fn with_ttl_msec(mut self, ttl_msec: i64) -> Self {
        self.ttl_msec = Some(ttl_msec);
        self
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required for group sends/actions in connected-app
    /// mode, and when multiple members authorize the app on key changes).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::prepare_group_members_remove`].
///
/// `public_keys` are the identity keys of the members who stay, yours
/// included: the call rotates the conversation key and encrypts the new key
/// to each member's newest key version, so the removed members don't receive
/// the key the group encrypts under next. A member left out, you included,
/// can't read what the group sends under the new key.
///
/// `title` and `description` are the group's current plaintext title and
/// description; pass each one the group has. Each one set is encrypted under
/// the new key and signed as a change of its own, marked as a key-rotation
/// re-encryption, so the members who stay read it under the key they hold
/// and their decrypt drops it rather than show a change; an empty value is
/// unset.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct GroupMembersRemoveParams {
    /// Identity public keys of the members who stay; the new conversation
    /// key is encrypted for each of them. Leave it empty to take them from
    /// the stored public keys of `remaining_member_ids`.
    pub public_keys: Vec<PublicKeyInput>,
    /// ID of the group conversation.
    pub conversation_id: String,
    /// User IDs being removed.
    pub user_ids: Vec<String>,
    /// The group's title, re-encrypted under the new conversation key.
    pub title: Option<String>,
    /// The group's description, re-encrypted under the new conversation key.
    pub description: Option<String>,
    /// User ID of the sender signing the removal; resolves from the session
    /// identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the removal; resolves from
    /// the session identity when unset.
    pub signing_key_version: Option<String>,
    /// User IDs of the members who stay, the sender included: read only
    /// when `public_keys` is empty, to take each one's key from the stored
    /// public keys ([`crate::ChatCore::add_public_keys`]).
    pub remaining_member_ids: Vec<String>,
}

impl GroupMembersRemoveParams {
    /// Create params with required fields; all optional fields default to
    /// `None`. An empty `public_keys` takes the keys of
    /// `remaining_member_ids` from the stored public keys.
    pub fn new(
        public_keys: Vec<PublicKeyInput>,
        conversation_id: impl Into<String>,
        user_ids: Vec<String>,
    ) -> Self {
        Self {
            public_keys,
            conversation_id: conversation_id.into(),
            user_ids,
            title: None,
            description: None,
            sender_id: None,
            signing_key_version: None,
            remaining_member_ids: Vec::new(),
        }
    }

    /// Name the members who stay, the sender included, for a call whose
    /// `public_keys` is empty.
    pub fn with_remaining_member_ids(mut self, remaining_member_ids: Vec<String>) -> Self {
        self.remaining_member_ids = remaining_member_ids;
        self
    }

    /// Set the group's title, to re-encrypt under the new conversation key.
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = non_empty(title);
        self
    }

    /// Set the group's description, to re-encrypt under the new conversation
    /// key.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = non_empty(description);
        self
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required for group sends/actions in connected-app
    /// mode, and when multiple members authorize the app on key changes).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::prepare_group_leave`].
///
/// Leaving is a removal of the sender that does not rotate the conversation
/// key. The result then signs a group-admin add when `promote_admin_id`
/// names the member who becomes an admin, and a conversation delete.
///
/// `conversation_key_version` is the conversation-key version the removal
/// names, which its signature doesn't cover. An empty string is absent.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct GroupLeaveParams {
    /// ID of the group conversation.
    pub conversation_id: String,
    /// User ID promoted to admin with this leave, when the sender is the
    /// only admin. The caller chooses whom to promote.
    pub promote_admin_id: Option<String>,
    /// Conversation-key version the removal names.
    pub conversation_key_version: Option<String>,
    /// User ID of the member leaving; resolves from the session identity
    /// when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the leave; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
}

impl GroupLeaveParams {
    /// Create params for leaving `conversation_id`.
    pub fn new(conversation_id: impl Into<String>) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            promote_admin_id: None,
            conversation_key_version: None,
            sender_id: None,
            signing_key_version: None,
        }
    }

    /// Set the member promoted to admin with this leave.
    pub fn with_promote_admin_id(mut self, promote_admin_id: impl Into<String>) -> Self {
        self.promote_admin_id = non_empty(promote_admin_id);
        self
    }

    /// Set the conversation-key version the removal names.
    pub fn with_conversation_key_version(
        mut self,
        conversation_key_version: impl Into<String>,
    ) -> Self {
        self.conversation_key_version = non_empty(conversation_key_version);
        self
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required for group sends/actions in connected-app
    /// mode, and when multiple members authorize the app on key changes).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::prepare_group_title_change`].
///
/// `new_title` is plaintext. The SDK encrypts it under the conversation key,
/// resolved as `encrypt_message` resolves it: the explicit
/// `conversation_key` and `conversation_key_version` pair, or the key cache
/// when both are unset.
///
/// The conversation key is zeroized when the params are dropped and is
/// redacted from `Debug` output. No `PartialEq` is derived:
/// equality would byte-compare the key non-constant-time.
#[derive(Clone)]
#[non_exhaustive]
pub struct GroupTitleChangeParams {
    /// ID of the group conversation.
    pub conversation_id: String,
    /// The group's new title, as plaintext.
    pub new_title: String,
    /// User ID of the sender signing the change; resolves from the session
    /// identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the change; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
    /// Raw 32-byte conversation key the title is encrypted under; resolves
    /// from the key cache when unset (set together with
    /// `conversation_key_version`).
    pub conversation_key: Option<Vec<u8>>,
    /// Version of the conversation key; resolves from the key cache when
    /// unset (set together with `conversation_key`).
    pub conversation_key_version: Option<String>,
}

impl GroupTitleChangeParams {
    /// Create params with required fields; all optional fields default to `None`.
    pub fn new(conversation_id: impl Into<String>, new_title: impl Into<String>) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            new_title: new_title.into(),
            sender_id: None,
            signing_key_version: None,
            conversation_key: None,
            conversation_key_version: None,
        }
    }

    /// Set the explicit conversation key and its version.
    ///
    /// The two travel together: the version names the key the recipients use
    /// to decrypt, so setting one without the other is rejected.
    pub fn with_conversation_key(
        mut self,
        conversation_key: Vec<u8>,
        conversation_key_version: impl Into<String>,
    ) -> Self {
        self.conversation_key = Some(conversation_key);
        self.conversation_key_version = Some(conversation_key_version.into());
        self
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required for group sends/actions in connected-app
    /// mode, and when multiple members authorize the app on key changes).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

impl Drop for GroupTitleChangeParams {
    fn drop(&mut self) {
        self.conversation_key.zeroize();
    }
}

impl std::fmt::Debug for GroupTitleChangeParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupTitleChangeParams")
            .field("conversation_id", &self.conversation_id)
            .field("new_title", &self.new_title)
            .field("sender_id", &self.sender_id)
            .field("signing_key_version", &self.signing_key_version)
            .field(
                "conversation_key",
                &self.conversation_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("conversation_key_version", &self.conversation_key_version)
            .finish()
    }
}

/// Parameters for [`crate::ChatCore::prepare_group_avatar_change`].
///
/// A group's avatar URL is not encrypted. `new_avatar_url` is the media URL
/// of the avatar image, which the app encrypts under the conversation key
/// and uploads to the group's media before the change, and
/// `conversation_key_version` is the version of the key the image is
/// encrypted under: recipients decrypt the image with that key.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct GroupAvatarChangeParams {
    /// ID of the group conversation.
    pub conversation_id: String,
    /// The media URL of the group's new avatar image, signed and sent as is.
    pub new_avatar_url: String,
    /// Version of the conversation key the avatar image is encrypted under.
    /// Leave it empty to sign the version of the conversation's newest key
    /// in the opt-in key cache.
    pub conversation_key_version: String,
    /// User ID of the sender signing the change; resolves from the session
    /// identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the change; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
}

impl GroupAvatarChangeParams {
    /// Create params with required fields; all optional fields default to
    /// `None`. An empty `conversation_key_version` signs the version of the
    /// conversation's newest key in the opt-in key cache.
    pub fn new(
        conversation_id: impl Into<String>,
        new_avatar_url: impl Into<String>,
        conversation_key_version: impl Into<String>,
    ) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            new_avatar_url: new_avatar_url.into(),
            conversation_key_version: conversation_key_version.into(),
            sender_id: None,
            signing_key_version: None,
        }
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required for group sends/actions in connected-app
    /// mode, and when multiple members authorize the app on key changes).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::prepare_group_description_change`].
///
/// `new_description` is plaintext. The SDK encrypts it under the conversation key,
/// resolved as `encrypt_message` resolves it: the explicit
/// `conversation_key` and `conversation_key_version` pair, or the key cache
/// when both are unset.
///
/// The conversation key is zeroized when the params are dropped and is
/// redacted from `Debug` output. No `PartialEq` is derived:
/// equality would byte-compare the key non-constant-time.
#[derive(Clone)]
#[non_exhaustive]
pub struct GroupDescriptionChangeParams {
    /// ID of the group conversation.
    pub conversation_id: String,
    /// The group's new description, as plaintext.
    pub new_description: String,
    /// User ID of the sender signing the change; resolves from the session
    /// identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the change; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
    /// Raw 32-byte conversation key the description is encrypted under; resolves
    /// from the key cache when unset (set together with
    /// `conversation_key_version`).
    pub conversation_key: Option<Vec<u8>>,
    /// Version of the conversation key; resolves from the key cache when
    /// unset (set together with `conversation_key`).
    pub conversation_key_version: Option<String>,
}

impl GroupDescriptionChangeParams {
    /// Create params with required fields; all optional fields default to `None`.
    pub fn new(conversation_id: impl Into<String>, new_description: impl Into<String>) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            new_description: new_description.into(),
            sender_id: None,
            signing_key_version: None,
            conversation_key: None,
            conversation_key_version: None,
        }
    }

    /// Set the explicit conversation key and its version.
    ///
    /// The two travel together: the version names the key the recipients use
    /// to decrypt, so setting one without the other is rejected.
    pub fn with_conversation_key(
        mut self,
        conversation_key: Vec<u8>,
        conversation_key_version: impl Into<String>,
    ) -> Self {
        self.conversation_key = Some(conversation_key);
        self.conversation_key_version = Some(conversation_key_version.into());
        self
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required for group sends/actions in connected-app
    /// mode, and when multiple members authorize the app on key changes).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

impl Drop for GroupDescriptionChangeParams {
    fn drop(&mut self) {
        self.conversation_key.zeroize();
    }
}

impl std::fmt::Debug for GroupDescriptionChangeParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupDescriptionChangeParams")
            .field("conversation_id", &self.conversation_id)
            .field("new_description", &self.new_description)
            .field("sender_id", &self.sender_id)
            .field("signing_key_version", &self.signing_key_version)
            .field(
                "conversation_key",
                &self.conversation_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("conversation_key_version", &self.conversation_key_version)
            .finish()
    }
}

/// Parameters for [`crate::ChatCore::prepare_group_admins_add`].
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct GroupAdminsAddParams {
    /// ID of the group conversation.
    pub conversation_id: String,
    /// User IDs gaining admin.
    pub user_ids: Vec<String>,
    /// User ID of the sender signing the change; resolves from the session
    /// identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the change; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
}

impl GroupAdminsAddParams {
    /// Create params with required fields; identity fields default to `None`.
    pub fn new(conversation_id: impl Into<String>, user_ids: Vec<String>) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            user_ids,
            sender_id: None,
            signing_key_version: None,
        }
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required for group sends/actions in connected-app
    /// mode, and when multiple members authorize the app on key changes).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::prepare_group_admins_remove`].
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct GroupAdminsRemoveParams {
    /// ID of the group conversation.
    pub conversation_id: String,
    /// User IDs losing admin.
    pub user_ids: Vec<String>,
    /// User ID of the sender signing the change; resolves from the session
    /// identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the change; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
}

impl GroupAdminsRemoveParams {
    /// Create params with required fields; identity fields default to `None`.
    pub fn new(conversation_id: impl Into<String>, user_ids: Vec<String>) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            user_ids,
            sender_id: None,
            signing_key_version: None,
        }
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required for group sends/actions in connected-app
    /// mode, and when multiple members authorize the app on key changes).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::prepare_group_invite_enable`].
///
/// An empty `affiliate_id` and a negative `expires_at_msec` are treated as
/// unset, and an unset value signs the literal `null`.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct GroupInviteEnableParams {
    /// ID of the group conversation.
    pub conversation_id: String,
    /// Invite URL the request enables.
    pub invite_url: String,
    /// When the invite expires, in milliseconds since the Unix epoch.
    pub expires_at_msec: Option<i64>,
    /// Affiliate id carried with the invite.
    pub affiliate_id: Option<String>,
    /// User ID of the sender signing the change; resolves from the session
    /// identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the change; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
}

impl GroupInviteEnableParams {
    /// Create params with required fields; optional fields default to `None`.
    pub fn new(conversation_id: impl Into<String>, invite_url: impl Into<String>) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            invite_url: invite_url.into(),
            expires_at_msec: None,
            affiliate_id: None,
            sender_id: None,
            signing_key_version: None,
        }
    }

    /// Set when the invite expires, in milliseconds since the Unix epoch.
    pub fn with_expires_at_msec(mut self, expires_at_msec: i64) -> Self {
        self.expires_at_msec = Some(expires_at_msec);
        self
    }

    /// Set the affiliate id carried with the invite.
    pub fn with_affiliate_id(mut self, affiliate_id: impl Into<String>) -> Self {
        self.affiliate_id = non_empty(affiliate_id);
        self
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required for group sends/actions in connected-app
    /// mode, and when multiple members authorize the app on key changes).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::prepare_group_invite_disable`].
///
/// `disabled_by` defaults to the sender when unset or empty.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct GroupInviteDisableParams {
    /// ID of the group conversation.
    pub conversation_id: String,
    /// User ID of the member disabling the invite. The sender when unset.
    pub disabled_by: Option<String>,
    /// User ID of the sender signing the change; resolves from the session
    /// identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the change; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
}

impl GroupInviteDisableParams {
    /// Create params for disabling the invite on `conversation_id`.
    pub fn new(conversation_id: impl Into<String>) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            disabled_by: None,
            sender_id: None,
            signing_key_version: None,
        }
    }

    /// Set the member disabling the invite.
    pub fn with_disabled_by(mut self, disabled_by: impl Into<String>) -> Self {
        self.disabled_by = non_empty(disabled_by);
        self
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required for group sends/actions in connected-app
    /// mode, and when multiple members authorize the app on key changes).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::prepare_group_join_request`].
///
/// `requesting_user_id` defaults to the sender when unset or empty. Pass the
/// group's invite `token` so `request_body` is ready to POST directly; the
/// token is not part of the signature.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct GroupJoinRequestParams {
    /// ID of the group conversation.
    pub conversation_id: String,
    /// User ID asking to join. The sender when unset.
    pub requesting_user_id: Option<String>,
    /// Optional 10-character invite token from the group's invite link.
    /// Included in `request_body` when set so the body can be POSTed as is.
    pub token: Option<String>,
    /// User ID of the sender signing the request; resolves from the session
    /// identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the request; resolves from
    /// the session identity when unset.
    pub signing_key_version: Option<String>,
}

impl GroupJoinRequestParams {
    /// Create params for a join request on `conversation_id`.
    pub fn new(conversation_id: impl Into<String>) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            requesting_user_id: None,
            token: None,
            sender_id: None,
            signing_key_version: None,
        }
    }

    /// Set the user asking to join.
    pub fn with_requesting_user_id(mut self, requesting_user_id: impl Into<String>) -> Self {
        self.requesting_user_id = non_empty(requesting_user_id);
        self
    }

    /// Set the group invite token to include in `request_body`.
    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = non_empty(token);
        self
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required for group sends/actions in connected-app
    /// mode, and when multiple members authorize the app on key changes).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::prepare_group_join_reject`].
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct GroupJoinRejectParams {
    /// ID of the group conversation.
    pub conversation_id: String,
    /// User IDs whose join request is rejected.
    pub user_ids: Vec<String>,
    /// User ID of the sender signing the rejection; resolves from the
    /// session identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the rejection; resolves from
    /// the session identity when unset.
    pub signing_key_version: Option<String>,
}

impl GroupJoinRejectParams {
    /// Create params with required fields; identity fields default to `None`.
    pub fn new(conversation_id: impl Into<String>, user_ids: Vec<String>) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            user_ids,
            sender_id: None,
            signing_key_version: None,
        }
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required for group sends/actions in connected-app
    /// mode, and when multiple members authorize the app on key changes).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::prepare_message_ttl_change`].
///
/// The signature covers `ttl_msec` only.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct MessageTtlChangeParams {
    /// ID of the conversation whose message TTL is changing.
    pub conversation_id: String,
    /// New message TTL, in milliseconds.
    pub ttl_msec: i64,
    /// User ID of the sender signing the change; resolves from the session
    /// identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the change; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
}

impl MessageTtlChangeParams {
    /// Create params with required fields; identity fields default to `None`.
    pub fn new(conversation_id: impl Into<String>, ttl_msec: i64) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            ttl_msec,
            sender_id: None,
            signing_key_version: None,
        }
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required in connected-app mode when both
    /// participants authorize this app).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::prepare_message_ttl_remove`].
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct MessageTtlRemoveParams {
    /// ID of the conversation whose message TTL is being cleared.
    pub conversation_id: String,
    /// User ID of the sender signing the change; resolves from the session
    /// identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the change; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
}

impl MessageTtlRemoveParams {
    /// Create params for clearing the TTL on `conversation_id`.
    pub fn new(conversation_id: impl Into<String>) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            sender_id: None,
            signing_key_version: None,
        }
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required in connected-app mode when both
    /// participants authorize this app).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::prepare_conversation_mute`].
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct ConversationMuteParams {
    /// ID of the conversation being muted or unmuted: a group id or a
    /// one-to-one id, in either `A:B` or `A-B` form.
    pub conversation_id: String,
    /// `true` signs a mute, `false` an unmute.
    pub muted: bool,
    /// User ID of the sender signing the action; resolves from the session
    /// identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the action; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
}

impl ConversationMuteParams {
    /// Create params with required fields; identity fields default to `None`.
    pub fn new(conversation_id: impl Into<String>, muted: bool) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            muted,
            sender_id: None,
            signing_key_version: None,
        }
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required in connected-app mode when both
    /// participants authorize this app).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::prepare_screen_capture`].
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct ScreenCaptureParams {
    /// ID of the conversation whose screen-capture setting is changing.
    pub conversation_id: String,
    /// The setting being signed.
    pub change: ScreenCaptureChange,
    /// User ID of the sender signing the change; resolves from the session
    /// identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the change; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
}

impl ScreenCaptureParams {
    /// Create params with required fields; identity fields default to `None`.
    pub fn new(conversation_id: impl Into<String>, change: ScreenCaptureChange) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            change,
            sender_id: None,
            signing_key_version: None,
        }
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required in connected-app mode when both
    /// participants authorize this app).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::prepare_conversation_archive`].
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct ConversationArchiveParams {
    /// ID of the conversation being archived or unarchived: a group id or a
    /// one-to-one id, in either `A:B` or `A-B` form.
    pub conversation_id: String,
    /// `true` signs an archive, `false` an unarchive.
    pub archived: bool,
    /// User ID of the sender signing the action; resolves from the session
    /// identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the action; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
}

impl ConversationArchiveParams {
    /// Create params with required fields; identity fields default to `None`.
    pub fn new(conversation_id: impl Into<String>, archived: bool) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            archived,
            sender_id: None,
            signing_key_version: None,
        }
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required in connected-app mode when both
    /// participants authorize this app).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::prepare_conversation_delete`].
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct ConversationDeleteParams {
    /// ID of the conversation being deleted: a group id or a one-to-one id,
    /// in either `A:B` or `A-B` form.
    pub conversation_id: String,
    /// User ID of the sender signing the delete; resolves from the session
    /// identity when unset.
    pub sender_id: Option<String>,
    /// Version of the signing key used to sign the delete; resolves from the
    /// session identity when unset.
    pub signing_key_version: Option<String>,
}

impl ConversationDeleteParams {
    /// Create params for deleting `conversation_id`.
    pub fn new(conversation_id: impl Into<String>) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            sender_id: None,
            signing_key_version: None,
        }
    }

    /// Set the explicit sender identity, overriding the session identity.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required in connected-app mode when both
    /// participants authorize this app).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

/// Parameters for [`crate::ChatCore::decrypt_event`].
///
/// The conversation keys zeroize when the params are dropped and are
/// redacted from `Debug` output.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct DecryptEventParams {
    /// The base64 event, as delivered.
    pub event_b64: String,
    /// The conversation's key map (`key version → key`), from
    /// `decrypt_events` or `extract_conversation_keys`. Leave it empty for
    /// events without message contents, or to take the keys from the opt-in
    /// key cache.
    pub conversation_keys: HashMap<String, XChatConversationKey>,
    /// Signing keys to verify the event with; the keys stored via
    /// `set_signing_keys` and `add_signing_keys` are used when unset or
    /// empty.
    pub signing_keys: Option<Vec<SigningKeyEntry>>,
}

impl DecryptEventParams {
    /// Create params with required fields; `signing_keys` defaults to `None`.
    pub fn new(
        event_b64: impl Into<String>,
        conversation_keys: HashMap<String, XChatConversationKey>,
    ) -> Self {
        Self {
            event_b64: event_b64.into(),
            conversation_keys,
            signing_keys: None,
        }
    }

    /// Set the signing keys to verify the event with.
    pub fn with_signing_keys(mut self, signing_keys: Vec<SigningKeyEntry>) -> Self {
        self.signing_keys = Some(signing_keys);
        self
    }
}

/// Parameters for [`crate::ChatCore::decrypt_events`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct DecryptEventsParams {
    /// The base64 events, as delivered. Their key changes supply the
    /// conversation keys the messages among them are decrypted with.
    pub events: Vec<String>,
    /// Signing keys to verify the events with; the keys stored via
    /// `set_signing_keys` are used when unset or empty.
    pub signing_keys: Option<Vec<SigningKeyEntry>>,
}

impl DecryptEventsParams {
    /// Create params with required fields; `signing_keys` defaults to `None`.
    pub fn new(events: Vec<String>) -> Self {
        Self {
            events,
            signing_keys: None,
        }
    }

    /// Set the signing keys to verify the events with.
    pub fn with_signing_keys(mut self, signing_keys: Vec<SigningKeyEntry>) -> Self {
        self.signing_keys = Some(signing_keys);
        self
    }
}

/// Parameters for [`crate::ChatCore::encrypt_file`].
///
/// The conversation key, like the one [`EncryptMessageParams`] takes, is
/// optional: set it with its version, or leave both unset to resolve them
/// from the opt-in key cache. It is zeroized when the params are dropped and,
/// with the file, redacted from `Debug` output.
#[derive(Clone)]
#[non_exhaustive]
pub struct EncryptFileParams {
    /// The file to encrypt.
    pub file: Vec<u8>,
    /// The `event_b64` of the payload that `encrypt_message` or
    /// `encrypt_reply` returned for the message carrying the file.
    pub event_b64: String,
    /// The media hash key the file's upload started with, as listed in the
    /// message's attachments.
    pub media_hash_key: String,
    /// The raw 32-byte conversation key the message was encrypted under;
    /// resolves from the key cache when unset, together with
    /// `conversation_key_version`.
    pub conversation_key: Option<Vec<u8>>,
    /// The version of `conversation_key`: the message's key version.
    pub conversation_key_version: Option<String>,
}

impl EncryptFileParams {
    /// Create params with the required fields; the conversation key pair
    /// defaults to the key cache.
    pub fn new(
        file: Vec<u8>,
        event_b64: impl Into<String>,
        media_hash_key: impl Into<String>,
    ) -> Self {
        Self {
            file,
            event_b64: event_b64.into(),
            media_hash_key: media_hash_key.into(),
            conversation_key: None,
            conversation_key_version: None,
        }
    }

    /// Set the conversation key the message was encrypted under, and its
    /// version.
    pub fn with_conversation_key(
        mut self,
        conversation_key: Vec<u8>,
        conversation_key_version: impl Into<String>,
    ) -> Self {
        self.conversation_key = Some(conversation_key);
        self.conversation_key_version = non_empty(conversation_key_version);
        self
    }
}

impl Drop for EncryptFileParams {
    fn drop(&mut self) {
        self.conversation_key.zeroize();
    }
}

impl std::fmt::Debug for EncryptFileParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptFileParams")
            .field("file", &format_args!("[{} bytes]", self.file.len()))
            .field("event_b64", &self.event_b64)
            .field("media_hash_key", &self.media_hash_key)
            .field(
                "conversation_key",
                &self.conversation_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("conversation_key_version", &self.conversation_key_version)
            .finish()
    }
}

/// Parameters for [`crate::ChatCore::decrypt_file`].
///
/// The conversation keys zeroize when the params are dropped and are
/// redacted from `Debug` output.
#[derive(Clone)]
#[non_exhaustive]
pub struct DecryptFileParams {
    /// The encrypted file, as downloaded.
    pub encrypted: Vec<u8>,
    /// The base64 event of the message that carries the file, as passed to
    /// `decrypt_event`.
    pub event_b64: String,
    /// The conversation's key map (`key version → key`), as passed to
    /// `decrypt_event`. Leave it empty to take the conversation's keys from
    /// the opt-in key cache.
    pub conversation_keys: HashMap<String, XChatConversationKey>,
    /// The file's media hash key from the decrypted message: a media
    /// attachment, a link card's banner or favicon, or media quoted in its
    /// reply preview.
    pub media_hash_key: String,
}

impl DecryptFileParams {
    /// Create params. An empty `conversation_keys` takes the conversation's
    /// keys from the opt-in key cache.
    pub fn new(
        encrypted: Vec<u8>,
        event_b64: impl Into<String>,
        conversation_keys: HashMap<String, XChatConversationKey>,
        media_hash_key: impl Into<String>,
    ) -> Self {
        Self {
            encrypted,
            event_b64: event_b64.into(),
            conversation_keys,
            media_hash_key: media_hash_key.into(),
        }
    }
}

impl std::fmt::Debug for DecryptFileParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptFileParams")
            .field(
                "encrypted",
                &format_args!("[{} bytes]", self.encrypted.len()),
            )
            .field("event_b64", &self.event_b64)
            .field("conversation_keys", &self.conversation_keys)
            .field("media_hash_key", &self.media_hash_key)
            .finish()
    }
}

/// Parameters for [`crate::ChatCore::file_encryptor`]: those of
/// [`EncryptFileParams`] apart from the file, which is fed to the encryptor.
///
/// The conversation key is zeroized when the params are dropped and is
/// redacted from `Debug` output.
#[derive(Clone)]
#[non_exhaustive]
pub struct FileEncryptorParams {
    /// The `event_b64` of the payload that `encrypt_message` or
    /// `encrypt_reply` returned for the message carrying the file.
    pub event_b64: String,
    /// The media hash key the file's upload started with, as listed in the
    /// message's attachments.
    pub media_hash_key: String,
    /// The raw 32-byte conversation key the message was encrypted under;
    /// resolves from the key cache when unset, together with
    /// `conversation_key_version`.
    pub conversation_key: Option<Vec<u8>>,
    /// The version of `conversation_key`: the message's key version.
    pub conversation_key_version: Option<String>,
}

impl FileEncryptorParams {
    /// Create params with the required fields; the conversation key pair
    /// defaults to the key cache.
    pub fn new(event_b64: impl Into<String>, media_hash_key: impl Into<String>) -> Self {
        Self {
            event_b64: event_b64.into(),
            media_hash_key: media_hash_key.into(),
            conversation_key: None,
            conversation_key_version: None,
        }
    }

    /// Set the conversation key the message was encrypted under, and its
    /// version.
    pub fn with_conversation_key(
        mut self,
        conversation_key: Vec<u8>,
        conversation_key_version: impl Into<String>,
    ) -> Self {
        self.conversation_key = Some(conversation_key);
        self.conversation_key_version = non_empty(conversation_key_version);
        self
    }
}

impl Drop for FileEncryptorParams {
    fn drop(&mut self) {
        self.conversation_key.zeroize();
    }
}

impl std::fmt::Debug for FileEncryptorParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileEncryptorParams")
            .field("event_b64", &self.event_b64)
            .field("media_hash_key", &self.media_hash_key)
            .field(
                "conversation_key",
                &self.conversation_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("conversation_key_version", &self.conversation_key_version)
            .finish()
    }
}

/// Parameters for [`crate::ChatCore::file_decryptor`]: those of
/// [`DecryptFileParams`] apart from the encrypted file, which is fed to the
/// decryptor.
///
/// The conversation keys zeroize when the params are dropped and are
/// redacted from `Debug` output.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct FileDecryptorParams {
    /// The base64 event of the message that carries the file, as passed to
    /// `decrypt_event`.
    pub event_b64: String,
    /// The conversation's key map (`key version → key`), as passed to
    /// `decrypt_event`. Leave it empty to take the conversation's keys from
    /// the opt-in key cache.
    pub conversation_keys: HashMap<String, XChatConversationKey>,
    /// The file's media hash key from the decrypted message: a media
    /// attachment, a link card's banner or favicon, or media quoted in its
    /// reply preview.
    pub media_hash_key: String,
}

impl FileDecryptorParams {
    /// Create params. An empty `conversation_keys` takes the conversation's
    /// keys from the opt-in key cache.
    pub fn new(
        event_b64: impl Into<String>,
        conversation_keys: HashMap<String, XChatConversationKey>,
        media_hash_key: impl Into<String>,
    ) -> Self {
        Self {
            event_b64: event_b64.into(),
            conversation_keys,
            media_hash_key: media_hash_key.into(),
        }
    }
}

/// Parameters for [`crate::ChatCore::encrypt_file_with_key`].
///
/// A file under a key the caller already holds, rather than a file attached
/// to a message: a group's avatar image, which X clients encrypt under the
/// conversation key whose version is signed next to the avatar URL, or an
/// app's own files at rest. The file is encrypted under `key` itself, in the
/// format [`EncryptFileParams`] files take, with nothing derived from a
/// message. For a file a message carries, use [`EncryptFileParams`].
///
/// The key is zeroized when the params are dropped and, with the file,
/// redacted from `Debug` output.
#[derive(Clone)]
#[non_exhaustive]
pub struct EncryptFileWithKeyParams {
    /// The file to encrypt.
    pub file: Vec<u8>,
    /// The raw 32-byte key to encrypt the file under, such as a conversation
    /// key.
    pub key: Vec<u8>,
}

impl EncryptFileWithKeyParams {
    /// Create params; every field is required.
    pub fn new(file: Vec<u8>, key: Vec<u8>) -> Self {
        Self { file, key }
    }
}

impl Drop for EncryptFileWithKeyParams {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl std::fmt::Debug for EncryptFileWithKeyParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptFileWithKeyParams")
            .field("file", &format_args!("[{} bytes]", self.file.len()))
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// Parameters for [`crate::ChatCore::decrypt_file_with_key`]: a file
/// encrypted under a key the caller already holds, such as a group's avatar
/// image under the conversation key for the version its avatar change names.
///
/// The key is zeroized when the params are dropped and is redacted from
/// `Debug` output.
#[derive(Clone)]
#[non_exhaustive]
pub struct DecryptFileWithKeyParams {
    /// The encrypted file, as downloaded.
    pub encrypted: Vec<u8>,
    /// The raw 32-byte key the file was encrypted under.
    pub key: Vec<u8>,
}

impl DecryptFileWithKeyParams {
    /// Create params; every field is required.
    pub fn new(encrypted: Vec<u8>, key: Vec<u8>) -> Self {
        Self { encrypted, key }
    }
}

impl Drop for DecryptFileWithKeyParams {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl std::fmt::Debug for DecryptFileWithKeyParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptFileWithKeyParams")
            .field(
                "encrypted",
                &format_args!("[{} bytes]", self.encrypted.len()),
            )
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// Parameters for [`crate::ChatCore::recover_send`] and
/// [`crate::ChatCore::recover_send_with_version`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecoverSendParams {
    /// Conversation id (`A:B`, `A-B`, bare recipient id, or `g…`).
    pub conversation_id: String,
    /// Send problem to recover from.
    pub problem: SendProblem,
    /// Group member ids, used when recovering from [`SendProblem::RecipientKeyChanged`]
    /// in a group conversation (optional for one-to-one conversations, where the
    /// two participants are derived from `conversation_id`).
    pub member_ids: Option<Vec<String>>,
    /// Conversation key records for [`SendProblem::ConversationKeyOutOfDate`].
    /// When unset, the SDK fetches the latest key through the
    /// `resolve_conversation_keys` hook.
    pub conversation_keys: Option<Vec<ConversationKeyRecord>>,
    /// Public key records keyed by user id for [`SendProblem::RecipientKeyChanged`].
    /// When unset, the SDK forces a fresh fetch through the `resolve_public_keys` hook.
    pub public_keys: Option<HashMap<String, Vec<PublicKeyRecord>>>,
    /// Optional sender user id override (defaults to session identity).
    pub sender_id: Option<String>,
    /// Optional signing key version override (defaults to session identity).
    pub signing_key_version: Option<String>,
}

impl RecoverSendParams {
    /// Create params for recovering from `problem` on `conversation_id`.
    pub fn new(conversation_id: impl Into<String>, problem: SendProblem) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            problem,
            member_ids: None,
            conversation_keys: None,
            public_keys: None,
            sender_id: None,
            signing_key_version: None,
        }
    }

    /// Set the group member ids for [`SendProblem::RecipientKeyChanged`].
    pub fn with_member_ids(mut self, member_ids: Vec<String>) -> Self {
        if !member_ids.is_empty() {
            self.member_ids = Some(member_ids);
        }
        self
    }

    /// Supply conversation key records for [`SendProblem::ConversationKeyOutOfDate`].
    pub fn with_conversation_keys(mut self, records: Vec<ConversationKeyRecord>) -> Self {
        self.conversation_keys = Some(records);
        self
    }

    /// Supply refreshed public keys for [`SendProblem::RecipientKeyChanged`].
    pub fn with_public_keys(mut self, records: HashMap<String, Vec<PublicKeyRecord>>) -> Self {
        self.public_keys = Some(records);
        self
    }

    /// Override the sender user id and signing key version.
    pub fn with_identity(
        mut self,
        sender_id: impl Into<String>,
        signing_key_version: impl Into<String>,
    ) -> Self {
        self.sender_id = non_empty(sender_id);
        self.signing_key_version = non_empty(signing_key_version);
        self
    }

    /// Override `sender_id` (required for group sends/actions in connected-app
    /// mode, and when multiple members authorize the app on key changes).
    pub fn with_sender_id(mut self, sender_id: impl Into<String>) -> Self {
        self.sender_id = non_empty(sender_id);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ChatCore;

    fn unlocked_core() -> ChatCore {
        let core = ChatCore::new();
        core.generate_keypairs().unwrap();
        core
    }

    fn self_public_keys(core: &ChatCore) -> Vec<PublicKeyInput> {
        let pk = core.get_public_keys().unwrap();
        vec![PublicKeyInput::new("910002", pk.identity, "1")]
    }

    // The encrypt-params structs deliberately derive no `PartialEq` (equality
    // would byte-compare the conversation key non-constant-time), so the
    // construction-equivalence tests compare field by field.
    fn assert_message_params_eq(a: &EncryptMessageParams, b: &EncryptMessageParams) {
        assert_eq!(a.conversation_id, b.conversation_id);
        assert_eq!(a.text, b.text);
        assert_eq!(a.sender_id, b.sender_id);
        assert_eq!(a.signing_key_version, b.signing_key_version);
        assert_eq!(a.conversation_key, b.conversation_key);
        assert_eq!(a.conversation_key_version, b.conversation_key_version);
        assert_eq!(a.entities, b.entities);
        assert_eq!(a.attachments, b.attachments);
        assert_eq!(a.quick_reply, b.quick_reply);
        assert_eq!(a.ctas, b.ctas);
        assert_eq!(a.should_notify, b.should_notify);
        assert_eq!(a.ttl_msec, b.ttl_msec);
    }

    #[test]
    fn encrypt_message_params_builders_set_the_fields() {
        let core = unlocked_core();
        let ckey = crate::crypto::key_factory::KeyFactory::generate_conversation_key()
            .unwrap()
            .to_bytes();

        let via_builders = EncryptMessageParams::new("conv-1", "hi")
            .with_identity("1000", "2")
            .with_conversation_key(ckey.clone(), "1")
            .with_should_notify(false)
            .with_ttl_msec(30_000);

        let mut via_fields = EncryptMessageParams::new("conv-1", "hi");
        via_fields.sender_id = Some("1000".into());
        via_fields.signing_key_version = Some("2".into());
        via_fields.conversation_key = Some(ckey);
        via_fields.conversation_key_version = Some("1".into());
        via_fields.should_notify = Some(false);
        via_fields.ttl_msec = Some(30_000);
        assert_message_params_eq(&via_builders, &via_fields);

        let payload = core.encrypt_message(&via_builders).unwrap();
        assert!(!payload.should_notify);
        assert_eq!(payload.conversation_key_version, "1");
    }

    #[test]
    fn encrypt_reply_params_explicit_fields_encrypt() {
        let core = unlocked_core();
        let ckey = crate::crypto::key_factory::KeyFactory::generate_conversation_key()
            .unwrap()
            .to_bytes();

        let params = EncryptReplyParams::new("conv-1", "a reply", "")
            .with_identity("1000", "2")
            .with_conversation_key(ckey, "1")
            .with_reply_to_sequence_id("seq-9")
            .with_reply_to_sender_id("42")
            .with_reply_to_text("original");

        let payload = core.encrypt_reply(&params).unwrap();
        assert!(
            payload.should_notify,
            "unset should_notify defaults to true"
        );
    }

    #[test]
    fn encrypt_reaction_params_explicit_fields_encrypt_add_and_remove() {
        let core = unlocked_core();
        let ckey = crate::crypto::key_factory::KeyFactory::generate_conversation_key()
            .unwrap()
            .to_bytes();

        let params = EncryptReactionParams::new("", "👍")
            .with_identity("1000", "2")
            .with_conversation_key(ckey, "1")
            .with_conversation_id("conv-1")
            .with_target_message_sequence_id("seq-42");

        // The same params value serves both the add and the remove.
        assert!(!core
            .encrypt_add_reaction(&params)
            .unwrap()
            .encoded_message_create_event
            .is_empty());
        assert!(!core
            .encrypt_remove_reaction(&params)
            .unwrap()
            .encoded_message_create_event
            .is_empty());
    }

    #[test]
    fn conversation_key_change_params_builders_set_the_fields() {
        let core = unlocked_core();
        let public_keys = self_public_keys(&core);

        let via_builders = ConversationKeyChangeParams::new(public_keys.clone())
            .with_identity("910002", "1")
            .with_conversation_id("conv-1");

        let mut via_fields = ConversationKeyChangeParams::new(public_keys);
        via_fields.sender_id = Some("910002".into());
        via_fields.signing_key_version = Some("1".into());
        via_fields.conversation_id = Some("conv-1".into());
        assert_eq!(via_builders, via_fields);

        let prepared = core.prepare_conversation_key_change(&via_builders).unwrap();
        assert_eq!(prepared.conversation_id, "conv-1");
        assert_eq!(prepared.action_signatures.len(), 1);
    }

    #[test]
    fn group_members_change_params_builders_set_the_fields() {
        let core = unlocked_core();
        let public_keys = self_public_keys(&core);
        let new = |public_keys| {
            GroupMembersChangeParams::new(
                public_keys,
                "g123",
                vec!["910006".into()],
                vec!["910002".into()],
                vec!["910002".into()],
                vec![],
            )
        };

        let via_builders = new(public_keys.clone())
            .with_identity("910002", "1")
            .with_current_title("Team")
            .with_current_description("Ships the app")
            .with_current_avatar_url("https://ton.x.com/xchat_media/g123/avatar")
            .with_current_ttl_msec(60_000)
            .with_current_screen_capture_blocking_enabled(true);

        let mut via_fields = new(public_keys);
        via_fields.sender_id = Some("910002".into());
        via_fields.signing_key_version = Some("1".into());
        via_fields.current_title = Some("Team".into());
        via_fields.current_description = Some("Ships the app".into());
        via_fields.current_avatar_url = Some("https://ton.x.com/xchat_media/g123/avatar".into());
        via_fields.current_ttl_msec = Some(60_000);
        via_fields.current_screen_capture_blocking_enabled = Some(true);
        assert_eq!(via_builders, via_fields);

        // Each add encrypts the title and description under its own new key;
        // both read back as the same plaintext.
        for params in [&via_builders, &via_fields] {
            let added = core
                .prepare_group_members_change_with_version(params, "42")
                .unwrap();
            let key = added.conversation_key.as_ref().unwrap();
            let title = added.encrypted_title.as_deref().unwrap();
            let description = added.encrypted_description.as_deref().unwrap();
            assert_eq!(core.decrypt(title, key).unwrap(), "Team");
            assert_eq!(core.decrypt(description, key).unwrap(), "Ships the app");
        }
    }

    #[test]
    fn group_create_params_builders_set_the_fields() {
        let core = unlocked_core();
        let public_keys = self_public_keys(&core);
        let new = |public_keys| {
            GroupCreateParams::new(
                public_keys,
                "g123",
                vec!["910002".into(), "910005".into()],
                vec!["910002".into()],
            )
        };

        let via_builders = new(public_keys.clone())
            .with_identity("910002", "1")
            .with_title("Team")
            .with_ttl_msec(86_400_000);

        let mut via_fields = new(public_keys);
        via_fields.sender_id = Some("910002".into());
        via_fields.signing_key_version = Some("1".into());
        via_fields.title = Some("Team".into());
        via_fields.ttl_msec = Some(86_400_000);
        assert_eq!(via_builders, via_fields);

        // Each create encrypts the title under its own new key; both read
        // back as the same plaintext.
        for params in [&via_builders, &via_fields] {
            let created = core
                .prepare_group_create_with_version(params, "42")
                .unwrap();
            let key = created.conversation_key.as_ref().unwrap();
            let title = created.encrypted_title.as_deref().unwrap();
            assert_eq!(core.decrypt(title, key).unwrap(), "Team");
        }
    }

    #[test]
    fn string_builders_treat_an_empty_value_as_unset() {
        let leave = GroupLeaveParams::new("g1")
            .with_promote_admin_id("")
            .with_conversation_key_version("");
        assert_eq!(leave, GroupLeaveParams::new("g1"));
        let invite = GroupInviteEnableParams::new("g1", "https://x.com/i/invite/a")
            .with_affiliate_id("")
            .with_expires_at_msec(1_700_000_000_000);
        assert_eq!(invite.affiliate_id, None);
        assert_eq!(invite.expires_at_msec, Some(1_700_000_000_000));
    }
}
