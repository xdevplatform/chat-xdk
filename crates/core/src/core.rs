//! Platform-agnostic encryption core.
//!
//! `ChatCore` provides all cryptographic operations (key management,
//! encrypt/decrypt, sign/verify) without any Juicebox dependency or
//! platform-specific concerns.  Both the native `Chat` (Juicebox
//! feature) and the WASM bindings wrap this struct.

use crate::crypto::encryption::decrypt_message as decrypt_message_bytes;
use crate::crypto::encryption::{FileDecryptor, FileEncryptor};
use crate::crypto::key_factory::KeyFactory;
use crate::crypto::keys::{KeypairPurpose, XChatConversationKey, XChatKeyPair, XChatPrivateKey};
use crate::crypto::message_keys;
use crate::error::{CryptoError, SdkError};
use crate::keys::conversation_keys;
use crate::keys::keypair_manager::KeypairManager;
use crate::params::{
    ConversationKeyChangeParams, DecryptEventParams, DecryptEventsParams, DecryptFileParams,
    DecryptFileWithKeyParams, EncryptEditParams, EncryptFileParams, EncryptFileWithKeyParams,
    EncryptForwardParams, EncryptMessageParams, EncryptReactionParams, EncryptReplyParams,
    FileDecryptorParams, FileEncryptorParams, GroupCreateParams, GroupMembersChangeParams,
    ImportKeysParams, MarkConversationReadParams, MessageDeleteParams, SetIdentityParams,
};
use crate::protocol::serialization::{base64_decode, base64_encode};
use crate::thrift::event::{MessageEvent, MessageEventDetail};
use crate::thrift::product::{
    MediaType as ThriftMediaType, MessageAttachment as ThriftMessageAttachment,
    MessageEntryContents, MessageEntryHolder, UrlAttachmentImage as ThriftUrlAttachmentImage,
};
use crate::types::*;

use crate::protocol::safe_reader::BoundedProtocol;
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
use p256::pkcs8::EncodePublicKey;
use std::collections::{BTreeMap, HashMap};
use std::io::Cursor;
use thrift::protocol::{TBinaryInputProtocol, TSerializable};

pub(crate) use conversation_key_store::rest_conversation_id;
#[cfg(feature = "bindings")]
pub use conversation_key_store::SendRecoveryFetchPlan;
#[cfg(feature = "bindings")]
pub(crate) use conversation_key_store::{
    parse_conversation_key_records, parse_conversation_key_records_value,
};
pub use conversation_key_store::{ResolveConversationKeys, CONVERSATION_KEYS_RETRY_MS};
pub use public_keys::{KeyChangeCall, ResolvePublicKeys, PUBLIC_KEYS_RETRY_MS};

/// Sequence number at or above which a conversation key change with an
/// invalid plaintext-key signature is dropped instead of adopted. Key changes
/// below it are always kept, so older conversations stay readable; at or above
/// it, key adoption is fail-closed.
///
/// `sequence_id` is unsigned backend metadata, so this is a compatibility
/// ramp, not a security boundary: a relay that strips or lowers the sequence
/// on a forged v6+ key change keeps that key adopted for *decryption* without
/// signature enforcement. The signed key version remains the ordering
/// authority — `apply_ckey_freshness` pins `latest_version` to the newest
/// *verified* key change, so the *encryption* path cannot be downgraded by
/// such an event. The gate exists only so stored history from before
/// plaintext-key signatures stays readable; it can be dropped (enforce
/// everywhere) once that history no longer needs to be decrypted.
const CKEY_SIG_V6_ENFORCE_AFTER_SEQ: i64 = 2070276095283454002;

/// Platform-agnostic encryption core.
///
/// Holds raw key state and exposes all crypto operations.  No Juicebox,
/// no async, no platform-specific code.  Both the native `Chat` and the
/// WASM `Chat` wrap this struct.
pub struct ChatCore {
    keypair_manager: KeypairManager,
    reject_unverified: std::sync::atomic::AtomicBool,
    conversation_key_high_water: std::sync::RwLock<HashMap<String, u64>>,
    /// Per conversation, the highest signature version of a key change this
    /// instance signed or verified. A receiver rejects a key change signed
    /// below an earlier one in its conversation as a downgrade, so none this
    /// instance signs goes below it.
    key_change_signature_floor: std::sync::RwLock<HashMap<String, i32>>,
    /// Per canonical conversation id, the earliest verified `sequence_id` seen
    /// for each v6+ `signature_version`. Rejects newer-sequence signature
    /// version downgrades while allowing older-sequence historical backfill.
    ckce_verified_floor: std::sync::RwLock<HashMap<String, BTreeMap<i32, i64>>>,
    /// Per canonical conversation id, the earliest observed encryption boundary
    /// (sequence id / timestamp / observed key versions), used to allow
    /// pre-encryption unencrypted history while rejecting post-encryption
    /// unencrypted downgrades.
    conversation_encryption_start: std::sync::RwLock<HashMap<String, key_cache::EncryptionStart>>,
    /// User id of this instance's owner, set by [`Self::set_identity`] and
    /// used as the default `sender_id` for signed actions.
    owner_user_id: std::sync::RwLock<Option<String>>,
    /// Client application id set by [`Self::set_identity`]. When set, turns on
    /// connected-app mode for non-self 1:1 and group sends, actions, and key changes.
    client_app_id: std::sync::RwLock<Option<String>>,
    /// Whether the conversation-key cache is enabled (off by default).
    cache_keys: std::sync::atomic::AtomicBool,
    /// Per-conversation cache of conversation keys, by key version. Keys from
    /// verified v6+ key changes or locally prepared key changes are eligible
    /// for sending and decrypting; historical pre-v6 keys are decrypt-only.
    conversation_key_cache: std::sync::RwLock<HashMap<String, BTreeMap<u64, CachedKeyEntry>>>,
    /// Caller-supplied signing keys used when a decrypt call omits them.
    /// Populated only by [`Self::set_signing_keys`] and
    /// [`Self::add_signing_keys`] — never from event contents.
    signing_key_cache: std::sync::RwLock<Vec<SigningKeyEntry>>,
    /// This instance's feature switches from `GET /2/chat/features`.
    features: std::sync::Mutex<crate::features::ChatFeatures>,
    /// The public-key lookups [`Self::missing_public_keys`] and
    /// [`Self::missing_public_keys_for`] asked for, each until the time it
    /// may be asked for again.
    public_key_lookups: std::sync::Mutex<public_keys::PublicKeyLookups>,
    /// The hook [`Self::set_resolve_public_keys`] set.
    resolve_public_keys: std::sync::RwLock<Option<ResolvePublicKeys>>,
    /// The conversation-key lookups asked for and not yet answered, each
    /// until the time it may be asked for again.
    conversation_key_lookups: std::sync::Mutex<conversation_key_store::ConversationKeyLookups>,
    /// The hook [`Self::set_resolve_conversation_keys`] set.
    resolve_conversation_keys: std::sync::RwLock<Option<ResolveConversationKeys>>,
}

/// One cached conversation-key entry: the key of a conversation at a key
/// version.
///
/// Keys with `send_eligible == false` come from historical pre-v6 key changes
/// and are available for decryption only.
#[derive(Clone)]
struct CachedKeyEntry {
    key: XChatConversationKey,
    send_eligible: bool,
    /// The sequence id of the key change `key` came from, when it has one.
    sequence_id: Option<i64>,
    /// The other keys filed at this version, each from a key change that
    /// carried a different key than `key`. They decrypt what was sealed
    /// under them and are never sent with.
    alternates: Vec<XChatConversationKey>,
}

/// Whether `a` and `b` are the same conversation key.
fn same_key(a: &XChatConversationKey, b: &XChatConversationKey) -> bool {
    a.encoded() == b.encoded()
}

/// A cached conversation key with its version.
///
/// The key zeroizes on drop via [`XChatConversationKey`]; `Debug` redacts it.
#[derive(Clone)]
struct CachedConversationKey {
    version: u64,
    key: XChatConversationKey,
}

impl std::fmt::Debug for CachedConversationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedConversationKey")
            .field("version", &self.version)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl ChatCore {
    /// Create a new `ChatCore` with no keys loaded.
    ///
    /// `reject_unverified` defaults to `true` — signed events that cannot be
    /// verified, and unencrypted messages at or after a conversation's
    /// encryption start point, are rejected. Call `set_reject_unverified(false)`
    /// to opt out.
    pub fn new() -> Self {
        Self {
            keypair_manager: KeypairManager::new(),
            reject_unverified: std::sync::atomic::AtomicBool::new(true),
            conversation_key_high_water: std::sync::RwLock::new(HashMap::new()),
            key_change_signature_floor: std::sync::RwLock::new(HashMap::new()),
            ckce_verified_floor: std::sync::RwLock::new(HashMap::new()),
            conversation_encryption_start: std::sync::RwLock::new(HashMap::new()),
            owner_user_id: std::sync::RwLock::new(None),
            client_app_id: std::sync::RwLock::new(None),
            cache_keys: std::sync::atomic::AtomicBool::new(false),
            conversation_key_cache: std::sync::RwLock::new(HashMap::new()),
            signing_key_cache: std::sync::RwLock::new(Vec::new()),
            features: std::sync::Mutex::new(Default::default()),
            public_key_lookups: std::sync::Mutex::new(HashMap::new()),
            resolve_public_keys: std::sync::RwLock::new(None),
            conversation_key_lookups: std::sync::Mutex::new(HashMap::new()),
            resolve_conversation_keys: std::sync::RwLock::new(None),
        }
    }

    /// When enabled — the default — `decrypt_event` and `decrypt_events`
    /// reject any signed event type whose signature cannot be positively
    /// verified (invalid, missing, or no matching signing key). Unencrypted
    /// messages (no `conversation_key_version`) carry no signature and are
    /// returned with `conversation_key_version: None` and `verified: false`
    /// when the conversation is not known to be encrypted, or when the message
    /// is strictly ordered before the conversation's encryption start point
    /// (pre-encryption history); unencrypted messages at or after the
    /// encryption start point — or whose order cannot be established against
    /// it — are rejected to prevent downgrade attacks. When disabled, every
    /// event is returned, with `verified: false` when it does not verify.
    /// Event types that never carry a signature (typing, failure,
    /// member-account-delete) are unaffected either way.
    pub fn set_reject_unverified(&self, reject: bool) {
        self.reject_unverified
            .store(reject, std::sync::atomic::Ordering::Relaxed);
    }

    // Key Management

    /// Generate new keypairs and return the registration payload.
    ///
    /// No signing-key version is set: after registering the keys, call
    /// [`Self::set_identity`] with the `public_key_version` the registration
    /// returns.
    pub fn generate_keypairs(&self) -> Result<PublicKeyRegistrationPayload, SdkError> {
        let identity = KeyFactory::generate_keypair(KeypairPurpose::Identity)?;
        let signing = KeyFactory::generate_keypair(KeypairPurpose::Signing)?;

        let identity_spki = Self::public_key_spki_bytes(&identity.public)?;
        let signing_spki = Self::public_key_spki_bytes(&signing.public)?;

        // Signing key signs the identity key SPKI — raw r||s (64 bytes),
        // the wire format stored by the X API.
        let identity_signature = KeyFactory::sign(&signing.private, &identity_spki)?;
        // Identity key signs the signing key (bidirectional binding).
        let signing_key_signature = KeyFactory::sign(&identity.private, &signing_spki)?;

        self.keypair_manager
            .set_keypairs(identity.clone(), Some(signing.clone()));

        let fingerprint = Self::compute_public_key_fingerprint(&identity_spki);

        Ok(PublicKeyRegistrationPayload {
            public_key: PublicKeyRegistration {
                identity_public_key_signature: base64_encode(&identity_signature),
                public_key: base64_encode(&identity_spki),
                public_key_fingerprint: Some(fingerprint),
                registration_method: "CustomPin".to_string(),
                signing_public_key: base64_encode(&signing_spki),
                signing_public_key_signature: Some(base64_encode(&signing_key_signature)),
            },
        })
    }

    /// Get current public keys.
    pub fn get_public_keys(&self) -> Result<PublicKeys, SdkError> {
        let identity = self.keypair_manager.get_identity_keypair()?;
        let signing = self.keypair_manager.get_signing_keypair()?;
        Ok(PublicKeys {
            identity: base64_encode(identity.public.encoded()),
            signing: base64_encode(signing.public.encoded()),
        })
    }

    /// Get the fingerprint of the loaded identity public key.
    ///
    /// The fingerprint is URL-safe base64-encoded SHA-256 hash of the
    /// SPKI-encoded identity public key.  Users can compare fingerprints
    /// out-of-band (e.g. in person) to verify they are communicating
    /// with the intended party.
    pub fn get_public_key_fingerprint(&self) -> Result<String, SdkError> {
        let identity = self.keypair_manager.get_identity_keypair()?;
        let spki = Self::public_key_spki_bytes(&identity.public)?;
        Ok(Self::compute_public_key_fingerprint(&spki))
    }

    /// Export private keys as bytes for backup.
    ///
    /// # Security
    ///
    /// The returned bytes are **unencrypted private key material**. Anything
    /// with access to them (including, in browsers, any JavaScript running
    /// in the hosting page) permanently owns the identity.
    pub fn export_keys(&self) -> Result<Vec<u8>, SdkError> {
        let private_keys = self.keypair_manager.get_private_keys()?;
        Ok(private_keys.to_bytes())
    }

    /// Set the session identity: the owner's user id and the signing-key
    /// version, used as defaults wherever a method's `sender_id` /
    /// `signing_key_version` is not passed explicitly.
    ///
    /// The signing-key version is the `public_key_version` returned when the
    /// loaded keys were registered. It also lets `extract_conversation_keys`
    /// filter participant-key entries by version, avoiding decryption of keys
    /// intended for other key versions.
    ///
    /// A resolved default and an explicitly passed value produce
    /// byte-identical signed output for the same logical inputs.
    ///
    /// The user id also sets the bucket [`Self::feature_switches_url`] asks
    /// the feature switches for.
    pub fn set_identity(&self, params: &SetIdentityParams) -> Result<(), SdkError> {
        crate::pipeline::validate_user_id("user_id", &params.user_id)?;
        crate::pipeline::validate_key_version("signing_key_version", &params.signing_key_version)?;
        let client_app_id = match params.client_app_id.as_deref() {
            Some("") | None => None,
            Some(id) if id.trim().is_empty() => {
                return Err(SdkError::InvalidInput(
                    "client_app_id must not be blank".into(),
                ));
            }
            Some(id) => Some(id.to_string()),
        };
        *self
            .owner_user_id
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(params.user_id.clone());
        *self
            .client_app_id
            .write()
            .unwrap_or_else(|e| e.into_inner()) = client_app_id;
        self.keypair_manager
            .set_key_version(params.signing_key_version.clone());
        Ok(())
    }

    /// The connected-app client application ID configured via
    /// [`Self::set_identity`], or `None` when not in connected-app mode.
    pub fn client_app_id(&self) -> Option<String> {
        self.client_app_id
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Enable or disable the conversation-key cache (off by default).
    ///
    /// While enabled, the cache keeps, per conversation, the key of every
    /// key change whose signature verified in [`Self::decrypt_events`] or
    /// [`Self::decrypt_event`], and the key of every key change this
    /// instance prepared (a conversation-key change, a group create, a
    /// member add or a member removal). A call that omits its conversation
    /// key reads it from there: the encrypt methods and the title,
    /// description and avatar changes use the conversation's newest key, and
    /// the decrypt methods the key at the version the event names.
    /// Disabling clears the cache; the keys zeroize on drop.
    ///
    /// A prepared key is cached when the prepare call returns, before its
    /// request is sent. If the X API rejects the request, no one else holds
    /// that key: prepare the change again, or pass the key to encrypt with
    /// explicitly, until a newer key change verifies.
    pub fn set_cache_keys(&self, enabled: bool) {
        self.cache_keys
            .store(enabled, std::sync::atomic::Ordering::Relaxed);
        if !enabled {
            self.conversation_key_cache
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }
    }

    /// Store signing keys to use when a decrypt call omits its
    /// `signing_keys` argument.
    ///
    /// Only this call and [`Self::add_signing_keys`] populate the store — a
    /// key carried inside an event is never trusted for verification. Each
    /// call replaces the previous set.
    pub fn set_signing_keys(&self, entries: &[SigningKeyEntry]) {
        *self
            .signing_key_cache
            .write()
            .unwrap_or_else(|e| e.into_inner()) = entries.to_vec();
    }

    /// Add signing keys to the store [`Self::set_signing_keys`] sets,
    /// keeping the keys it holds: an entry replaces the stored entry of the
    /// same user and key version, and any other is added.
    pub fn add_signing_keys(&self, entries: &[SigningKeyEntry]) {
        let mut stored = self
            .signing_key_cache
            .write()
            .unwrap_or_else(|e| e.into_inner());
        for entry in entries {
            let existing = stored.iter_mut().find(|stored| {
                stored.user_id == entry.user_id
                    && stored.public_key_version == entry.public_key_version
            });
            match existing {
                Some(existing) => *existing = entry.clone(),
                None => stored.push(entry.clone()),
            }
        }
    }

    /// Resolve the effective `sender_id`: the explicit override when present,
    /// otherwise the session identity.
    fn resolve_sender_id(&self, param: Option<&str>) -> Result<String, SdkError> {
        let sender_id = match param.filter(|v| !v.is_empty()) {
            Some(v) => v.to_string(),
            None => self
                .owner_user_id
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .ok_or_else(|| {
                    SdkError::InvalidState(
                        "sender_id is not set: pass it explicitly or call set_identity() first"
                            .into(),
                    )
                })?,
        };
        crate::pipeline::validate_user_id("sender_id", &sender_id)?;
        Ok(sender_id)
    }

    /// Resolve the effective `signing_key_version`: the explicit override
    /// when present, otherwise the session identity.
    fn resolve_signing_key_version(&self, param: Option<&str>) -> Result<String, SdkError> {
        let version = match param.filter(|v| !v.is_empty()) {
            Some(v) => v.to_string(),
            None => self.keypair_manager.get_key_version().ok_or_else(|| {
                SdkError::InvalidState(
                    "signing_key_version is not set: pass it explicitly or call set_identity() \
                     first"
                        .into(),
                )
            })?,
        };
        crate::pipeline::validate_key_version("signing_key_version", &version)?;
        Ok(version)
    }

    /// Resolve the conversation key + version for an encrypt call: the
    /// explicit pair when present, otherwise the conversation's newest
    /// cached key.
    fn resolve_conversation_key(
        &self,
        conversation_key: Option<&[u8]>,
        conversation_key_version: Option<&str>,
        conversation_id: &str,
        sender_id: &str,
    ) -> Result<(XChatConversationKey, String), SdkError> {
        let key = conversation_key.filter(|k| !k.is_empty());
        let version = conversation_key_version.filter(|v| !v.is_empty());
        match (key, version) {
            (Some(key), Some(version)) => {
                Ok((Self::conversation_key_from_bytes(key)?, version.to_string()))
            }
            (None, None) => {
                // The cache stores canonical conversation ids as carried by
                // events, so normalize the caller's form before the lookup.
                let canonical =
                    crate::pipeline::canonical_conversation_id(conversation_id, sender_id);
                let no_key = || {
                    SdkError::InvalidState(format!(
                        "no cached conversation key for '{}': pass conversation_key and \
                         conversation_key_version explicitly, or enable set_cache_keys(true) \
                         and decrypt the conversation's key-change events first",
                        canonical
                    ))
                };
                let cached = self
                    .resolve_or_fetch_newest_key(&canonical)
                    .ok_or_else(no_key)?;
                Ok((cached.key, cached.version.to_string()))
            }
            _ => Err(SdkError::InvalidInput(
                "conversation_key and conversation_key_version must be passed together \
                 (or both omitted to resolve from the key cache)"
                    .into(),
            )),
        }
    }

    /// Resolve the signing keys for a decrypt call: the explicit slice when
    /// non-empty, otherwise the keys stored via [`Self::set_signing_keys`]
    /// and [`Self::add_signing_keys`].
    fn resolve_signing_keys(&self, param: &[SigningKeyEntry]) -> Vec<SigningKeyEntry> {
        if !param.is_empty() {
            return param.to_vec();
        }
        self.signing_key_cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Import private keys from the blob `export_keys` returns (32 or 64
    /// bytes).
    ///
    /// Clears the signing-key version of any previously loaded keys. When
    /// `params.signing_key_version` is set, it becomes the imported keys'
    /// version, so participant-key filtering and the session signing-key
    /// version are set in one call.
    pub fn import_keys(&self, params: &ImportKeysParams) -> Result<(), SdkError> {
        use crate::crypto::keys::XChatPrivateKeys;
        if let Some(version) = params.signing_key_version.as_deref() {
            crate::pipeline::validate_key_version("signing_key_version", version)?;
        }
        let private_keys = XChatPrivateKeys::from_bytes(&params.keys).ok_or_else(|| {
            SdkError::InvalidInput("Invalid key format: expected 32 or 64 bytes".into())
        })?;
        self.keypair_manager
            .load_from_private_keys(&private_keys)
            .map_err(SdkError::Crypto)?;
        if let Some(version) = params.signing_key_version.as_deref() {
            self.keypair_manager.set_key_version(version.to_string());
        }
        Ok(())
    }

    /// Returns `true` when both the identity and signing keys are loaded.
    ///
    /// Use this before calling any method that signs data (`encrypt_message`,
    /// `sign`, etc.). For decryption-only operations use `has_identity_key`.
    ///
    /// Both keys are checked under a single lock acquisition, so the answer
    /// reflects a consistent snapshot even under concurrent `lock()` /
    /// unlock.
    pub fn is_unlocked(&self) -> bool {
        self.keypair_manager.has_both_keypairs()
    }

    /// Returns `true` when the identity key is loaded.
    ///
    /// Sufficient for `decrypt_conversation_key` and `decrypt_event`.
    /// Signing operations also require the signing key — use `is_unlocked`.
    pub fn has_identity_key(&self) -> bool {
        self.keypair_manager.has_keypair()
    }

    /// Verify that a signing key is authentically bound to an identity key.
    ///
    /// During registration, `generate_keypairs()` has the signing key sign
    /// the identity key's SPKI encoding, producing `identity_public_key_signature`.
    /// This method verifies that signature with the signing key, proving the
    /// signing key holder endorsed this identity key.
    ///
    /// Call this when you receive another user's public keys from the X API
    /// to detect server-side key substitution.
    ///
    /// All inputs are base64-encoded. The signature is a raw r||s ECDSA signature.
    pub fn verify_key_binding(
        &self,
        identity_public_key_b64: &str,
        signing_public_key_b64: &str,
        identity_public_key_signature_b64: &str,
    ) -> Result<bool, SdkError> {
        let sig_bytes = decode_input(
            "identity_public_key_signature",
            identity_public_key_signature_b64,
        )?;
        // The signing key signs the identity key's bytes exactly as they
        // appear on the wire (SPKI). Verify with the signing key over those
        // same bytes — the signature is raw r||s.
        let identity_bytes = decode_input("identity_public_key", identity_public_key_b64)?;
        self.verify(signing_public_key_b64, &sig_bytes, &identity_bytes)
    }

    fn is_valid_public_key(public_key_b64: &str, purpose: KeypairPurpose) -> bool {
        let Ok(pk_bytes) = base64_decode(public_key_b64) else {
            return false;
        };
        let raw_pk = if pk_bytes.len() == 91 {
            &pk_bytes[26..]
        } else {
            &pk_bytes
        };
        KeyFactory::reconstruct_public_key(raw_pk, purpose).is_ok()
    }

    /// Whether a user's `SigningKeyEntry` satisfies identity-binding checks.
    ///
    /// Any present `identity_public_key_signature` is verified with
    /// [`Self::verify_key_binding`] and rejected on mismatch. An empty
    /// `identity_public_key_signature` is accepted on user keys as long as both
    /// public keys decode as valid P-256 keys.
    pub(super) fn user_key_binding_valid(&self, entry: &SigningKeyEntry) -> bool {
        if entry.identity_public_key_signature.is_empty() {
            return Self::is_valid_public_key(&entry.identity_public_key, KeypairPurpose::Identity)
                && Self::is_valid_public_key(&entry.public_key, KeypairPurpose::Signing);
        }
        self.verify_key_binding(
            &entry.identity_public_key,
            &entry.public_key,
            &entry.identity_public_key_signature,
        )
        .unwrap_or(false)
    }

    /// Report whether the loaded identity public key is the key in
    /// `public_key_b64`.
    ///
    /// Use this to answer "is the key on this device one of the keys
    /// registered to this account?" — e.g. after a restore/import, to adopt
    /// the matching `public_key_version` for `set_identity`, or to check
    /// whether onboarding already happened. The X API returns the identity
    /// public key in the DER (SPKI) encoding that registration uploaded,
    /// while `get_public_keys` returns the raw SEC1 point, so naive string
    /// comparison of the two base64 values fails even for the same key.
    /// This method accepts either encoding.
    ///
    /// Errors when no identity keypair is loaded or the input is not valid
    /// base64. A structurally different key returns `Ok(false)`.
    pub fn matches_registered_key(&self, public_key_b64: &str) -> Result<bool, SdkError> {
        let identity = self.keypair_manager.get_identity_keypair()?;
        let candidate = decode_input("public key", public_key_b64)?;
        if candidate == identity.public.encoded() {
            return Ok(true);
        }
        let spki = Self::public_key_spki_bytes(&identity.public)?;
        Ok(candidate == spki)
    }

    /// Clear keys from memory.
    pub fn lock(&self) {
        self.keypair_manager.clear();
    }

    // Feature switches (see `crate::features`).

    /// The URL of this instance's feature switches:
    /// [`crate::FEATURES_ENDPOINT`] with the bucket of its session identity's
    /// sender, the last four digits of the user id, once
    /// [`Self::set_identity`] has set one. The bucket gives every chat of one
    /// sender the same answer wherever it runs. Where the
    /// `CHAT_XDK_API_BASE_URL` environment variable names another base URL
    /// for the X API, the URL is `/2/chat/features` on that one.
    pub fn feature_switches_url(&self) -> String {
        crate::features::features_url(
            &crate::features::environment_endpoint(),
            self.session_user_id().as_deref(),
        )
    }

    /// Set this instance's feature switches from the answer to `GET`
    /// [`Self::feature_switches_url`]: the response's HTTP status and body.
    /// This crate never makes the request: GET it yourself, without
    /// credentials, once you have set the identity, within
    /// [`crate::FEATURES_TIMEOUT_MS`], reading at most
    /// [`crate::FEATURES_MAX_BODY`] plus one byte of the body, and again
    /// every [`crate::FEATURES_REFRESH_MS`] so a change reaches the
    /// instance.
    ///
    /// Sends default to v1 (per-message keys) unless an answer explicitly
    /// sets `v1_send` to `false` (v0, the format 0.5.x sends), returning to
    /// v1 if a later answer sets `v1_send` to `true` or omits it. Each answer
    /// that is a 200 with a `{"features": {...}}` object replaces the one
    /// before; a switch whose value is not a boolean is ignored and keeps its
    /// default. An answer whose status is not 200, or whose body is longer
    /// than [`crate::FEATURES_MAX_BODY`] or is not a `{"features": {...}}`
    /// object, changes nothing: retry the GET 1 s later, then after twice the
    /// previous wait, never more than [`crate::FEATURES_REFRESH_MS`] apart.
    pub fn set_feature_switches(&self, status: u16, body: &[u8]) {
        self.features
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .answer(status, body);
    }

    /// Whether the feature switch `name` is on for this instance, falling back
    /// to `default` when no answer has explicitly set it.
    pub(crate) fn feature_enabled_or(&self, name: &str, default: bool) -> bool {
        self.features
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .enabled_or(name, default)
    }

    /// Read this instance's feature switches from `endpoint`, within
    /// `timeout_ms`, again `refresh_ms` after each answer and never more than
    /// `refresh_ms` apart while retrying, from the next read it starts.
    #[cfg_attr(not(feature = "bindings"), allow(dead_code))]
    pub(crate) fn configure_features(&self, endpoint: &str, timeout_ms: u64, refresh_ms: u64) {
        self.features
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .configure(endpoint, timeout_ms, refresh_ms);
    }

    /// Start this instance's reads of the feature switches for its session
    /// identity, or move them there when a new identity gives them a new
    /// URL: the GET to perform, or `None` when it shares a read of that URL
    /// in flight or waiting to start.
    #[cfg_attr(not(feature = "bindings"), allow(dead_code))]
    pub(crate) fn start_features(&self) -> Option<crate::features::Fetch> {
        let mut features = self.features.lock().unwrap_or_else(|e| e.into_inner());
        // Read under the lock, so of two `set_identity` calls racing, the
        // start that runs last reads the identity set last.
        features.start(self.session_user_id().as_deref())
    }

    /// The user id [`Self::set_identity`] set, if any.
    fn session_user_id(&self) -> Option<String> {
        self.owner_user_id
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Force explicit flag values from now on, without any fetch.
    #[cfg(test)]
    pub(crate) fn force_features(&self, values: &[(&str, bool)]) {
        self.features
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .force(values);
    }

    /// The wire format sends use: v1 by default, or v0 when `v1_send` is
    /// explicitly `false`.
    fn send_version(&self) -> crate::pipeline::SendVersion {
        if self.feature_enabled_or(crate::features::V1_SEND, true) {
            crate::pipeline::SendVersion::V1
        } else {
            crate::pipeline::SendVersion::V0
        }
    }

    // Internal helpers

    fn get_signing_keypair_arc(&self) -> Result<std::sync::Arc<XChatKeyPair>, SdkError> {
        Ok(self.keypair_manager.get_signing_keypair()?)
    }

    fn get_signing_private_key(&self) -> Result<XChatPrivateKey, SdkError> {
        let signing = self.keypair_manager.get_signing_keypair()?;
        Ok(signing.private.clone())
    }

    /// Enforce `reject_unverified` policy on a signature check.
    ///
    /// When `reject_unverified` is enabled, an event of a type that carries
    /// a signature is rejected unless its signature verified. The error says
    /// what kept it from verifying: no signature, no signing key for its
    /// sender, a signing key that was rejected, a payload that cannot be
    /// rebuilt, or an invalid signature.
    fn reject_if_unverified(
        &self,
        check: &SignatureCheck,
        event: &MessageEvent,
        event_label: &str,
    ) -> Result<(), SdkError> {
        if !self
            .reject_unverified
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Ok(());
        }
        let reason = match check {
            SignatureCheck::Verified => return Ok(()),
            SignatureCheck::Unsigned => format!(
                "{event_label} signature could not be verified: the event carries no signature"
            ),
            SignatureCheck::MissingSigningKey => format!(
                "{event_label} signature could not be verified: {}; pass that user's public \
                 keys as signing keys",
                missing_signing_key(event.sender_id.as_deref(), signature_key_version(event))
            ),
            SignatureCheck::RejectedSigningKey => format!(
                "{event_label} signature could not be verified: {}",
                rejected_signing_key(event.sender_id.as_deref(), signature_key_version(event))
            ),
            SignatureCheck::NoConversationKey => format!(
                "{event_label} signature could not be verified: it signs the conversation \
                 key, which this chat could not decrypt from the event"
            ),
            SignatureCheck::NoPayload => format!(
                "{event_label} signature could not be verified: its signed payload cannot be \
                 rebuilt from the event"
            ),
            SignatureCheck::UnacceptedVersion(reason) | SignatureCheck::Mismatch(reason) => {
                format!("{event_label} signature verification failed: {reason}")
            }
        };
        Err(SdkError::Crypto(CryptoError::VerificationFailed(reason)))
    }

    /// Check a message event signature against a set of signing keys.
    ///
    /// Selects the key whose `public_key_version` matches the version embedded
    /// in the event's `MessageEventSignature`; with none among `signing_keys`
    /// the check is [`SignatureCheck::MissingSigningKey`]: not verifiable,
    /// but not invalid.
    ///
    /// `plaintext_ckey_b64` is needed for CKCE v6+ verification — pass the
    /// base64-no-padding of the decrypted conversation key, or None for other
    /// event types.
    fn check_event_signature(
        &self,
        parsed: &crate::thrift::event::MessageEvent,
        detail: &crate::thrift::event::MessageEventDetail,
        signing_keys: &[SigningKeyEntry],
        plaintext_ckey_b64: Option<&str>,
    ) -> SignatureCheck {
        let signature = match event_signature(parsed, signing_keys) {
            Ok(signature) => signature,
            Err(check) => return check,
        };

        let Some(payload) = build_event_signature_payload(parsed, detail, plaintext_ckey_b64)
        else {
            return SignatureCheck::NoPayload;
        };

        let sig_bytes = base64_decode_or_empty(signature.signature_b64);
        match self.verify(signature.signing_key_b64, &sig_bytes, &payload) {
            Ok(true) => SignatureCheck::Verified,
            Ok(false) => SignatureCheck::Mismatch(format!(
                "ECDSA mismatch: key_version={}, payload_len={}",
                signature.key_version,
                payload.len()
            )),
            Err(e) => SignatureCheck::Mismatch(format!("verify error: {}", e)),
        }
    }

    fn public_key_spki_bytes(
        public_key: &crate::crypto::keys::XChatPublicKey,
    ) -> Result<Vec<u8>, SdkError> {
        let pk = p256::PublicKey::from_sec1_bytes(public_key.encoded())
            .map_err(|e| SdkError::Parse(format!("Invalid public key: {}", e)))?;
        let spki = pk
            .to_public_key_der()
            .map_err(|e| SdkError::Parse(format!("SPKI encode error: {}", e)))?;
        Ok(spki.as_bytes().to_vec())
    }

    /// Compute a fingerprint from SPKI-encoded public key bytes.
    ///
    /// The fingerprint is `URL_SAFE_NO_PAD(SHA-256(spki_bytes))`.
    fn compute_public_key_fingerprint(spki_bytes: &[u8]) -> String {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        let hash = crate::crypto::hash::sha256(spki_bytes);
        URL_SAFE_NO_PAD.encode(hash)
    }
}

impl Default for ChatCore {
    fn default() -> Self {
        Self::new()
    }
}

fn base64_decode_or_empty(s: &str) -> Vec<u8> {
    base64_decode(s).unwrap_or_default()
}

/// Decode a caller's base64 argument, naming it in the error.
fn decode_input(name: &str, b64: &str) -> Result<Vec<u8>, SdkError> {
    base64_decode(b64).map_err(|e| SdkError::InvalidInput(format!("Invalid {name}: {e}")))
}

/// Current time as a millisecond-timestamp string, used for key versions.
///
/// Reads the system clock, which panics on `wasm32-unknown-unknown`; WASM hosts
/// call the `*_with_version` variants and supply the timestamp from JavaScript.
fn now_millis() -> String {
    now_msec().to_string()
}

/// Current time in milliseconds since the Unix epoch.
///
/// Reads the system clock, which panics on `wasm32-unknown-unknown`; WASM hosts
/// supply the time from JavaScript instead.
fn now_msec() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
/// The third-party app signature on `sig_data`, when the event carries no
/// direct sender signature of its own.
pub(crate) fn active_third_party_app_signature(
    sig_data: &crate::thrift::event::MessageEventSignature,
) -> Option<&crate::thrift::event::ThirdPartyAppSignature> {
    if sig_data.signature.as_deref().is_some_and(|s| !s.is_empty()) {
        return None;
    }
    sig_data.third_party_app_signature.as_ref()
}

/// Split a one-to-one conversation id (`userA:userB` or `userA-userB`) into its
/// two sorted numeric participant user ids, or `None` for groups and other ids.
pub(crate) fn one_to_one_participants(id: &str) -> Option<(String, String)> {
    let (a, b) = id.split_once([':', '-'])?;
    if a.is_empty()
        || b.is_empty()
        || !a.bytes().all(|byte| byte.is_ascii_digit())
        || !b.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    if (a.len(), a) <= (b.len(), b) {
        Some((a.to_string(), b.to_string()))
    } else {
        Some((b.to_string(), a.to_string()))
    }
}

/// Reject sends and read receipts whose resolved `sender_id` is not one of the
/// two participants of a one-to-one conversation id.
pub(crate) fn check_one_to_one_participant(
    canonical_conversation_id: &str,
    sender_id: &str,
) -> Result<(), SdkError> {
    if let Some((a, b)) = one_to_one_participants(canonical_conversation_id) {
        if sender_id != a && sender_id != b {
            return Err(SdkError::InvalidInput(format!(
                "sender_id '{sender_id}' is not a participant of 1:1 conversation '{a}:{b}'"
            )));
        }
    }
    Ok(())
}

/// The signature version an event's signature carries; `None` when it
/// carries none or one that is not an integer.
pub(crate) fn signature_version(event: &MessageEvent) -> Option<i32> {
    let sig_data = event.message_event_signature.as_ref()?;
    let version = match active_third_party_app_signature(sig_data) {
        Some(app_sig) => app_sig.signature_version.as_deref()?,
        None => sig_data.signature_version.as_deref()?,
    };
    version.parse::<i32>().ok()
}

/// The version of the signing key that an event's signature names.
pub(crate) fn signature_key_version(event: &MessageEvent) -> Option<&str> {
    let sig_data = event.message_event_signature.as_ref()?;
    match active_third_party_app_signature(sig_data) {
        Some(app_sig) => app_sig.public_key_version.as_deref(),
        None => sig_data.public_key_version.as_deref(),
    }
}

/// What checking an event's signature found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SignatureCheck {
    /// The signature verified.
    Verified,
    /// The event carries no signature.
    Unsigned,
    /// The signature's version is not one this SDK accepts: the reason.
    UnacceptedVersion(String),
    /// None of the signing keys given is the sender's at the key version
    /// the signature names.
    MissingSigningKey,
    /// The sender's signing key at the key version the signature names was
    /// given, and left out because its identity binding does not verify.
    RejectedSigningKey,
    /// The signature covers the conversation key a key change carries, and
    /// this identity could not decrypt that key from the event.
    NoConversationKey,
    /// The signed payload cannot be rebuilt from the event.
    NoPayload,
    /// The signature does not verify against the sender's signing key: the
    /// reason.
    Mismatch(String),
}

impl SignatureCheck {
    pub(crate) fn is_verified(&self) -> bool {
        matches!(self, Self::Verified)
    }
}

/// An event's signature and the signing key that checks it.
pub(crate) struct EventSignature<'a> {
    /// The signature, base64.
    signature_b64: &'a str,
    /// The version of its sender's signing key the signature names.
    key_version: &'a str,
    /// That signing key, base64.
    signing_key_b64: &'a str,
}

/// The signature `event` carries and, among `signing_keys`, the key at the
/// key version it names. Otherwise why the signature cannot be checked: the
/// event carries none, its signature version is not one this SDK accepts,
/// or no key among `signing_keys` is at that key version.
pub(crate) fn event_signature<'a>(
    event: &'a MessageEvent,
    signing_keys: &'a [SigningKeyEntry],
) -> Result<EventSignature<'a>, SignatureCheck> {
    let Some(sig_data) = &event.message_event_signature else {
        return Err(SignatureCheck::Unsigned);
    };

    let app_sig = active_third_party_app_signature(sig_data);
    let signature_b64 = match app_sig {
        Some(app_sig) => app_sig
            .signature
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or(SignatureCheck::Unsigned)?,
        None => sig_data
            .signature
            .as_deref()
            .ok_or(SignatureCheck::Unsigned)?,
    };

    let Some(sig_version) = signature_version(event) else {
        return Err(SignatureCheck::UnacceptedVersion(
            "signature_version is missing or not an integer".to_string(),
        ));
    };
    if sig_version < crate::signatures::MIN_SIGNATURE_VERSION {
        return Err(SignatureCheck::UnacceptedVersion(format!(
            "signature_version {} is no longer accepted (minimum: {})",
            sig_version,
            crate::signatures::MIN_SIGNATURE_VERSION
        )));
    }
    if sig_version > crate::signatures::MAX_SIGNATURE_VERSION {
        return Err(SignatureCheck::UnacceptedVersion(format!(
            "signature_version {} is not supported (maximum: {})",
            sig_version,
            crate::signatures::MAX_SIGNATURE_VERSION
        )));
    }

    if let Some(app_sig) = app_sig {
        let owner_id = app_sig.owner_user_id.as_deref().unwrap_or("");
        let key_version = app_sig.public_key_version.as_deref().unwrap_or("");
        let client_app_id = app_sig
            .client_application_id
            .as_deref()
            .filter(|s| !s.is_empty());
        if owner_id.is_empty() || key_version.is_empty() {
            return Err(SignatureCheck::Mismatch(
                "third-party app signature is missing owner_user_id or public_key_version"
                    .to_string(),
            ));
        }
        return signing_keys
            .iter()
            .flat_map(|entry| entry.connected_apps.iter().flatten())
            .find(|app| {
                !app.signing_public_key.is_empty()
                    && app.owner_id == owner_id
                    && app.public_key_version == key_version
                    && client_app_id.is_none_or(|cid| app.client_app_id == cid)
            })
            .map(|app| EventSignature {
                signature_b64,
                key_version,
                signing_key_b64: app.signing_public_key.as_str(),
            })
            .ok_or(SignatureCheck::MissingSigningKey);
    }

    let key_version = sig_data.public_key_version.as_deref().unwrap_or("");
    signing_keys
        .iter()
        .find(|e| e.public_key_version == key_version)
        .map(|e| EventSignature {
            signature_b64,
            key_version,
            signing_key_b64: e.public_key.as_str(),
        })
        .ok_or(SignatureCheck::MissingSigningKey)
}

/// How an error names the signing key a signature was left unverified for
/// want of: its sender, and the version of the sender's key it names.
pub(crate) fn missing_signing_key(
    sender_id: Option<&str>,
    public_key_version: Option<&str>,
) -> String {
    format!(
        "no signing key for sender {} at public_key_version {} among the signing keys given",
        sender_id.unwrap_or("<none>"),
        public_key_version.unwrap_or("<none>")
    )
}

/// How an error names the signing key a signature was left unverified for
/// want of, when that key was given and rejected: its sender, and the
/// version of the sender's key the signature names.
pub(crate) fn rejected_signing_key(
    sender_id: Option<&str>,
    public_key_version: Option<&str>,
) -> String {
    format!(
        "the signing key given for sender {} at public_key_version {} was rejected: its \
         identity binding does not verify",
        sender_id.unwrap_or("<none>"),
        public_key_version.unwrap_or("<none>")
    )
}

/// The id a conversation's keys and key versions are filed under: the id an
/// event carries, with a one-to-one's two user ids ordered numerically and
/// colon-separated whichever way the event writes them. Events carry that
/// form already; normalizing keeps one conversation under one id if an event
/// ever writes the pair another way.
pub(crate) fn canonical_event_conversation_id(conversation_id: &str) -> std::borrow::Cow<'_, str> {
    crate::pipeline::canonical_conversation_id(conversation_id, "")
}

pub(crate) fn parse_message_event(data: &[u8]) -> Result<MessageEvent, SdkError> {
    let cursor = Cursor::new(data);
    let mut raw = TBinaryInputProtocol::new(cursor, true);
    let mut protocol = BoundedProtocol::new(&mut raw);
    MessageEvent::read_from_in_protocol(&mut protocol)
        .map_err(|e| SdkError::Parse(format!("Thrift parse error: {}", e)))
}

// Signature payload builders

/// Build the comma-separated signature payload for an event, in the layout
/// of the signature version the event carries.
///
/// Returns `None` for event types that are not signed (typing, failure,
/// member account delete), and for an event whose signature carries no
/// version or one that is not an integer.
///
/// `plaintext_ckey_b64` is required for CKCE v6+ verification — pass the
/// base64-no-padding encoding of the decrypted conversation key bytes.
///
/// The result is zeroized on drop: a CKCE v6+ payload embeds the plaintext
/// conversation key, so the reconstruction gets the same hygiene as the
/// signing path.
pub fn build_event_signature_payload(
    event: &crate::thrift::event::MessageEvent,
    detail: &crate::thrift::event::MessageEventDetail,
    plaintext_ckey_b64: Option<&str>,
) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    use crate::thrift::event::{GroupChange as GenGC, MessageEventDetail};
    use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};

    let msg_id = event.message_id.as_deref()?;
    let sender_id = event.sender_id.as_deref()?;
    let conv_id = event.conversation_id.as_deref();

    let sig_version = signature_version(event)?;

    let mut payload = match detail {
        MessageEventDetail::MessageCreateEvent(mce) => {
            // Versions below MIN_SIGNATURE_VERSION use an unverifiable payload
            // form, so reject them before reaching the verifier.
            if sig_version < crate::signatures::MIN_SIGNATURE_VERSION {
                return None;
            }
            let contents = mce.contents.as_ref()?;
            let contents_b64 = STANDARD_NO_PAD.encode(contents);
            // The key version signs as its integer value, "null" when absent
            // or not an integer.
            let ckey_ver = nullable_i64(
                mce.conversation_key_version
                    .as_deref()
                    .and_then(|v| v.parse::<i64>().ok()),
            );
            let mut extra = vec![ckey_ver, contents_b64];
            // v10+: contents_encryption_version
            if sig_version >= 10 {
                extra.push(nullable_i64(mce.contents_encryption_version.map(i64::from)));
            }
            let extra_refs: Vec<&str> = extra.iter().map(|s| s.as_str()).collect();
            build_component_payload(
                "MessageCreateEvent",
                msg_id,
                sender_id,
                conv_id,
                &extra_refs,
            )
        }
        MessageEventDetail::ConversationKeyChangeEvent(ckce) => {
            // The key version signs as its integer value; a key change
            // without one has no payload.
            let ckey_ver = ckce
                .conversation_key_version
                .as_deref()?
                .parse::<i64>()
                .ok()?
                .to_string();

            if sig_version >= crate::signatures::CKEY_PLAINTEXT_SIGNATURE_VERSION {
                // sign the plaintext conversation key bytes (base64 no-padding).
                let ckey_b64 = plaintext_ckey_b64?;
                build_component_payload(
                    "ConversationKeyChangeEvent",
                    msg_id,
                    sender_id,
                    conv_id,
                    &[&ckey_ver, ckey_b64],
                )
            } else {
                // pre-v6: sign the per-participant encrypted key triplets,
                // leaving out the fields an entry lacks.
                let keys = ckce.conversation_participant_keys.as_ref()?;
                let mut extra: Vec<&str> = vec![&ckey_ver];
                extra.extend(keys.iter().flat_map(|pk| {
                    [
                        pk.user_id.as_deref(),
                        pk.encrypted_conversation_key.as_deref(),
                        pk.public_key_version.as_deref(),
                    ]
                    .into_iter()
                    .flatten()
                }));
                build_component_payload(
                    "ConversationKeyChangeEvent",
                    msg_id,
                    sender_id,
                    conv_id,
                    &extra,
                )
            }
        }
        MessageEventDetail::MessageDeleteEvent(del) => {
            let action = del.delete_message_action.as_ref()?;
            let seq_ids = del.sequence_ids.as_ref()?;
            let mut extra = vec![action.0.to_string()];
            extra.extend(seq_ids.iter().cloned());
            let extra_refs: Vec<&str> = extra.iter().map(|s| s.as_str()).collect();
            build_component_payload(
                "MessageDeleteEvent",
                msg_id,
                sender_id,
                conv_id,
                &extra_refs,
            )
        }
        MessageEventDetail::ConversationDeleteEvent(conv_del) => {
            let opts = conv_del.clear_conversation_options.as_ref();
            let mut extra: Vec<String> = Vec::new();
            if let Some(o) = opts {
                if let Some(clear) = o.clear_all_messages {
                    extra.push(clear.to_string());
                }
                if let Some(sort) = o.sort_order_msec {
                    extra.push(sort.to_string());
                }
            }
            let extra_refs: Vec<&str> = extra.iter().map(|s| s.as_str()).collect();
            build_component_payload(
                "ConversationDeleteEvent",
                msg_id,
                sender_id,
                conv_id,
                &extra_refs,
            )
        }
        MessageEventDetail::MarkConversationReadEvent(read) => {
            let seen_until = read.seen_until_sequence_id.as_deref()?;
            let mut extra: Vec<String> = vec![seen_until.to_string()];
            if let Some(at) = read.seen_at_millis {
                extra.push(at.to_string());
            }
            let extra_refs: Vec<&str> = extra.iter().map(|s| s.as_str()).collect();
            build_component_payload(
                "MarkConversationReadEvent",
                msg_id,
                sender_id,
                conv_id,
                &extra_refs,
            )
        }
        MessageEventDetail::MarkConversationUnreadEvent(unread) => {
            let mut extra: Vec<&str> = Vec::new();
            if let Some(seen) = unread.seen_until_sequence_id.as_deref() {
                extra.push(seen);
            }
            build_component_payload(
                "MarkConversationUnreadEvent",
                msg_id,
                sender_id,
                conv_id,
                &extra,
            )
        }
        MessageEventDetail::GroupChangeEvent(gc_event) => {
            let gc = gc_event.group_change.as_ref()?;
            match gc {
                GenGC::GroupMemberAdd(c) => {
                    let member_ids = c.member_ids.as_ref()?;
                    let current_ids = c.current_member_ids.as_ref()?;
                    let admin_ids = c.current_admin_ids.as_ref()?;
                    let ckey_ver = c.conversation_key_version.as_deref()?;
                    let mut extra: Vec<String> = Vec::new();
                    extra.extend(member_ids.iter().cloned());
                    extra.extend(current_ids.iter().cloned());
                    extra.extend(admin_ids.iter().cloned());
                    // v3-v6: include pending member IDs. Removed at v7.
                    if (3..7).contains(&sig_version) {
                        for id in c.current_pending_member_ids.as_deref().unwrap_or(&[]) {
                            extra.push(id.clone());
                        }
                    }
                    extra.push(nullable_str(c.current_title.as_deref()));
                    extra.push(nullable_str(c.current_avatar_url.as_deref()));
                    extra.push(nullable_i64(c.current_ttl_msec));
                    extra.push(ckey_ver.to_string());
                    // v5+: screen_capture_blocking_enabled
                    if sig_version > 4 {
                        extra.push(nullable_bool(c.screen_capture_blocking_enabled));
                    }
                    // v7+: group_invite_enable fields (only if present)
                    if sig_version > 6 {
                        if let Some(ref invite) = c.group_invite_enable {
                            extra.push(nullable_str(invite.invite_url.as_deref()));
                            extra.push(nullable_str(invite.affiliate_id.as_deref()));
                            extra.push(nullable_i64(invite.expires_at_msec));
                        }
                    }
                    // v8+: current_description
                    if sig_version > 7 {
                        extra.push(nullable_str(c.current_description.as_deref()));
                    }
                    let extra_refs: Vec<&str> = extra.iter().map(|s| s.as_str()).collect();
                    build_component_payload(
                        "GroupChangeEvent.GroupMemberAddChange",
                        msg_id,
                        sender_id,
                        conv_id,
                        &extra_refs,
                    )
                }
                GenGC::GroupMemberRemove(c) => {
                    let ids = c.member_ids.as_ref()?;
                    let mut extra: Vec<String> = ids.clone();
                    // v11+: conversation_key_version
                    if sig_version >= 11 {
                        extra.push(nullable_str(c.conversation_key_version.as_deref()));
                    }
                    let extra_refs: Vec<&str> = extra.iter().map(|s| s.as_str()).collect();
                    build_component_payload(
                        "GroupChangeEvent.GroupMemberRemoveChange",
                        msg_id,
                        sender_id,
                        conv_id,
                        &extra_refs,
                    )
                }
                GenGC::GroupAdminAdd(c) => {
                    let ids = c.admin_ids.as_ref()?;
                    let refs: Vec<&str> = ids.iter().map(|s| s.as_str()).collect();
                    build_component_payload(
                        "GroupChangeEvent.GroupAdminAddChange",
                        msg_id,
                        sender_id,
                        conv_id,
                        &refs,
                    )
                }
                GenGC::GroupAdminRemove(c) => {
                    let ids = c.admin_ids.as_ref()?;
                    let refs: Vec<&str> = ids.iter().map(|s| s.as_str()).collect();
                    build_component_payload(
                        "GroupChangeEvent.GroupAdminRemoveChange",
                        msg_id,
                        sender_id,
                        conv_id,
                        &refs,
                    )
                }
                // Key version, then the title: "null" for a change that
                // removes it.
                GenGC::GroupTitleChange(c) => {
                    let ckey_ver = c.conversation_key_version.as_deref()?;
                    let title = nullable_str(c.custom_title.as_deref());
                    build_component_payload(
                        "GroupChangeEvent.GroupTitleChange",
                        msg_id,
                        sender_id,
                        conv_id,
                        &[ckey_ver, &title],
                    )
                }
                // Key version, then the avatar URL, as a title change signs
                // its title.
                GenGC::GroupAvatarChange(c) => {
                    let ckey_ver = c.conversation_key_version.as_deref()?;
                    let avatar = nullable_str(c.custom_avatar_url.as_deref());
                    build_component_payload(
                        "GroupChangeEvent.GroupAvatarUrlChange",
                        msg_id,
                        sender_id,
                        conv_id,
                        &[ckey_ver, &avatar],
                    )
                }
                GenGC::GroupCreate(c) => {
                    let member_ids = c.member_ids.as_ref()?;
                    let ckey_ver = c.conversation_key_version.as_deref()?;
                    let mut extra: Vec<String> = vec![ckey_ver.to_string()];
                    extra.extend(member_ids.iter().cloned());
                    // v4+: legacy upgrade flag, title, avatar
                    if sig_version >= 4 {
                        extra.push(nullable_bool(c.is_legacy_group_upgrade));
                        extra.push(nullable_str(c.title.as_deref()));
                        extra.push(nullable_str(c.avatar_url.as_deref()));
                    }
                    // v9+: group_type, as its number
                    if sig_version >= 9 {
                        extra.push(nullable_i64(c.group_type.map(|t| i64::from(t.0))));
                    }
                    // v10+: ttl_msec
                    if sig_version >= 10 {
                        extra.push(nullable_i64(c.ttl_msec));
                    }
                    let extra_refs: Vec<&str> = extra.iter().map(|s| s.as_str()).collect();
                    build_component_payload(
                        "GroupChangeEvent.GroupCreate",
                        msg_id,
                        sender_id,
                        None,
                        &extra_refs,
                    )
                }
                GenGC::GroupInviteEnable(c) => {
                    let url = c.invite_url.as_deref()?;
                    let expires = nullable_i64(c.expires_at_msec);
                    let affiliate = nullable_str(c.affiliate_id.as_deref());
                    build_component_payload(
                        "GroupChangeEvent.GroupInviteEnable",
                        msg_id,
                        sender_id,
                        conv_id,
                        &[url, &expires, &affiliate],
                    )
                }
                GenGC::GroupInviteDisable(c) => {
                    let disabled_by = c.disabled_by_member_id.as_deref()?;
                    build_component_payload(
                        "GroupChangeEvent.GroupInviteDisable",
                        msg_id,
                        sender_id,
                        conv_id,
                        &[disabled_by],
                    )
                }
                GenGC::GroupJoinRequest(c) => {
                    let user_id = c.requesting_user_id.as_deref()?;
                    build_component_payload(
                        "GroupChangeEvent.GroupJoinRequest",
                        msg_id,
                        sender_id,
                        conv_id,
                        &[user_id],
                    )
                }
                GenGC::GroupJoinReject(c) => {
                    let ids = c.rejected_user_ids.as_ref()?;
                    let refs: Vec<&str> = ids.iter().map(|s| s.as_str()).collect();
                    build_component_payload(
                        "GroupChangeEvent.GroupJoinReject",
                        msg_id,
                        sender_id,
                        conv_id,
                        &refs,
                    )
                }
                GenGC::GroupAdminSettingsChange(c) => {
                    let add_member = nullable_bool(c.add_member);
                    let edit_group_info = nullable_bool(c.edit_group_info);
                    let send_message = nullable_bool(c.send_message);
                    let start_call = nullable_bool(c.start_call);
                    let edit_message_ttl = nullable_bool(c.edit_message_ttl);
                    let block_screen_capture = nullable_bool(c.block_screen_capture);
                    build_component_payload(
                        "GroupChangeEvent.GroupAdminSettingsChange",
                        msg_id,
                        sender_id,
                        conv_id,
                        &[
                            &add_member,
                            &edit_group_info,
                            &send_message,
                            &start_call,
                            &edit_message_ttl,
                            &block_screen_capture,
                        ],
                    )
                }
                // Key version, then the description, as a title change signs
                // its title.
                GenGC::GroupDescriptionChange(c) => {
                    let ckey_ver = c.conversation_key_version.as_deref()?;
                    let description = nullable_str(c.custom_description.as_deref());
                    build_component_payload(
                        "GroupChangeEvent.GroupDescriptionChange",
                        msg_id,
                        sender_id,
                        conv_id,
                        &[ckey_ver, &description],
                    )
                }
            }
        }
        MessageEventDetail::ConversationMetadataChangeEvent(meta_event) => {
            use crate::thrift::event::ConversationMetadataChange as CMC;
            let change = meta_event.conversation_metadata_change.as_ref()?;
            match change {
                CMC::MessageDurationChange(c) => {
                    let ttl = c.ttl_msec?;
                    let ttl_str = ttl.to_string();
                    build_component_payload(
                        "ConversationMetadataChangeEvent.MessageDurationChange",
                        msg_id,
                        sender_id,
                        conv_id,
                        &[&ttl_str],
                    )
                }
                CMC::MessageDurationRemove(_) => build_component_payload(
                    "ConversationMetadataChangeEvent.MessageDurationRemove",
                    msg_id,
                    sender_id,
                    conv_id,
                    &[],
                ),
                CMC::MuteConversation(c) => {
                    let ids = c.muted_conversation_ids.as_deref().unwrap_or(&[]);
                    let refs: Vec<&str> = ids.iter().map(|s| s.as_str()).collect();
                    build_component_payload(
                        "ConversationMetadataChangeEvent.MuteConversation",
                        msg_id,
                        sender_id,
                        conv_id,
                        &refs,
                    )
                }
                CMC::UnmuteConversation(c) => {
                    let ids = c.unmuted_conversation_ids.as_deref().unwrap_or(&[]);
                    let refs: Vec<&str> = ids.iter().map(|s| s.as_str()).collect();
                    build_component_payload(
                        "ConversationMetadataChangeEvent.UnmuteConversation",
                        msg_id,
                        sender_id,
                        conv_id,
                        &refs,
                    )
                }
                CMC::EnableScreenCaptureDetection(_) => build_component_payload(
                    "ConversationMetadataChangeEvent.EnableScreenCaptureDetection",
                    msg_id,
                    sender_id,
                    conv_id,
                    &[],
                ),
                CMC::DisableScreenCaptureDetection(_) => build_component_payload(
                    "ConversationMetadataChangeEvent.DisableScreenCaptureDetection",
                    msg_id,
                    sender_id,
                    conv_id,
                    &[],
                ),
                CMC::EnableScreenCaptureBlocking(_) => build_component_payload(
                    "ConversationMetadataChangeEvent.EnableScreenCaptureBlocking",
                    msg_id,
                    sender_id,
                    conv_id,
                    &[],
                ),
                CMC::DisableScreenCaptureBlocking(_) => build_component_payload(
                    "ConversationMetadataChangeEvent.DisableScreenCaptureBlocking",
                    msg_id,
                    sender_id,
                    conv_id,
                    &[],
                ),
                CMC::ArchiveConversation(c) => {
                    let ids = c.archived_conversation_ids.as_deref().unwrap_or(&[]);
                    let refs: Vec<&str> = ids.iter().map(|s| s.as_str()).collect();
                    build_component_payload(
                        "ConversationMetadataChangeEvent.ArchiveConversation",
                        msg_id,
                        sender_id,
                        conv_id,
                        &refs,
                    )
                }
                CMC::UnarchiveConversation(c) => {
                    let ids = c.unarchived_conversation_ids.as_deref().unwrap_or(&[]);
                    let refs: Vec<&str> = ids.iter().map(|s| s.as_str()).collect();
                    build_component_payload(
                        "ConversationMetadataChangeEvent.UnarchiveConversation",
                        msg_id,
                        sender_id,
                        conv_id,
                        &refs,
                    )
                }
                // Not surfaced by the SDK, so left unverifiable.
                CMC::EnableGrok(_) | CMC::DisableGrok(_) => None,
            }
        }
        // These event types are not signed
        MessageEventDetail::MessageTypingEvent(_)
        | MessageEventDetail::MessageFailureEvent(_)
        | MessageEventDetail::MemberAccountDeleteEvent(_) => None,
        _ => None,
    }?;

    // v9+ binds the signature version into every component payload.
    if sig_version >= 9 {
        payload.extend_from_slice(format!(",signature_version={}", sig_version).as_bytes());
    }
    Some(payload)
}

/// Render a nullable string into the signature payload: the value or `"null"`.
fn nullable_str(v: Option<&str>) -> String {
    v.map(|s| s.to_string())
        .unwrap_or_else(|| "null".to_string())
}

/// Render a nullable i64 into the signature payload: digits or `"null"`.
fn nullable_i64(v: Option<i64>) -> String {
    v.map(|n| n.to_string())
        .unwrap_or_else(|| "null".to_string())
}

/// Render a nullable bool into the signature payload: `"true"`, `"false"`, or `"null"`.
fn nullable_bool(v: Option<bool>) -> String {
    v.map(|b| b.to_string())
        .unwrap_or_else(|| "null".to_string())
}

/// Build a comma-separated component payload: "eventName,msgId,senderId,convId,extras..."
fn build_component_payload(
    event_name: &str,
    message_id: &str,
    sender_id: &str,
    conv_id: Option<&str>,
    additional: &[&str],
) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    let mut parts: Vec<&str> = vec![event_name, message_id, sender_id];
    if let Some(cid) = conv_id {
        parts.push(cid);
    }
    parts.extend_from_slice(additional);
    if parts.iter().any(|p| p.contains(',')) {
        return None;
    }
    Some(zeroize::Zeroizing::new(parts.join(",").into_bytes()))
}

pub(crate) struct ParsedMessageContent {
    pub(crate) content: MessageContent,
    pub(crate) attachments: Vec<AttachmentInfo>,
    pub(crate) media_hashes: Vec<MediaHashReference>,
    /// The wire-level reply preview, kept alongside the mapped content so the
    /// decrypt path can validate it against its embedded raw source event.
    pub(crate) raw_reply_preview: Option<crate::thrift::product::ReplyingToPreview>,
}

fn media_type_name(media_type: &ThriftMediaType) -> Option<String> {
    match media_type.0 {
        1 => Some("image".to_string()),
        2 => Some("gif".to_string()),
        3 => Some("video".to_string()),
        4 => Some("audio".to_string()),
        5 => Some("file".to_string()),
        6 => Some("svg".to_string()),
        _ => None,
    }
}

fn url_image_media_hash(image: &Option<Box<ThriftUrlAttachmentImage>>) -> Option<String> {
    image.as_ref().and_then(|img| img.media_hash_key.clone())
}

fn push_media_hash(
    media_hashes: &mut Vec<MediaHashReference>,
    source: &str,
    hash: &Option<String>,
) {
    if let Some(value) = hash.clone() {
        media_hashes.push(MediaHashReference {
            source: source.to_string(),
            media_hash_key: value,
        });
    }
}

/// Whether the SDK surfaces this attachment kind. Payment-receipt and
/// bot-message attachments have no public model, so they are left out
/// wherever attachments are mapped or compared.
fn is_modeled_attachment(attachment: &ThriftMessageAttachment) -> bool {
    !matches!(
        attachment,
        ThriftMessageAttachment::PaymentReceipt(_) | ThriftMessageAttachment::BotMessage(_)
    )
}

/// An attachment in the form a reply preview's claims are compared in:
/// kinds the SDK does not surface are left out, and a media attachment's
/// `plaintext_sha256` is ignored, as it does not change which media is
/// quoted.
fn claim_comparable(attachment: &ThriftMessageAttachment) -> Option<ThriftMessageAttachment> {
    if !is_modeled_attachment(attachment) {
        return None;
    }
    let mut comparable = attachment.clone();
    if let ThriftMessageAttachment::Media(media) = &mut comparable {
        media.plaintext_sha256 = None;
    }
    Some(comparable)
}

#[allow(clippy::vec_box)]
fn collect_attachments(
    attachments: Option<&Vec<Box<ThriftMessageAttachment>>>,
) -> (Vec<AttachmentInfo>, Vec<MediaHashReference>) {
    let mut parsed: Vec<AttachmentInfo> = Vec::new();
    let mut media_hashes: Vec<MediaHashReference> = Vec::new();

    let Some(attachments) = attachments else {
        return (parsed, media_hashes);
    };

    for attachment in attachments {
        match &**attachment {
            ThriftMessageAttachment::Media(media) => {
                push_media_hash(&mut media_hashes, "media", &media.media_hash_key);
                let dimensions = media.dimensions.as_ref().map(|d| MediaDimensionsInfo {
                    width: d.width,
                    height: d.height,
                });
                let info = MediaAttachmentInfo {
                    media_hash_key: media.media_hash_key.clone(),
                    dimensions,
                    media_type: media
                        .type_
                        .as_ref()
                        .and_then(|t| media_type_name(t.as_ref())),
                    duration_millis: media.duration_millis,
                    filesize_bytes: media.filesize_bytes,
                    filename: media.filename.clone(),
                    attachment_id: media.attachment_id.clone(),
                    legacy_media_url_https: media.legacy_media_url_https.clone(),
                    legacy_media_preview_url: media.legacy_media_preview_url.clone(),
                    plaintext_sha256: media.plaintext_sha256.as_deref().map(base64_encode),
                };
                parsed.push(AttachmentInfo::Media(info));
            }
            ThriftMessageAttachment::Url(url) => {
                let banner_hash = url_image_media_hash(&url.banner_image_media_hash_key);
                let favicon_hash = url_image_media_hash(&url.favicon_image_media_hash_key);
                push_media_hash(&mut media_hashes, "url_banner", &banner_hash);
                push_media_hash(&mut media_hashes, "url_favicon", &favicon_hash);
                let info = UrlAttachmentInfo {
                    url: url.url.clone(),
                    banner_image_media_hash_key: banner_hash,
                    favicon_image_media_hash_key: favicon_hash,
                    display_title: url.display_title.clone(),
                    attachment_id: url.attachment_id.clone(),
                };
                parsed.push(AttachmentInfo::Url(info));
            }
            ThriftMessageAttachment::Post(post) => {
                parsed.push(AttachmentInfo::Post(PostAttachmentInfo {
                    rest_id: post.rest_id.clone(),
                    post_url: post.post_url.clone(),
                    attachment_id: post.attachment_id.clone(),
                }));
            }
            ThriftMessageAttachment::UnifiedCard(card) => {
                parsed.push(AttachmentInfo::UnifiedCard(UnifiedCardAttachmentInfo {
                    url: card.url.clone(),
                    attachment_id: card.attachment_id.clone(),
                }));
            }
            ThriftMessageAttachment::Money(money) => {
                parsed.push(AttachmentInfo::Money(MoneyAttachmentInfo {
                    fallback_text: money.fallback_text.clone(),
                }));
            }
            ThriftMessageAttachment::Jetfuel(_) => {
                // The SDK doesn't support this attachment variant; skip it.
            }
            ThriftMessageAttachment::PaymentReceipt(_) | ThriftMessageAttachment::BotMessage(_) => {
            }
        }
    }

    (parsed, media_hashes)
}

fn is_thrift_string_list(data: &[u8]) -> bool {
    if data.len() < 5 || data[0] != 0x0b {
        return false;
    }
    let count = i32::from_be_bytes([data[1], data[2], data[3], data[4]]);
    if count < 0 {
        return false;
    }
    let mut offset = 5usize;
    for _ in 0..count {
        let Some(len_bytes) = data.get(offset..offset + 4) else {
            return false;
        };
        let len = i32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]);
        if len < 0 {
            return false;
        }
        offset += 4;
        let Some(next) = offset.checked_add(len as usize) else {
            return false;
        };
        if next > data.len() {
            return false;
        }
        offset = next;
    }
    offset == data.len()
}

/// Parse decrypted message content using generated types from product.thrift.
pub(crate) fn parse_message_content(data: &[u8]) -> Result<ParsedMessageContent, SdkError> {
    let cursor = Cursor::new(data);
    let mut raw = TBinaryInputProtocol::new(cursor, true);
    let mut protocol = BoundedProtocol::new(&mut raw);
    let holder = match MessageEntryHolder::read_from_in_protocol(&mut protocol) {
        Ok(holder) => holder,
        Err(e) => {
            if is_thrift_string_list(data) {
                return Ok(ParsedMessageContent {
                    content: MessageContent::Unknown { type_id: None },
                    attachments: Vec::new(),
                    media_hashes: Vec::new(),
                    raw_reply_preview: None,
                });
            }
            return Err(SdkError::Parse(format!("Content parse error: {}", e)));
        }
    };

    let mut attachments: Vec<AttachmentInfo> = Vec::new();
    let mut media_hashes: Vec<MediaHashReference> = Vec::new();
    let mut raw_reply_preview: Option<crate::thrift::product::ReplyingToPreview> = None;

    let content = match holder.contents {
        Some(c) => match *c {
            MessageEntryContents::Message(msg) => {
                let (parsed_attachments, parsed_hashes) =
                    collect_attachments(msg.attachments.as_ref());
                attachments = parsed_attachments;
                media_hashes = parsed_hashes;
                raw_reply_preview = msg.replying_to_preview.as_deref().cloned();
                MessageContent::Text {
                    text: msg.message_text.clone().unwrap_or_default(),
                    entities: map_rich_text_entities_boxed(msg.entities.as_deref()),
                    attachments: map_message_attachments(msg.attachments.as_deref()),
                    replying_to_preview: msg
                        .replying_to_preview
                        .as_ref()
                        .map(|preview| map_replying_to_preview(preview)),
                    forwarded_message: msg
                        .forwarded_message
                        .as_ref()
                        .map(|forwarded| map_forwarded_message(forwarded)),
                    sent_from: msg
                        .sent_from
                        .as_ref()
                        .map(|sent_from| map_sent_from(sent_from)),
                    quick_reply: msg
                        .quick_reply
                        .as_ref()
                        .map(|quick_reply| map_quick_reply(quick_reply)),
                    ctas: map_ctas(msg.ctas.as_deref()),
                }
            }
            MessageEntryContents::ReactionAdd(r) => MessageContent::Reaction {
                emoji: r.emoji.unwrap_or_default(),
                target_message_sequence_id: r.message_sequence_id.unwrap_or_default(),
                target_attachment_id: r.message_attachment_id,
            },
            MessageEntryContents::ReactionRemove(r) => MessageContent::ReactionRemoved {
                emoji: r.emoji.unwrap_or_default(),
                target_message_sequence_id: r.message_sequence_id.unwrap_or_default(),
                target_attachment_id: r.message_attachment_id,
            },
            MessageEntryContents::MessageEdit(e) => MessageContent::Edit {
                target_message_sequence_id: e.message_sequence_id.unwrap_or_default(),
                target_message_id: e.message_id,
                updated_text: e.updated_text.unwrap_or_default(),
                entities: map_rich_text_entities(e.entities.as_deref()),
            },
            MessageEntryContents::MarkConversationRead(_) => MessageContent::MarkRead,
            MessageEntryContents::MarkConversationUnread(_) => MessageContent::MarkUnread,
            _ => MessageContent::Unknown { type_id: None },
        },
        None => MessageContent::Unknown { type_id: None },
    };

    Ok(ParsedMessageContent {
        content,
        attachments,
        media_hashes,
        raw_reply_preview,
    })
}

fn map_rich_text_entities_boxed(
    entities: Option<&[Box<crate::thrift::product::RichTextEntity>]>,
) -> Option<Vec<RichTextEntity>> {
    entities.map(|items| {
        items
            .iter()
            .map(|entity| map_rich_text_entity(entity.as_ref()))
            .collect()
    })
}

fn map_rich_text_entities(
    entities: Option<&[crate::thrift::product::RichTextEntity]>,
) -> Option<Vec<RichTextEntity>> {
    entities.map(|items| items.iter().map(map_rich_text_entity).collect())
}

fn map_rich_text_entity(entity: &crate::thrift::product::RichTextEntity) -> RichTextEntity {
    RichTextEntity {
        start_index: entity.start_index,
        end_index: entity.end_index,
        content: entity
            .content
            .as_ref()
            .map(|content| map_rich_text_content(content)),
    }
}

fn map_rich_text_content(content: &crate::thrift::product::RichTextContent) -> RichTextContent {
    match content {
        crate::thrift::product::RichTextContent::Hashtag(_) => RichTextContent::Hashtag {
            hashtag: EmptyObject::default(),
        },
        crate::thrift::product::RichTextContent::Cashtag(_) => RichTextContent::Cashtag {
            cashtag: EmptyObject::default(),
        },
        crate::thrift::product::RichTextContent::Mention(_) => RichTextContent::Mention {
            mention: EmptyObject::default(),
        },
        crate::thrift::product::RichTextContent::Url(_) => RichTextContent::Url {
            url: EmptyObject::default(),
        },
        crate::thrift::product::RichTextContent::Email(_) => RichTextContent::Email {
            email: EmptyObject::default(),
        },
        crate::thrift::product::RichTextContent::Address(_) => RichTextContent::Address {
            address: EmptyObject::default(),
        },
        crate::thrift::product::RichTextContent::PhoneNumber(_) => RichTextContent::PhoneNumber {
            phone_number: EmptyObject::default(),
        },
    }
}

fn map_message_attachments(
    attachments: Option<&[Box<crate::thrift::product::MessageAttachment>]>,
) -> Option<Vec<MessageAttachment>> {
    attachments.map(|items| {
        items
            .iter()
            .filter_map(|attachment| map_message_attachment(attachment.as_ref()))
            .collect()
    })
}

fn map_message_attachment(
    attachment: &crate::thrift::product::MessageAttachment,
) -> Option<MessageAttachment> {
    Some(match attachment {
        crate::thrift::product::MessageAttachment::Media(media) => MessageAttachment::Media {
            media: map_media_attachment(media),
        },
        crate::thrift::product::MessageAttachment::Post(post) => MessageAttachment::Post {
            post: map_post_attachment(post),
        },
        crate::thrift::product::MessageAttachment::Url(url) => MessageAttachment::Url {
            url: map_url_attachment(url),
        },
        crate::thrift::product::MessageAttachment::UnifiedCard(card) => {
            MessageAttachment::UnifiedCard {
                unified_card: map_unified_card_attachment(card),
            }
        }
        crate::thrift::product::MessageAttachment::Money(money) => MessageAttachment::Money {
            money: map_money_attachment(money),
        },
        crate::thrift::product::MessageAttachment::Jetfuel(_) => MessageAttachment::Money {
            money: MoneyAttachment {
                fallback_text: Some("Payment attachment".to_string()),
                payload: None,
            },
        },
        crate::thrift::product::MessageAttachment::PaymentReceipt(_)
        | crate::thrift::product::MessageAttachment::BotMessage(_) => return None,
    })
}

fn map_media_attachment(media: &crate::thrift::product::MediaAttachment) -> MediaAttachment {
    MediaAttachment {
        media_hash_key: media.media_hash_key.clone(),
        dimensions: media
            .dimensions
            .as_ref()
            .map(|dimensions| map_media_dimensions(dimensions)),
        media_type: media.type_.as_ref().map(|type_| map_media_type(type_)),
        duration_millis: media.duration_millis,
        filesize_bytes: media.filesize_bytes,
        filename: media.filename.clone(),
        attachment_id: media.attachment_id.clone(),
        legacy_media_url_https: media.legacy_media_url_https.clone(),
        legacy_media_preview_url: media.legacy_media_preview_url.clone(),
        plaintext_sha256: media.plaintext_sha256.as_deref().map(base64_encode),
    }
}

fn map_media_dimensions(dimensions: &crate::thrift::product::MediaDimensions) -> MediaDimensions {
    MediaDimensions {
        width: dimensions.width,
        height: dimensions.height,
    }
}

fn map_media_type(media_type: &crate::thrift::product::MediaType) -> MediaType {
    match i32::from(media_type) {
        1 => MediaType::Known(MediaTypeKnown::Image),
        2 => MediaType::Known(MediaTypeKnown::Gif),
        3 => MediaType::Known(MediaTypeKnown::Video),
        4 => MediaType::Known(MediaTypeKnown::Audio),
        5 => MediaType::Known(MediaTypeKnown::File),
        6 => MediaType::Known(MediaTypeKnown::Svg),
        other => MediaType::Unknown(other),
    }
}

fn map_post_attachment(post: &crate::thrift::product::PostAttachment) -> PostAttachment {
    PostAttachment {
        rest_id: post.rest_id.clone(),
        post_url: post.post_url.clone(),
        attachment_id: post.attachment_id.clone(),
    }
}

fn map_url_attachment(url: &crate::thrift::product::UrlAttachment) -> UrlAttachment {
    UrlAttachment {
        url: url.url.clone(),
        banner_image_media_hash_key: url
            .banner_image_media_hash_key
            .as_ref()
            .map(|image| map_url_attachment_image(image)),
        favicon_image_media_hash_key: url
            .favicon_image_media_hash_key
            .as_ref()
            .map(|image| map_url_attachment_image(image)),
        display_title: url.display_title.clone(),
        attachment_id: url.attachment_id.clone(),
    }
}

fn map_url_attachment_image(
    image: &crate::thrift::product::UrlAttachmentImage,
) -> UrlAttachmentImage {
    UrlAttachmentImage {
        media_hash_key: image.media_hash_key.clone(),
        filesize_bytes: image.filesize_bytes,
        filename: image.filename.clone(),
        dimensions: image
            .dimensions
            .as_ref()
            .map(|dimensions| map_media_dimensions(dimensions)),
    }
}

fn map_unified_card_attachment(
    card: &crate::thrift::product::UnifiedCardAttachment,
) -> UnifiedCardAttachment {
    UnifiedCardAttachment {
        url: card.url.clone(),
        attachment_id: card.attachment_id.clone(),
    }
}

fn map_money_attachment(money: &crate::thrift::product::MoneyAttachment) -> MoneyAttachment {
    MoneyAttachment {
        fallback_text: money.fallback_text.clone(),
        payload: money
            .payload
            .as_ref()
            .map(|bytes| STANDARD_NO_PAD.encode(bytes)),
    }
}

fn map_replying_to_preview(
    preview: &crate::thrift::product::ReplyingToPreview,
) -> ReplyingToPreview {
    ReplyingToPreview {
        sender_id: preview.sender_id.map(|id| id.to_string()),
        message_text: preview.message_text.clone(),
        entities: map_rich_text_entities(preview.entities.as_deref()),
        attachments: map_message_attachments(preview.attachments.as_deref()),
        sender_display_name: preview.sender_display_name.clone(),
        replying_to_message_sequence_id: preview.replying_to_message_sequence_id.clone(),
        replying_to_message_id: preview.replying_to_message_id.clone(),
        replying_to_attachment_id: preview.replying_to_attachment_id.clone(),
    }
}

fn map_forwarded_message(message: &crate::thrift::product::ForwardedMessage) -> ForwardedMessage {
    ForwardedMessage {
        message_text: message.message_text.clone(),
        entities: map_rich_text_entities(message.entities.as_deref()),
    }
}

fn map_sent_from(sent_from: &crate::thrift::product::SentFromSurface) -> SentFromSurface {
    match i32::from(sent_from) {
        1 => SentFromSurface::Known(SentFromSurfaceKnown::ConversationScreenComposer),
        2 => SentFromSurface::Known(SentFromSurfaceKnown::NotificationReply),
        3 => SentFromSurface::Known(SentFromSurfaceKnown::ShareSheet),
        4 => SentFromSurface::Known(SentFromSurfaceKnown::PaymentsSupportComposer),
        5 => SentFromSurface::Known(SentFromSurfaceKnown::MessageForwardSheet),
        other => SentFromSurface::Unknown(other),
    }
}

fn map_quick_reply(quick_reply: &crate::thrift::product::QuickReply) -> QuickReply {
    match quick_reply {
        crate::thrift::product::QuickReply::Request(request) => QuickReply::Request {
            request: map_quick_reply_request(request),
        },
        crate::thrift::product::QuickReply::Response(response) => QuickReply::Response {
            response: map_quick_reply_response(response),
        },
    }
}

fn map_quick_reply_request(
    request: &crate::thrift::product::QuickReplyRequest,
) -> QuickReplyRequest {
    match request {
        crate::thrift::product::QuickReplyRequest::Options(options) => QuickReplyRequest::Options {
            options: map_quick_reply_options_request(options),
        },
    }
}

fn map_quick_reply_response(
    response: &crate::thrift::product::QuickReplyResponse,
) -> QuickReplyResponse {
    match response {
        crate::thrift::product::QuickReplyResponse::Options(options) => {
            QuickReplyResponse::Options {
                options: map_quick_reply_options_response(options),
            }
        }
    }
}

fn map_quick_reply_options_request(
    options: &crate::thrift::product::QuickReplyOptionsRequest,
) -> QuickReplyOptionsRequest {
    QuickReplyOptionsRequest {
        id: options.id.clone(),
        options: options.options.as_ref().map(|items| {
            items
                .iter()
                .map(map_quick_reply_option)
                .collect::<Vec<QuickReplyOption>>()
        }),
    }
}

fn map_quick_reply_options_response(
    options: &crate::thrift::product::QuickReplyOptionsResponse,
) -> QuickReplyOptionsResponse {
    QuickReplyOptionsResponse {
        request_id: options.request_id.clone(),
        metadata: options.metadata.clone(),
        selected_option_id: options.selected_option_id.clone(),
    }
}

fn map_quick_reply_option(option: &crate::thrift::product::QuickReplyOption) -> QuickReplyOption {
    QuickReplyOption {
        id: option.id.clone(),
        label: option.label.clone(),
        metadata: option.metadata.clone(),
        description: option.description.clone(),
    }
}

fn map_ctas(
    ctas: Option<&[Box<crate::thrift::product::CallToAction>]>,
) -> Option<Vec<CallToAction>> {
    ctas.map(|items| {
        items
            .iter()
            .map(|cta| map_call_to_action(cta.as_ref()))
            .collect()
    })
}

fn map_call_to_action(cta: &crate::thrift::product::CallToAction) -> CallToAction {
    CallToAction {
        label: cta.label.clone(),
        url: cta.url.clone(),
    }
}

/// Convert generated FailureType to API FailureType.
pub(crate) fn convert_failure_type(ft: Option<&crate::thrift::event::FailureType>) -> FailureType {
    match ft {
        Some(t) => match t.0 {
            1 => FailureType::EmptyDetail,
            2 => FailureType::InternalError,
            3 => FailureType::ContentsTooLarge,
            4 => FailureType::TooManyMessages,
            5 => FailureType::InvalidSenderSignature,
            6 => FailureType::NonLatestKeyVersion,
            7 => FailureType::RecipientNotTrusted,
            8 => FailureType::RecipientKeyChanged,
            9 => FailureType::OnlyEncryptedMessagesAllowed,
            10 => FailureType::RequesterNotAdmin,
            11 => FailureType::FlaggedAsSpam,
            12 => FailureType::RateLimitUpsell,
            13 => FailureType::SignatureFailedToVerifyAgainstPublicKey,
            14 => FailureType::GenericError,
            15 => FailureType::SenderNotGroupMember,
            16 => FailureType::InvalidSignatureVersion,
            17 => FailureType::InvalidPinRequest,
            18 => FailureType::TooManyPins,
            _ => FailureType::Unknown,
        },
        None => FailureType::Unknown,
    }
}

/// Convert generated RateLimitTier to API RateLimitTier.
pub(crate) fn convert_rate_limit_tier(
    tier: Option<&crate::thrift::event::RateLimitTier>,
) -> Option<RateLimitTier> {
    tier.map(|t| match t.0 {
        1 => RateLimitTier::Free,
        2 => RateLimitTier::VerifiedPhone,
        3 => RateLimitTier::Premium,
        4 => RateLimitTier::PremiumPlus,
        5 => RateLimitTier::PremiumBusiness,
        _ => RateLimitTier::Unknown,
    })
}

/// Convert generated ConversationMetadataChange to API SettingsChange.
pub(crate) fn convert_settings_change(
    c: Option<&crate::thrift::event::ConversationMetadataChange>,
) -> SettingsChange {
    use crate::thrift::event::ConversationMetadataChange as GenCMC;
    match c {
        Some(GenCMC::MessageDurationChange(d)) => SettingsChange::MessageDuration {
            ttl_msec: d.ttl_msec.unwrap_or(0),
            apply_to_all: d.apply_to_all_messages.unwrap_or(false),
        },
        Some(GenCMC::MessageDurationRemove(_)) => SettingsChange::MessageDurationRemoved,
        Some(GenCMC::MuteConversation(_)) => SettingsChange::Muted,
        Some(GenCMC::UnmuteConversation(_)) => SettingsChange::Unmuted,
        Some(GenCMC::EnableScreenCaptureDetection(_)) => {
            SettingsChange::ScreenCaptureDetectionEnabled
        }
        Some(GenCMC::DisableScreenCaptureDetection(_)) => {
            SettingsChange::ScreenCaptureDetectionDisabled
        }
        Some(GenCMC::EnableScreenCaptureBlocking(_)) => {
            SettingsChange::ScreenCaptureBlockingEnabled
        }
        Some(GenCMC::DisableScreenCaptureBlocking(_)) => {
            SettingsChange::ScreenCaptureBlockingDisabled
        }
        Some(GenCMC::ArchiveConversation(_)) => SettingsChange::Archived,
        Some(GenCMC::UnarchiveConversation(_)) => SettingsChange::Unarchived,
        Some(GenCMC::EnableGrok(_) | GenCMC::DisableGrok(_)) => SettingsChange::Unknown,
        None => SettingsChange::Unknown,
    }
}

mod connected_app;
mod conversation;
mod conversation_key_store;
mod decrypt;
mod encrypt;
mod files;
mod group_actions;
mod key_cache;
mod media;
mod public_keys;
mod signing;

// Tests

#[cfg(test)]
mod test_support;

#[cfg(test)]
mod signature_version_tests;

#[cfg(test)]
mod action_version_tests;

#[cfg(test)]
mod message_key_tests;

#[cfg(test)]
mod media_tests;

#[cfg(test)]
mod send_tests;

#[cfg(test)]
mod send_version_tests;

#[cfg(test)]
mod compat_v05_tests;

#[cfg(test)]
mod file_with_key_tests;

#[cfg(test)]
mod sign_tests;

#[cfg(test)]
mod conversation_keys_tests;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod group_admin_and_list_content_tests {
    use super::*;
    use crate::thrift::event::{
        GroupAdminSettingsChange, GroupChange, GroupChangeEvent, MessageEvent, MessageEventDetail,
        MessageEventSignature,
    };

    #[test]
    fn test_group_admin_settings_change_payload_format() {
        let gc = GroupAdminSettingsChange {
            edit_group_info: Some(false),
            edit_message_ttl: Some(false),
            block_screen_capture: Some(false),
            add_member: Some(false),
            send_message: Some(true),
            start_call: Some(false),
        };
        let detail = MessageEventDetail::GroupChangeEvent(GroupChangeEvent {
            group_change: Some(GroupChange::GroupAdminSettingsChange(gc)),
            for_key_rotation: None,
        });
        let event = MessageEvent {
            message_id: Some("msg-1".into()),
            sender_id: Some("sender-1".into()),
            conversation_id: Some("g100".into()),
            message_event_signature: Some(MessageEventSignature {
                signature_version: Some("7".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let payload = build_event_signature_payload(&event, &detail, None)
            .expect("GroupAdminSettingsChange must build signed payload");
        assert_eq!(
            String::from_utf8(payload.to_vec()).unwrap(),
            "GroupChangeEvent.GroupAdminSettingsChange,msg-1,sender-1,g100,false,false,true,false,false,false"
        );
    }

    #[test]
    fn test_parse_message_content_string_list_returns_unknown() {
        // Thrift LIST<STRING> with 1 element "meta": [0x0b, count=1, len=4, b"meta"]
        let mut data = vec![0x0b, 0, 0, 0, 1, 0, 0, 0, 4];
        data.extend_from_slice(b"meta");
        let parsed = parse_message_content(&data).expect("LIST<STRING> should parse as Unknown");
        assert!(matches!(
            parsed.content,
            MessageContent::Unknown { type_id: None }
        ));

        // Truncated LIST<STRING> still returns Content parse error
        let truncated = vec![0x0b, 0, 0, 0, 1, 0, 0, 0, 10, b'a'];
        assert!(parse_message_content(&truncated).is_err());
    }
}
