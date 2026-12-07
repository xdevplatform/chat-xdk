//! Conversation key ingestion, verification, lookup hooks, and send-problem
//! recovery.
//!
//! Every `encoded_event` in a [`ConversationKeyRecord`] is treated as untrusted
//! input: parsed with the bounded Thrift decoder, matched against any outer
//! `conversation_id` / `key_version`, and decrypted with this instance's loaded
//! identity key. Key changes signed at v6+ are verified against an
//! identity-bound stored signing key before entering the cache as send-eligible
//! and advancing the monotonic high-water mark and signature-version floor.
//! Historical pre-v6 key changes are accepted by `add_conversation_keys` for
//! decryption only when they do not violate the conversation's verified
//! signature-version floor; sending and `recover_send` require v6+.

use super::decrypt::conversation_of;
use super::*;
use crate::params::RecoverSendParams;
#[cfg(feature = "bindings")]
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// How long a conversation-key lookup that did not bring the requested key is
/// remembered, in milliseconds.
pub const CONVERSATION_KEYS_RETRY_MS: u64 = 60_000;

/// A hook that fetches conversation keys: given a REST conversation id
/// (`A-B` for one-to-one, `g…` for groups) and a slice of requested key
/// versions (empty for the latest key), it returns the matching
/// [`ConversationKeyRecord`]s.
pub type ResolveConversationKeys =
    std::sync::Arc<dyn Fn(&str, &[String]) -> Vec<ConversationKeyRecord> + Send + Sync>;

/// Negative-lookup cooldown table: `(canonical_conversation_id, version_or_latest)`
/// → timestamp on the core's clock until which the lookup is not repeated.
pub(super) type ConversationKeyLookups = HashMap<(String, Option<String>), u64>;

/// Internal binding fetch plan for `recover_send`.
#[cfg(feature = "bindings")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendRecoveryFetchPlan {
    pub problem: SendProblem,
    pub conversation_id: String,
    pub fetch_conversation_keys: bool,
    pub fetch_public_keys: Vec<String>,
}

/// Deserialize conversation key records from a JSON array of
/// [`ConversationKeyRecord`] or `null`.
#[cfg(feature = "bindings")]
pub(crate) fn parse_conversation_key_records(
    json: &str,
) -> Result<Vec<ConversationKeyRecord>, SdkError> {
    let trimmed = json.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    let value: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|e| SdkError::InvalidInput(format!("Invalid conversation keys JSON: {e}")))?;
    parse_conversation_key_records_value(value)
}

/// [`parse_conversation_key_records`] over an already-parsed JSON value.
#[cfg(feature = "bindings")]
pub(crate) fn parse_conversation_key_records_value(
    value: serde_json::Value,
) -> Result<Vec<ConversationKeyRecord>, SdkError> {
    match value {
        serde_json::Value::Null => Ok(Vec::new()),
        serde_json::Value::Array(items) => {
            let mut records = Vec::with_capacity(items.len());
            for item in items {
                let rec: ConversationKeyRecord = serde_json::from_value(item).map_err(|e| {
                    SdkError::InvalidInput(format!("Invalid conversation key record: {e}"))
                })?;
                records.push(rec);
            }
            Ok(records)
        }
        _ => Err(SdkError::InvalidInput(
            "Invalid conversation keys input: expected an array of records".into(),
        )),
    }
}

fn is_numeric_user_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())
}

fn is_one_to_one_conversation(canonical_conv_id: &str) -> bool {
    matches!(
        canonical_conv_id.split_once(':'),
        Some((a, b)) if is_numeric_user_id(a) && is_numeric_user_id(b)
    )
}

struct VerifiedConversationKey {
    canonical_conv_id: String,
    version: String,
    version_num: u64,
    key: XChatConversationKey,
    sequence_id: Option<i64>,
    created_at_msec: Option<i64>,
    signature_version: i32,
    send_eligible: bool,
}

/// Format a canonical conversation id (`A:B` or `g…`) for REST paths such as
/// `GET /2/chat/conversations/:id/keys` (`A-B` or `g…`).
pub(crate) fn rest_conversation_id(id: &str) -> String {
    match id.split_once(':') {
        Some((a, b)) if is_numeric_user_id(a) && is_numeric_user_id(b) => format!("{a}-{b}"),
        _ => id.to_string(),
    }
}

impl ChatCore {
    /// Set the hook that fetches conversation keys, or remove it with `None`.
    ///
    /// Setting a hook turns the key cache on ([`Self::set_cache_keys`]). The
    /// hook receives the REST conversation id (`A-B` for one-to-one, `g…` for
    /// groups) — ready to interpolate directly into
    /// `GET /2/chat/conversations/:id/keys` — and any specific key versions
    /// needed (empty for the latest key). Signing and the key cache stay on the
    /// canonical colon form (`A:B`).
    pub fn set_resolve_conversation_keys(&self, hook: Option<ResolveConversationKeys>) {
        let set = hook.is_some();
        *self
            .resolve_conversation_keys
            .write()
            .unwrap_or_else(|e| e.into_inner()) = hook;
        if set {
            self.set_cache_keys(true);
        }
    }

    pub(super) fn conversation_keys_hook(&self) -> Option<ResolveConversationKeys> {
        self.resolve_conversation_keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Resolve a caller-supplied conversation id (`A-B`, `A:B`, bare recipient
    /// id, or `g…`) to its canonical form (`A:B` or `g…`).
    pub(super) fn canonicalize_conversation_id_for_lookup(
        &self,
        conversation_id: &str,
        sender_id: Option<&str>,
    ) -> String {
        let trimmed = conversation_id.trim();
        let sender = if self.client_app_id().is_some() {
            // In connected-app mode, the session identity is the app owner,
            // never a participant to pair with a bare recipient id.
            sender_id.filter(|v| !v.is_empty()).map(str::to_string)
        } else {
            self.resolve_sender_id(sender_id).ok()
        };
        if let Some(sender) = sender {
            crate::pipeline::canonical_conversation_id(trimmed, &sender).into_owned()
        } else {
            canonical_event_conversation_id(trimmed).into_owned()
        }
    }

    /// Verify, decrypt, and store conversation key records.
    ///
    /// An empty slice is a no-op (`Ok(())`). Otherwise every record's
    /// `encoded_event` is parsed with the bounded Thrift decoder, checked
    /// against any outer `conversation_id` / `key_version`, and decrypted with
    /// this identity's private key. Key changes signed at v6+ are verified
    /// against a stored identity-bound signing key (fetching missing signer
    /// public keys through `resolve_public_keys` when set) and cached as
    /// send-eligible. Historical pre-v6 key changes are accepted for decryption
    /// only unless they downgrade a conversation's verified signature-version
    /// floor. If any record fails validation, decryption, or signature checks,
    /// an error is returned and no record from the call is cached.
    pub fn add_conversation_keys(&self, records: &[ConversationKeyRecord]) -> Result<(), SdkError> {
        if records.is_empty() {
            return Ok(());
        }
        if let Some(resolve_pk) = self.public_keys_hook() {
            let missing_signers = self.missing_public_keys_for_conversation_key_records(records);
            if !missing_signers.is_empty() {
                self.add_public_keys(&resolve_pk(&missing_signers));
            }
        }
        let verified = self.verify_conversation_key_records(records, true)?;
        self.set_cache_keys(true);
        for rec in verified {
            self.record_encryption_start_event(
                &rec.canonical_conv_id,
                rec.sequence_id,
                rec.created_at_msec,
                Some(&rec.version),
            );
            if rec.send_eligible {
                self.record_verified_key(&rec.canonical_conv_id, &rec.version, &rec.key);
                self.record_verified_ckce_floor(
                    &rec.canonical_conv_id,
                    rec.sequence_id,
                    rec.signature_version,
                );
                self.clear_conversation_key_lookup(&rec.canonical_conv_id, Some(&rec.version));
                self.clear_conversation_key_lookup(&rec.canonical_conv_id, None);
            } else {
                self.cache_decrypt_only_key(&rec.canonical_conv_id, &rec.version, &rec.key);
                self.clear_conversation_key_lookup(&rec.canonical_conv_id, Some(&rec.version));
            }
        }
        Ok(())
    }

    /// Return the sender user ids whose public keys are not yet in the store
    /// for the key-change events carried in `records`.
    pub(crate) fn missing_public_keys_for_conversation_key_records(
        &self,
        records: &[ConversationKeyRecord],
    ) -> Vec<String> {
        let signing_keys = self.checked_signing_keys(&[]);
        let mut missing = Vec::new();
        for record in records {
            if record.encoded_event.trim().is_empty() {
                continue;
            }
            let Ok(parsed) = Self::parse_event_b64(&record.encoded_event) else {
                continue;
            };
            let Some(MessageEventDetail::ConversationKeyChangeEvent(_)) = parsed.detail.as_ref()
            else {
                continue;
            };
            // Pre-v6 group key changes cannot be verified by recipients because
            // the backend trims participant entries per reader.
            if let Some(sig_ver) = signature_version(&parsed)
                .filter(|&v| v < crate::signatures::CKEY_PLAINTEXT_SIGNATURE_VERSION)
            {
                let is_dm = parsed
                    .conversation_id
                    .as_deref()
                    .map(canonical_event_conversation_id)
                    .is_some_and(|c| is_one_to_one_conversation(c.as_ref()));
                if !is_dm || sig_ver < crate::signatures::MIN_SIGNATURE_VERSION {
                    continue;
                }
            }
            let Some(sender) = parsed.sender_id.as_deref().filter(|s| !s.is_empty()) else {
                continue;
            };
            if let Some(ver) = signature_key_version(&parsed).filter(|v| !v.is_empty()) {
                let has_key = signing_keys
                    .verified
                    .iter()
                    .any(|k| k.user_id == sender && k.public_key_version == ver);
                let rejected = signing_keys
                    .rejected
                    .values()
                    .any(|r| r.user_id == sender && r.public_key_version == ver);
                if !has_key && !rejected {
                    missing.push(MissingSigningKey::new(sender, ver));
                }
            }
        }
        self.missing_public_keys_among(&missing)
    }

    /// Validate, decrypt, and verify every record in `records` without
    /// mutating the key cache, high-water marks, or signature-version floor.
    fn verify_conversation_key_records(
        &self,
        records: &[ConversationKeyRecord],
        allow_historical_pre_v6: bool,
    ) -> Result<Vec<VerifiedConversationKey>, SdkError> {
        let signing_keys = self.checked_signing_keys(&[]);
        let mut verified = Vec::with_capacity(records.len());

        for (index, record) in records.iter().enumerate() {
            if record.encoded_event.trim().is_empty() {
                return Err(SdkError::InvalidInput(format!(
                    "Conversation key record {index}: encoded_event is empty"
                )));
            }

            let parsed = Self::parse_event_b64(&record.encoded_event).map_err(|e| {
                SdkError::Parse(format!(
                    "Conversation key record {index}: failed to parse encoded_event: {e}"
                ))
            })?;

            let Some(detail) = parsed.detail.as_ref() else {
                return Err(SdkError::InvalidInput(format!(
                    "Conversation key record {index}: encoded_event is missing event detail"
                )));
            };
            let MessageEventDetail::ConversationKeyChangeEvent(kc) = detail else {
                return Err(SdkError::InvalidInput(format!(
                    "Conversation key record {index}: encoded_event is not a ConversationKeyChangeEvent"
                )));
            };

            let raw_event_conv_id = parsed
                .conversation_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    SdkError::InvalidInput(format!(
                        "Conversation key record {index}: ConversationKeyChangeEvent is missing conversation_id"
                    ))
                })?;
            let canonical_conv_id = canonical_event_conversation_id(raw_event_conv_id).into_owned();

            let event_version = kc
                .conversation_key_version
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    SdkError::InvalidInput(format!(
                        "Conversation key record {index}: ConversationKeyChangeEvent is missing conversation_key_version"
                    ))
                })?;
            let ver_num = event_version.parse::<u64>().map_err(|_| {
                SdkError::InvalidInput(format!(
                    "Conversation key record {index}: invalid conversation_key_version '{event_version}'"
                ))
            })?;
            if ver_num.to_string() != event_version {
                return Err(SdkError::InvalidInput(format!(
                    "Conversation key record {index}: non-canonical conversation_key_version '{event_version}'"
                )));
            }

            if !record.key_version.is_empty() && record.key_version != event_version {
                return Err(SdkError::InvalidInput(format!(
                    "Conversation key record {index}: key_version '{}' does not match encoded_event key_version '{event_version}'",
                    record.key_version
                )));
            }

            if !record.conversation_id.is_empty() {
                let record_canonical =
                    canonical_event_conversation_id(&record.conversation_id).into_owned();
                if record_canonical != canonical_conv_id {
                    return Err(SdkError::InvalidInput(format!(
                        "Conversation key record {index}: conversation_id '{}' does not match encoded_event conversation_id '{raw_event_conv_id}'",
                        record.conversation_id
                    )));
                }
            }

            let Some(ckey) = self.decrypt_key_change_ckey(kc) else {
                let reason = self.undecryptable_reason(kc);
                return Err(SdkError::InvalidState(format!(
                    "Conversation key record {index}: could not decrypt conversation key version '{event_version}' ({reason:?})"
                )));
            };

            let seq = parsed
                .sequence_id
                .as_deref()
                .and_then(|s| s.parse::<i64>().ok());
            let created_at_msec = parsed
                .created_at_msec
                .as_deref()
                .and_then(|s| s.parse::<i64>().ok());

            let Some(sig_version) = signature_version(&parsed).filter(|&v| v >= 1) else {
                return Err(SdkError::Crypto(CryptoError::VerificationFailed(format!(
                    "Conversation key record {index}: missing or invalid signature_version"
                ))));
            };

            if sig_version >= crate::signatures::CKEY_PLAINTEXT_SIGNATURE_VERSION {
                let ckey_b64 = zeroize::Zeroizing::new(STANDARD_NO_PAD.encode(ckey.encoded()));
                match self.check_sender_signature(&parsed, detail, &signing_keys, Some(&ckey_b64)) {
                    SignatureCheck::Verified => {
                        verified.push((
                            index,
                            VerifiedConversationKey {
                                canonical_conv_id,
                                version: event_version.to_string(),
                                version_num: ver_num,
                                key: ckey,
                                sequence_id: seq,
                                created_at_msec,
                                signature_version: sig_version,
                                send_eligible: true,
                            },
                        ));
                    }
                    SignatureCheck::MissingSigningKey => {
                        let sender_id = parsed.sender_id.as_deref().unwrap_or("");
                        let key_version = signature_key_version(&parsed).unwrap_or("");
                        return Err(SdkError::Crypto(CryptoError::VerificationFailed(format!(
                            "Conversation key record {index}: no signing key for sender '{sender_id}' at public_key_version '{key_version}'"
                        ))));
                    }
                    SignatureCheck::RejectedSigningKey => {
                        let sender_id = parsed.sender_id.as_deref().unwrap_or("");
                        let key_version = signature_key_version(&parsed).unwrap_or("");
                        return Err(SdkError::Crypto(CryptoError::VerificationFailed(format!(
                            "Conversation key record {index}: signing key for sender '{sender_id}' at public_key_version '{key_version}' was rejected (invalid identity binding)"
                        ))));
                    }
                    SignatureCheck::Mismatch(err) => {
                        return Err(SdkError::Crypto(CryptoError::VerificationFailed(format!(
                            "Conversation key record {index}: invalid signature: {err}"
                        ))));
                    }
                    SignatureCheck::Unsigned
                    | SignatureCheck::UnacceptedVersion(_)
                    | SignatureCheck::NoConversationKey
                    | SignatureCheck::NoPayload => {
                        return Err(SdkError::Crypto(CryptoError::VerificationFailed(format!(
                            "Conversation key record {index}: key change is unverifiable"
                        ))));
                    }
                }
            } else {
                if !allow_historical_pre_v6 {
                    return Err(SdkError::Crypto(CryptoError::VerificationFailed(format!(
                        "Conversation key record {index}: signature version {sig_version} is below minimum required version {}",
                        crate::signatures::CKEY_PLAINTEXT_SIGNATURE_VERSION
                    ))));
                }
                // Pre-v6 1:1 key changes carry the participant-key list signed by
                // the sender; verify when the signature version is supported and
                // reject invalid or untrusted signatures. Group pre-v6 key changes
                // cannot be verified because participant entries are trimmed per
                // reader, so they are kept for decryption only.
                if is_one_to_one_conversation(&canonical_conv_id)
                    && sig_version >= crate::signatures::MIN_SIGNATURE_VERSION
                {
                    match self.check_sender_signature(&parsed, detail, &signing_keys, None) {
                        SignatureCheck::Verified | SignatureCheck::MissingSigningKey => {}
                        SignatureCheck::RejectedSigningKey => {
                            let sender_id = parsed.sender_id.as_deref().unwrap_or("");
                            let key_version = signature_key_version(&parsed).unwrap_or("");
                            return Err(SdkError::Crypto(CryptoError::VerificationFailed(format!(
                                "Conversation key record {index}: signing key for sender '{sender_id}' at public_key_version '{key_version}' was rejected (invalid identity binding)"
                            ))));
                        }
                        SignatureCheck::Mismatch(err) => {
                            return Err(SdkError::Crypto(CryptoError::VerificationFailed(
                                format!(
                                    "Conversation key record {index}: invalid signature: {err}"
                                ),
                            )));
                        }
                        SignatureCheck::Unsigned
                        | SignatureCheck::UnacceptedVersion(_)
                        | SignatureCheck::NoConversationKey
                        | SignatureCheck::NoPayload => {
                            return Err(SdkError::Crypto(CryptoError::VerificationFailed(
                                format!(
                                    "Conversation key record {index}: key change is unverifiable"
                                ),
                            )));
                        }
                    }
                }
                verified.push((
                    index,
                    VerifiedConversationKey {
                        canonical_conv_id,
                        version: event_version.to_string(),
                        version_num: ver_num,
                        key: ckey,
                        sequence_id: seq,
                        created_at_msec,
                        signature_version: sig_version,
                        send_eligible: false,
                    },
                ));
            }
        }

        // Enforce the per-conversation signature-version floor across stored
        // verified v6+ state and verified v6+ records in this batch so batch
        // ordering cannot bypass downgrade protection.
        let mut effective_floors = self
            .ckce_verified_floor
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut effective_high_water = self
            .conversation_key_high_water
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        for (_, rec) in &verified {
            if rec.send_eligible {
                let hw = effective_high_water
                    .entry(rec.canonical_conv_id.clone())
                    .or_insert(0);
                *hw = (*hw).max(rec.version_num);
                if let Some(seq) = rec.sequence_id {
                    effective_floors
                        .entry(rec.canonical_conv_id.clone())
                        .or_default()
                        .entry(rec.signature_version)
                        .and_modify(|earliest| *earliest = (*earliest).min(seq))
                        .or_insert(seq);
                }
            }
        }

        for (index, rec) in &verified {
            let conv_floors = effective_floors.get(&rec.canonical_conv_id);
            let higher_versions = (
                std::ops::Bound::Excluded(rec.signature_version),
                std::ops::Bound::Unbounded,
            );
            if let Some(seq) = rec.sequence_id {
                if let Some((&floor_sig_ver, &floor_seq)) = conv_floors.and_then(|floors| {
                    floors
                        .range(higher_versions)
                        .find(|&(_, &earliest_seq)| seq > earliest_seq)
                }) {
                    return Err(SdkError::Crypto(CryptoError::VerificationFailed(format!(
                        "Conversation key record {index}: signature version {} at sequence {seq} downgrades verified floor {floor_sig_ver} at sequence {floor_seq}",
                        rec.signature_version
                    ))));
                }
            } else if !rec.send_eligible {
                if let Some((&floor_sig_ver, &floor_seq)) =
                    conv_floors.and_then(|floors| floors.range(higher_versions).next())
                {
                    return Err(SdkError::Crypto(CryptoError::VerificationFailed(format!(
                        "Conversation key record {index}: pre-v6 key change without sequence_id cannot bypass verified floor {floor_sig_ver} at sequence {floor_seq}"
                    ))));
                }
                if effective_high_water
                    .get(&rec.canonical_conv_id)
                    .is_some_and(|&hw| rec.version_num > hw)
                {
                    return Err(SdkError::Crypto(CryptoError::VerificationFailed(format!(
                        "Conversation key record {index}: pre-v6 key version '{}' is newer than verified conversation key",
                        rec.version
                    ))));
                }
            }
        }

        Ok(verified.into_iter().map(|(_, rec)| rec).collect())
    }

    /// Conversation keys that `events` need which are neither in the batch nor
    /// in the key cache, grouped by canonical conversation id and filtered by
    /// the negative-lookup cooldown.
    pub(crate) fn missing_conversation_keys_in_events(
        &self,
        events: &[&str],
    ) -> BTreeMap<String, Vec<String>> {
        let mut by_conv: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let now = crate::clock::now_ms();

        // Collect versions already carried by KeyChange events in this batch so
        // we don't ask the hook for keys the batch already contains.
        let mut in_batch: HashMap<String, Vec<String>> = HashMap::new();
        for event_b64 in events {
            let Ok(parsed) = Self::parse_event_b64(event_b64) else {
                continue;
            };
            if let (Some(conv), Some(MessageEventDetail::ConversationKeyChangeEvent(kc))) =
                (conversation_of(&parsed), parsed.detail.as_ref())
            {
                if let Some(ver) = kc
                    .conversation_key_version
                    .as_deref()
                    .filter(|v| !v.is_empty())
                {
                    in_batch
                        .entry(conv.into_owned())
                        .or_default()
                        .push(ver.to_string());
                }
            }
        }

        let mut lookups = self
            .conversation_key_lookups
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        for event_b64 in events {
            let Ok(parsed) = Self::parse_event_b64(event_b64) else {
                continue;
            };
            let Some(conversation) = conversation_of(&parsed) else {
                continue;
            };
            let Some(version) = Self::event_needed_key_version(&parsed) else {
                continue;
            };
            let canonical = conversation.as_ref();
            if in_batch
                .get(canonical)
                .is_some_and(|vers| vers.iter().any(|v| v == version))
            {
                continue;
            }
            if self.cached_key_for(canonical, version).is_some() {
                continue;
            }
            let key = (canonical.to_string(), Some(version.to_string()));
            if lookups.get(&key).is_some_and(|&until| until > now) {
                continue;
            }
            lookups.insert(key, now.saturating_add(CONVERSATION_KEYS_RETRY_MS));
            let rest_id = rest_conversation_id(canonical);
            let versions = by_conv.entry(rest_id).or_default();
            if !versions.iter().any(|v| v == version) {
                versions.push(version.to_string());
            }
        }
        by_conv
    }

    fn event_needed_key_version(parsed: &MessageEvent) -> Option<&str> {
        match parsed.detail.as_ref() {
            Some(MessageEventDetail::MessageCreateEvent(mce)) if mce.contents.is_some() => mce
                .conversation_key_version
                .as_deref()
                .filter(|v| !v.is_empty()),
            Some(MessageEventDetail::GroupChangeEvent(gce)) => {
                use crate::thrift::event::GroupChange as GenGC;
                match gce.group_change.as_ref() {
                    Some(GenGC::GroupCreate(c))
                        if c.title.as_deref().is_some_and(|t| !t.is_empty()) =>
                    {
                        c.conversation_key_version
                            .as_deref()
                            .filter(|v| !v.is_empty())
                    }
                    Some(GenGC::GroupTitleChange(c))
                        if c.custom_title.as_deref().is_some_and(|t| !t.is_empty()) =>
                    {
                        c.conversation_key_version
                            .as_deref()
                            .filter(|v| !v.is_empty())
                    }
                    Some(GenGC::GroupDescriptionChange(c))
                        if c.custom_description
                            .as_deref()
                            .is_some_and(|t| !t.is_empty()) =>
                    {
                        c.conversation_key_version
                            .as_deref()
                            .filter(|v| !v.is_empty())
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    pub(super) fn conversation_key_lookup_allowed(
        &self,
        canonical_conv_id: &str,
        version: Option<&str>,
    ) -> bool {
        let now = crate::clock::now_ms();
        let lookups = self
            .conversation_key_lookups
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let key = (canonical_conv_id.to_string(), version.map(str::to_string));
        lookups.get(&key).is_none_or(|&until| until <= now)
    }

    pub(super) fn record_conversation_key_lookup(
        &self,
        canonical_conv_id: &str,
        version: Option<&str>,
    ) {
        let now = crate::clock::now_ms();
        let mut lookups = self
            .conversation_key_lookups
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        lookups.insert(
            (canonical_conv_id.to_string(), version.map(str::to_string)),
            now.saturating_add(CONVERSATION_KEYS_RETRY_MS),
        );
    }

    pub(super) fn clear_conversation_key_lookup(
        &self,
        canonical_conv_id: &str,
        version: Option<&str>,
    ) {
        let mut lookups = self
            .conversation_key_lookups
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        lookups.remove(&(canonical_conv_id.to_string(), version.map(str::to_string)));
    }

    /// Return the newest cached conversation key for `canonical`, or fetch it
    /// through the `resolve_conversation_keys` hook on a cold cache (respecting
    /// the negative-lookup cooldown).
    pub(super) fn resolve_or_fetch_newest_key(
        &self,
        canonical: &str,
    ) -> Option<CachedConversationKey> {
        if let Some(cached) = self.newest_cached_key(canonical) {
            return Some(cached);
        }
        let resolve = self.conversation_keys_hook()?;
        if !self.conversation_key_lookup_allowed(canonical, None) {
            return None;
        }
        self.record_conversation_key_lookup(canonical, None);
        let rest_id = rest_conversation_id(canonical);
        let records = resolve(&rest_id, &[]);
        if !records.is_empty() {
            let _ = self.add_conversation_keys(&records);
        }
        self.newest_cached_key(canonical)
    }

    /// Internal helper for bindings: if `conversation_id` has no cached key and
    /// is not on cooldown, record the lookup and return the REST conversation
    /// id (`A-B` or `g…`) to pass to the binding's `resolve_conversation_keys`
    /// hook.
    pub(crate) fn needs_conversation_key(
        &self,
        conversation_id: &str,
        sender_id: Option<&str>,
    ) -> Option<String> {
        if self.client_app_id().is_some() {
            // Connected-app mode only supports non-self 1:1 conversations;
            // skip lookup recording and fetches for groups, self-DMs, or bare ids.
            let (a, b) = super::public_keys::resolve_one_to_one_pair(
                conversation_id.trim(),
                sender_id.filter(|v| !v.is_empty()),
            )?;
            if a == b {
                return None;
            }
        }
        let canonical = self.canonicalize_conversation_id_for_lookup(conversation_id, sender_id);
        if canonical.is_empty() || self.newest_cached_key(&canonical).is_some() {
            return None;
        }
        if !self.conversation_key_lookup_allowed(&canonical, None) {
            return None;
        }
        self.record_conversation_key_lookup(&canonical, None);
        Some(rest_conversation_id(&canonical))
    }

    /// Internal helper for bindings: like [`Self::needs_conversation_key`]
    /// for an outgoing file or event-targeted send (`event_b64` / `target_event`).
    #[cfg(feature = "bindings")]
    pub(crate) fn needs_conversation_key_for_event(&self, event_b64: &str) -> Option<String> {
        let parsed = Self::parse_event_b64(event_b64).ok()?;
        let MessageEventDetail::MessageCreateEvent(_) = parsed.detail.as_ref()? else {
            return None;
        };
        self.needs_conversation_key(
            parsed.conversation_id.as_deref().unwrap_or_default(),
            parsed.sender_id.as_deref(),
        )
    }

    fn recovery_participants(
        &self,
        canonical_conv_id: &str,
        sender_id: &str,
        params: &RecoverSendParams,
    ) -> Result<Vec<String>, SdkError> {
        let mut participants: Vec<String> = if let Some(ids) = params.member_ids.as_ref() {
            ids.clone()
        } else if let Some((a, b)) = canonical_conv_id.split_once(':') {
            if is_numeric_user_id(a) && is_numeric_user_id(b) {
                vec![a.to_string(), b.to_string()]
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        if participants.is_empty() {
            return Err(SdkError::InvalidInput(format!(
                "member_ids is required to recover from recipient_key_changed in group conversation '{canonical_conv_id}'"
            )));
        }
        if !participants.iter().any(|id| id == sender_id) {
            participants.push(sender_id.to_string());
        }
        let mut dedup = Vec::with_capacity(participants.len());
        for id in participants {
            if !dedup.contains(&id) {
                dedup.push(id);
            }
        }
        Ok(dedup)
    }

    /// Internal helper for bindings: compute what the binding's hooks need to
    /// fetch for `recover_send`, clearing negative-lookup cooldowns for those
    /// keys.
    #[cfg(feature = "bindings")]
    pub(crate) fn send_recovery_fetch_plan(
        &self,
        params: &RecoverSendParams,
    ) -> Result<SendRecoveryFetchPlan, SdkError> {
        let trimmed = params.conversation_id.trim();
        if trimmed.is_empty() {
            return Err(SdkError::InvalidInput(
                "conversation_id cannot be empty".into(),
            ));
        }

        match params.problem {
            SendProblem::ConversationKeyOutOfDate => {
                if self.client_app_id().is_some() {
                    let Some((a, b)) = super::public_keys::resolve_one_to_one_pair(
                        trimmed,
                        params.sender_id.as_deref().filter(|v| !v.is_empty()),
                    ) else {
                        return Err(SdkError::InvalidInput(format!(
                            "recover_send in connected-app mode requires a non-self 1:1 conversation id ('userA:userB' or 'userA-userB'), got '{trimmed}'"
                        )));
                    };
                    if a == b {
                        return Err(SdkError::InvalidInput(format!(
                            "recover_send in connected-app mode does not support self-DM conversation '{trimmed}'"
                        )));
                    }
                }
                let canonical = self
                    .canonicalize_conversation_id_for_lookup(trimmed, params.sender_id.as_deref());
                self.clear_conversation_key_lookup(&canonical, None);
                Ok(SendRecoveryFetchPlan {
                    problem: params.problem,
                    conversation_id: rest_conversation_id(&canonical),
                    fetch_conversation_keys: params.conversation_keys.is_none(),
                    fetch_public_keys: Vec::new(),
                })
            }
            SendProblem::RecipientKeyChanged => {
                let (canonical, participants) = if self.client_app_id().is_some() {
                    self.connected_app_recovery_one_to_one(trimmed, params)?
                } else {
                    let sender_id = self.resolve_sender_id(params.sender_id.as_deref())?;
                    let canonical =
                        crate::pipeline::canonical_conversation_id(trimmed, &sender_id)
                            .into_owned();
                    let participants =
                        self.recovery_participants(&canonical, &sender_id, params)?;
                    (canonical, participants)
                };
                let fetch_public_keys = if params.public_keys.is_none() {
                    self.clear_public_key_lookups(&participants);
                    participants
                } else {
                    Vec::new()
                };
                Ok(SendRecoveryFetchPlan {
                    problem: params.problem,
                    conversation_id: rest_conversation_id(&canonical),
                    fetch_conversation_keys: false,
                    fetch_public_keys,
                })
            }
        }
    }

    fn connected_app_recovery_one_to_one(
        &self,
        trimmed: &str,
        params: &RecoverSendParams,
    ) -> Result<(String, Vec<String>), SdkError> {
        let owner_id = self
            .owner_user_id
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| {
                SdkError::InvalidState(
                    "app owner user_id is not set: call set_identity() first".into(),
                )
            })?;
        let explicit_sender = params.sender_id.as_deref().filter(|v| !v.is_empty());
        if let Some(sender) = explicit_sender {
            crate::pipeline::validate_user_id("sender_id", sender)?;
            if sender == owner_id {
                return Err(SdkError::InvalidInput(format!(
                    "sender_id '{sender}' cannot be the app owner '{owner_id}' in connected-app \
                     mode"
                )));
            }
        }
        let Some((p1, p2)) = super::public_keys::resolve_one_to_one_pair(trimmed, explicit_sender)
        else {
            return Err(SdkError::InvalidInput(format!(
                "recover_send in connected-app mode requires a non-self 1:1 conversation id \
                 ('userA:userB' or 'userA-userB'), got '{trimmed}'"
            )));
        };
        if p1 == p2 {
            return Err(SdkError::InvalidInput(format!(
                "recover_send in connected-app mode does not support self-DM conversation \
                 '{trimmed}'"
            )));
        }
        if let Some(sender) = explicit_sender {
            if sender != p1 && sender != p2 {
                return Err(SdkError::InvalidInput(format!(
                    "sender_id '{sender}' is not a participant of 1:1 conversation '{p1}:{p2}'"
                )));
            }
        }
        if let Some(ids) = params.member_ids.as_ref().filter(|ids| !ids.is_empty()) {
            let mut distinct: Vec<&str> = Vec::new();
            for id in ids {
                if !id.is_empty() && !distinct.contains(&id.as_str()) {
                    distinct.push(id.as_str());
                }
            }
            if distinct.len() != 2
                || !distinct.contains(&p1.as_str())
                || !distinct.contains(&p2.as_str())
            {
                return Err(SdkError::InvalidInput(format!(
                    "member_ids must match the two participants of 1:1 conversation '{p1}:{p2}' \
                     in connected-app mode"
                )));
            }
        }
        Ok((format!("{p1}:{p2}"), vec![p1, p2]))
    }

    /// Recover from a send problem ([`SendProblem::ConversationKeyOutOfDate`]
    /// or [`SendProblem::RecipientKeyChanged`]).
    pub fn recover_send(&self, params: &RecoverSendParams) -> Result<SendRecovery, SdkError> {
        self.recover_send_with_version(params, &now_millis())
    }

    /// Like [`Self::recover_send`] with a caller-supplied conversation key
    /// version for [`SendProblem::RecipientKeyChanged`] (deterministic /
    /// WebAssembly-safe).
    pub fn recover_send_with_version(
        &self,
        params: &RecoverSendParams,
        conversation_key_version: &str,
    ) -> Result<SendRecovery, SdkError> {
        let trimmed = params.conversation_id.trim();
        if trimmed.is_empty() {
            return Err(SdkError::InvalidInput(
                "conversation_id cannot be empty".into(),
            ));
        }

        match params.problem {
            SendProblem::ConversationKeyOutOfDate => {
                if self.client_app_id().is_some() {
                    let Some((a, b)) = super::public_keys::resolve_one_to_one_pair(
                        trimmed,
                        params.sender_id.as_deref().filter(|v| !v.is_empty()),
                    ) else {
                        return Err(SdkError::InvalidInput(format!(
                            "recover_send in connected-app mode requires a non-self 1:1 conversation id ('userA:userB' or 'userA-userB'), got '{trimmed}'"
                        )));
                    };
                    if a == b {
                        return Err(SdkError::InvalidInput(format!(
                            "recover_send in connected-app mode does not support self-DM conversation '{trimmed}'"
                        )));
                    }
                }
                let canonical = self
                    .canonicalize_conversation_id_for_lookup(trimmed, params.sender_id.as_deref());
                self.clear_conversation_key_lookup(&canonical, None);

                let records = match params.conversation_keys.as_ref() {
                    Some(records) => records.clone(),
                    None => {
                        let resolve = self.conversation_keys_hook().ok_or_else(|| {
                            SdkError::InvalidState(
                                "no conversation_keys provided and no resolve_conversation_keys hook is set"
                                    .into(),
                            )
                        })?;
                        self.record_conversation_key_lookup(&canonical, None);
                        let rest_id = rest_conversation_id(&canonical);
                        resolve(&rest_id, &[])
                    }
                };

                if records.is_empty() {
                    return Err(SdkError::InvalidState(format!(
                        "no conversation keys available for conversation '{canonical}'"
                    )));
                }

                if let Some(resolve_pk) = self.public_keys_hook() {
                    let missing_signers =
                        self.missing_public_keys_for_conversation_key_records(&records);
                    if !missing_signers.is_empty() {
                        self.add_public_keys(&resolve_pk(&missing_signers));
                    }
                }
                let verified = self.verify_conversation_key_records(&records, false)?;

                let matching_ver = verified
                    .iter()
                    .filter(|rec| {
                        rec.canonical_conv_id == canonical
                            || (is_numeric_user_id(&canonical)
                                && rec
                                    .canonical_conv_id
                                    .split(':')
                                    .any(|part| part == canonical))
                    })
                    .map(|rec| (rec.canonical_conv_id.clone(), rec.version_num))
                    .max_by_key(|(_, ver)| *ver);

                let Some((target_conv, max_supplied_ver)) = matching_ver else {
                    return Err(SdkError::InvalidState(format!(
                        "no verified conversation key matched conversation '{canonical}'"
                    )));
                };

                let prev_high_water = self
                    .conversation_key_high_water
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&target_conv)
                    .copied();
                let prev_cached = self.newest_cached_key(&target_conv).map(|c| c.version);
                let prev_ver = prev_high_water.into_iter().chain(prev_cached).max();

                // Reject stale/downgrade replays before enabling or mutating the
                // cache when we already held a key at or above what was returned.
                if let Some(prev) = prev_ver {
                    if max_supplied_ver <= prev {
                        return Err(SdkError::InvalidState(format!(
                            "conversation key for '{target_conv}' is still out of date (latest verified version {max_supplied_ver} is not newer than {prev})"
                        )));
                    }
                }

                self.set_cache_keys(true);
                for rec in verified {
                    self.record_encryption_start_event(
                        &rec.canonical_conv_id,
                        rec.sequence_id,
                        rec.created_at_msec,
                        Some(&rec.version),
                    );
                    self.record_verified_key(&rec.canonical_conv_id, &rec.version, &rec.key);
                    self.record_verified_ckce_floor(
                        &rec.canonical_conv_id,
                        rec.sequence_id,
                        rec.signature_version,
                    );
                    self.clear_conversation_key_lookup(&rec.canonical_conv_id, Some(&rec.version));
                    self.clear_conversation_key_lookup(&rec.canonical_conv_id, None);
                }

                let active_version = self
                    .newest_cached_key(&target_conv)
                    .map(|c| c.version.to_string())
                    .unwrap_or_else(|| max_supplied_ver.to_string());

                Ok(SendRecovery {
                    action: SendRecoveryAction::Reencrypt,
                    conversation_key_version: active_version,
                    key_change: None,
                })
            }
            SendProblem::RecipientKeyChanged => {
                let connected_app_mode = self.client_app_id().is_some();
                let signing_key_version =
                    self.resolve_signing_key_version(params.signing_key_version.as_deref())?;
                let (sender_id_opt, canonical, participants) = if connected_app_mode {
                    let (canonical, participants) =
                        self.connected_app_recovery_one_to_one(trimmed, params)?;
                    let explicit_sender = params
                        .sender_id
                        .as_deref()
                        .filter(|v| !v.is_empty())
                        .map(str::to_string);
                    (explicit_sender, canonical, participants)
                } else {
                    let sender_id = self.resolve_sender_id(params.sender_id.as_deref())?;
                    let canonical =
                        crate::pipeline::canonical_conversation_id(trimmed, &sender_id)
                            .into_owned();
                    let participants =
                        self.recovery_participants(&canonical, &sender_id, params)?;
                    (Some(sender_id), canonical, participants)
                };

                if let Some(records) = params.public_keys.as_ref() {
                    if !records.is_empty() {
                        self.add_public_keys(records);
                    }
                } else {
                    let resolve = self.public_keys_hook().ok_or_else(|| {
                        SdkError::InvalidState(
                            "no public_keys provided and no resolve_public_keys hook is set".into(),
                        )
                    })?;
                    self.clear_public_key_lookups(&participants);
                    let fetched = resolve(&participants);
                    self.add_public_keys(&fetched);
                }

                // Sender-only setups may not have fetched the caller's own
                // public key from the server; fall back to the loaded identity
                // only outside connected-app mode so the app owner's identity
                // key is never substituted for a connected user's devices.
                let (mut stored, mut missing) = self.stored_public_keys(&participants);
                if !connected_app_mode {
                    if let Some(ref sender_id) = sender_id_opt {
                        if missing.iter().any(|id| id == sender_id) {
                            if let Ok(own_pks) = self.get_public_keys() {
                                stored.push(PublicKeyInput::new(
                                    sender_id,
                                    &own_pks.identity,
                                    &signing_key_version,
                                ));
                                missing.retain(|id| id != sender_id);
                            }
                        }
                    }
                }
                if !missing.is_empty() {
                    return Err(SdkError::InvalidInput(format!(
                        "no verified public keys stored for user(s): {}",
                        missing.join(", ")
                    )));
                }

                let mut kc_params = ConversationKeyChangeParams::new(stored)
                    .with_conversation_id(canonical);
                if let Some(sender_id) = sender_id_opt {
                    kc_params = kc_params.with_identity(sender_id, signing_key_version);
                } else {
                    kc_params.signing_key_version = Some(signing_key_version);
                }
                if let Some(ids) = params.member_ids.as_ref() {
                    kc_params = kc_params.with_member_ids(ids.clone());
                }

                let key_change = self.prepare_conversation_key_change_with_version(
                    &kc_params,
                    conversation_key_version,
                )?;
                self.set_cache_keys(true);
                if let Some(ref ckey) = key_change.conversation_key {
                    self.cache_prepared_key(
                        &key_change.conversation_id,
                        &key_change.conversation_key_version,
                        ckey,
                    );
                }
                let version = key_change.conversation_key_version.clone();

                Ok(SendRecovery {
                    action: SendRecoveryAction::RotateKey,
                    conversation_key_version: version,
                    key_change: Some(key_change),
                })
            }
        }
    }
}
