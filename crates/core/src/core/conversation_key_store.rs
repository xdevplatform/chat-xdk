//! Conversation key lookup, verification, caching, and send-problem recovery
//! for `GET /2/chat/conversations/:id/keys` and `POST /2/chat/conversations/:id/messages`.
//!
//! `encoded_event` in every [`ConversationKeyRecord`] is treated as untrusted
//! input: it is parsed with the bounded Thrift decoder, matched against any
//! outer `conversation_id` / `key_version`, decrypted with this instance's
//! loaded identity key, and strictly verified against a plaintext-key
//! signature (v6+) from a verified, identity-bound sender signing key before
//! entering the store or advancing the monotonic high-water mark.

use super::*;
use crate::params::RecoverSendParams;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// How long a conversation-key lookup that did not bring the requested key is
/// remembered, in milliseconds. Until then
/// [`ChatCore::missing_conversation_keys`] and cold-cache encrypt hooks skip
/// repeating the lookup.
pub const CONVERSATION_KEYS_RETRY_MS: u64 = 60_000;

/// Maximum number of `key_versions` entries accepted per request by
/// `GET /2/chat/conversations/:id/keys`.
pub const CONVERSATION_KEYS_MAX_VERSIONS: usize = 20;

/// A hook that fetches conversation keys: given a conversation id in X API
/// REST form (`A-B` for one-to-one, `g…` for groups) and an optional slice of
/// `key_versions` (empty for the latest key, or at most
/// [`CONVERSATION_KEYS_MAX_VERSIONS`] positive integer strings), it returns
/// the records from `GET /2/chat/conversations/:id/keys`.
pub type ResolveConversationKeys =
    std::sync::Arc<dyn Fn(&str, &[String]) -> Vec<ConversationKeyRecord> + Send + Sync>;

/// Negative-lookup cooldown table: `(canonical_conversation_id, version_or_latest)`
/// → timestamp on the core's clock until which the lookup is not repeated.
pub(super) type ConversationKeyLookups = HashMap<(String, Option<String>), u64>;

/// Plan produced by [`ChatCore::prepare_conversation_keys_refresh`] for
/// language bindings to execute against their own `resolve_conversation_keys`
/// hook without duplicating validation, canonicalization, or chunking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationKeysRefreshPlan {
    /// Conversation id formatted for `GET /2/chat/conversations/:id/keys`.
    pub conversation_id: String,
    /// `key_versions` chunks to fetch (each at most
    /// [`CONVERSATION_KEYS_MAX_VERSIONS`] items; a single empty chunk means
    /// fetch the latest key).
    pub chunks: Vec<Vec<String>>,
}

/// Plan produced by [`ChatCore::prepare_send_recovery`] for language bindings
/// to execute their own hooks before calling
/// [`ChatCore::recover_send_with_version`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendRecoveryPlan {
    /// The send problem being recovered from.
    pub problem: SendProblem,
    /// Conversation id formatted for `GET /2/chat/conversations/:id/keys`.
    pub conversation_id: String,
    /// Whether the binding should fetch the latest conversation key via its
    /// `resolve_conversation_keys` hook.
    pub fetch_conversation_keys: bool,
    /// Participant user ids whose public keys the binding should freshly fetch
    /// via its `resolve_public_keys` hook.
    pub fetch_public_keys: Vec<String>,
}

/// Format a canonical conversation id (`A:B` or `g…`) for REST paths such as
/// `GET /2/chat/conversations/:id/keys` (`A-B` or `g…`).
pub(crate) fn rest_conversation_id(id: &str) -> String {
    let is_user_id = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    match id.split_once(':') {
        Some((a, b)) if is_user_id(a) && is_user_id(b) => format!("{a}-{b}"),
        _ => id.to_string(),
    }
}

/// Whether `version` is a canonical positive 64-bit signed integer string
/// (`1..=i64::MAX`, no leading zeros or sign), as `key_versions` requires.
pub(crate) fn is_valid_api_key_version(version: &str) -> bool {
    version
        .parse::<i64>()
        .is_ok_and(|n| n >= 1 && n.to_string() == version)
}

/// Validate `key_versions`, deduplicate preserving order, and split into
/// chunks of at most [`CONVERSATION_KEYS_MAX_VERSIONS`]. An empty slice
/// produces a single empty chunk (fetch the latest key).
pub(crate) fn validate_and_chunk_key_versions(
    versions: &[String],
) -> Result<Vec<Vec<String>>, SdkError> {
    if versions.is_empty() {
        return Ok(vec![Vec::new()]);
    }
    let mut unique: Vec<String> = Vec::with_capacity(versions.len());
    for version in versions {
        if !is_valid_api_key_version(version) {
            return Err(SdkError::InvalidInput(format!(
                "Invalid key_version '{version}': expected a positive 64-bit integer string"
            )));
        }
        if !unique.contains(version) {
            unique.push(version.clone());
        }
    }
    Ok(unique
        .chunks(CONVERSATION_KEYS_MAX_VERSIONS)
        .map(<[String]>::to_vec)
        .collect())
}

/// Deserialize conversation key records from either a JSON array of
/// [`ConversationKeyRecord`], a full X API response envelope
/// (`{ "data": [...], "errors": [...], "meta": ... }` where `data` may be
/// absent or `null` for 200-with-errors), or `null`.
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
pub(crate) fn parse_conversation_key_records_value(
    value: serde_json::Value,
) -> Result<Vec<ConversationKeyRecord>, SdkError> {
    match value {
        serde_json::Value::Null => Ok(Vec::new()),
        serde_json::Value::Array(items) => items
            .into_iter()
            .map(|item| {
                serde_json::from_value::<ConversationKeyRecord>(item).map_err(|e| {
                    SdkError::InvalidInput(format!("Invalid conversation key record: {e}"))
                })
            })
            .collect(),
        serde_json::Value::Object(mut map) => {
            if let Some(data) = map.remove("data") {
                match data {
                    serde_json::Value::Null => Ok(Vec::new()),
                    serde_json::Value::Array(items) => items
                        .into_iter()
                        .map(|item| {
                            serde_json::from_value::<ConversationKeyRecord>(item).map_err(|e| {
                                SdkError::InvalidInput(format!(
                                    "Invalid conversation key record: {e}"
                                ))
                            })
                        })
                        .collect(),
                    _ => Err(SdkError::InvalidInput(
                        "Expected 'data' in conversation keys response to be an array or null"
                            .into(),
                    )),
                }
            } else if map.contains_key("encoded_event") || map.contains_key("encodedEvent") {
                let record = serde_json::from_value::<ConversationKeyRecord>(
                    serde_json::Value::Object(map),
                )
                .map_err(|e| {
                    SdkError::InvalidInput(format!("Invalid conversation key record: {e}"))
                })?;
                Ok(vec![record])
            } else {
                // 200-with-errors envelope omitting `data` (e.g. missing/hidden conversation).
                Ok(Vec::new())
            }
        }
        _ => Err(SdkError::InvalidInput(
            "Expected an array of conversation key records or an API response object".into(),
        )),
    }
}

fn is_numeric_user_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())
}

impl ChatCore {
    /// Set the hook that fetches conversation keys from
    /// `GET /2/chat/conversations/:id/keys`, or remove it with `None`.
    ///
    /// Setting a hook turns the key cache on ([`Self::set_cache_keys`]).
    /// With a hook set:
    ///
    /// - Encrypt calls that omit explicit conversation key bytes fetch the
    ///   latest conversation key when the cache has none for the conversation.
    /// - [`Self::decrypt_events`] fetches missing conversation key versions
    ///   and re-runs decryption once.
    /// - [`Self::refresh_conversation_keys`] and [`Self::recover_send`] use
    ///   it to fetch fresh keys on demand.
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

    /// The hook [`Self::set_resolve_conversation_keys`] set.
    pub(super) fn conversation_keys_hook(&self) -> Option<ResolveConversationKeys> {
        self.resolve_conversation_keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Canonicalize a conversation id supplied by a caller (`A-B`, `A:B`,
    /// bare recipient id, or `g…`) into the form the key cache uses.
    pub(super) fn canonicalize_conversation_id_for_lookup(
        &self,
        conversation_id: &str,
        sender_id: Option<&str>,
    ) -> String {
        let trimmed = conversation_id.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        if let Ok(sender) = self.resolve_sender_id(sender_id) {
            crate::pipeline::canonical_conversation_id(trimmed, &sender).into_owned()
        } else {
            canonical_event_conversation_id(trimmed).into_owned()
        }
    }

    /// Verify and store conversation keys returned by
    /// `GET /2/chat/conversations/:id/keys`.
    ///
    /// Enables the key cache (`set_cache_keys(true)`). Every record's
    /// `encoded_event` is decoded with the bounded Thrift parser, checked
    /// against any outer `conversation_id` and `key_version`, decrypted with
    /// this instance's loaded identity key, and strictly verified against a
    /// plaintext-key (v6+) signature from an identity-bound sender signing
    /// key. Tampered, unverified, undecryptable, or mismatched records are
    /// rejected, never stored, and reported in the returned result.
    ///
    /// When a `resolve_public_keys` hook is set and any record failed only
    /// because its signer's public key was missing, the hook is invoked once
    /// and verification is retried.
    pub fn add_conversation_keys(
        &self,
        records: &[ConversationKeyRecord],
    ) -> AddConversationKeysResult {
        let result = self.add_conversation_keys_once(records);
        let Some(resolve) = self.public_keys_hook() else {
            return result;
        };
        let missing = self.missing_public_keys_from_conversation_keys(&result);
        if missing.is_empty() {
            return result;
        }
        self.add_public_keys(&resolve(&missing));
        self.add_conversation_keys_once(records)
    }

    /// Single-pass verification and ingestion of conversation key records
    /// without invoking the `resolve_public_keys` hook.
    pub(crate) fn add_conversation_keys_once(
        &self,
        records: &[ConversationKeyRecord],
    ) -> AddConversationKeysResult {
        self.set_cache_keys(true);
        let signing_keys = self.checked_signing_keys(&[]);

        let mut verified_by_conversation: HashMap<String, HashMap<String, XChatConversationKey>> =
            HashMap::new();
        let mut verified_conversations: Vec<String> = Vec::new();
        let mut errors: HashMap<usize, String> = HashMap::new();
        let mut unverified_key_changes: HashMap<usize, UnverifiedKeyChange> = HashMap::new();
        let mut undecryptable_key_changes: HashMap<usize, UndecryptableKeyChange> = HashMap::new();
        let mut missing_signing_keys: HashMap<usize, MissingSigningKey> = HashMap::new();

        for (index, record) in records.iter().enumerate() {
            if record.encoded_event.trim().is_empty() {
                errors.insert(index, "Empty encoded_event".to_string());
                continue;
            }
            let parsed = match Self::parse_event_b64(&record.encoded_event) {
                Ok(event) => event,
                Err(err) => {
                    errors.insert(index, format!("Invalid encoded_event: {err}"));
                    continue;
                }
            };
            let Some(detail) = &parsed.detail else {
                errors.insert(index, "encoded_event carries no event detail".to_string());
                continue;
            };
            let MessageEventDetail::ConversationKeyChangeEvent(kce) = detail else {
                errors.insert(
                    index,
                    "encoded_event is not a ConversationKeyChangeEvent".to_string(),
                );
                continue;
            };
            let Some(raw_event_conv_id) = parsed
                .conversation_id
                .as_deref()
                .filter(|id| !id.trim().is_empty())
            else {
                errors.insert(
                    index,
                    "ConversationKeyChangeEvent is missing conversation_id".to_string(),
                );
                continue;
            };
            let canonical_conv_id = canonical_event_conversation_id(raw_event_conv_id).into_owned();
            let version = kce.conversation_key_version.as_deref().unwrap_or_default();
            if !is_valid_api_key_version(version) {
                errors.insert(
                    index,
                    format!("Invalid conversation_key_version '{version}' in encoded_event"),
                );
                continue;
            }
            if !record.key_version.is_empty() && record.key_version != version {
                errors.insert(
                    index,
                    format!(
                        "Record key_version '{}' does not match encoded_event key_version '{}'",
                        record.key_version, version
                    ),
                );
                continue;
            }
            if !record.conversation_id.is_empty() {
                let record_canonical =
                    canonical_event_conversation_id(&record.conversation_id).into_owned();
                if record_canonical != canonical_conv_id {
                    errors.insert(
                        index,
                        format!(
                            "Record conversation_id '{}' does not match encoded_event conversation_id '{}'",
                            record.conversation_id, raw_event_conv_id
                        ),
                    );
                    continue;
                }
            }

            let Some(ckey) = self.decrypt_key_change_ckey(kce) else {
                let reason = self.undecryptable_reason(kce);
                undecryptable_key_changes.insert(
                    index,
                    UndecryptableKeyChange {
                        reason,
                        conversation_id: parsed.conversation_id.clone(),
                        conversation_key_version: version.to_string(),
                        sender_id: parsed.sender_id.clone(),
                    },
                );
                errors.insert(
                    index,
                    format!(
                        "Unable to decrypt conversation key version '{version}' for '{canonical_conv_id}'"
                    ),
                );
                continue;
            };

            let sig_version_ok = signature_version(&parsed)
                .is_some_and(|v| v >= crate::signatures::CKEY_PLAINTEXT_SIGNATURE_VERSION);
            if !sig_version_ok {
                unverified_key_changes.insert(
                    index,
                    UnverifiedKeyChange {
                        reason: UnverifiedKeyChangeReason::Unverifiable,
                        key_dropped: true,
                        conversation_id: parsed.conversation_id.clone(),
                        conversation_key_version: version.to_string(),
                        sender_id: parsed.sender_id.clone(),
                        public_key_version: signature_key_version(&parsed).map(str::to_string),
                    },
                );
                errors.insert(
                    index,
                    format!(
                        "Conversation key version '{version}' lacks a verifiable plaintext-key signature"
                    ),
                );
                continue;
            }

            let ckey_b64 = zeroize::Zeroizing::new(STANDARD_NO_PAD.encode(ckey.encoded()));
            let check = self.check_sender_signature(&parsed, detail, &signing_keys, Some(&ckey_b64));
            match check {
                SignatureCheck::Verified => {
                    self.raise_key_change_signature_floor_for(&parsed);
                    self.record_verified_key(&canonical_conv_id, version, &ckey);
                    self.clear_conversation_key_lookup(&canonical_conv_id, Some(version));
                    self.clear_conversation_key_lookup(&canonical_conv_id, None);
                    if !verified_conversations.iter().any(|c| c == &canonical_conv_id) {
                        verified_conversations.push(canonical_conv_id.clone());
                    }
                    verified_by_conversation
                        .entry(canonical_conv_id)
                        .or_default()
                        .insert(version.to_string(), ckey);
                }
                SignatureCheck::MissingSigningKey => {
                    if let Some(sender_id) = parsed.sender_id.as_deref() {
                        missing_signing_keys.insert(
                            index,
                            MissingSigningKey::new(
                                sender_id,
                                signature_key_version(&parsed).unwrap_or_default(),
                            ),
                        );
                    }
                    unverified_key_changes.insert(
                        index,
                        UnverifiedKeyChange {
                            reason: UnverifiedKeyChangeReason::MissingSigningKey,
                            key_dropped: true,
                            conversation_id: parsed.conversation_id.clone(),
                            conversation_key_version: version.to_string(),
                            sender_id: parsed.sender_id.clone(),
                            public_key_version: signature_key_version(&parsed).map(str::to_string),
                        },
                    );
                    errors.insert(
                        index,
                        format!(
                            "Missing sender signing key to verify conversation key version '{version}'"
                        ),
                    );
                }
                SignatureCheck::RejectedSigningKey => {
                    unverified_key_changes.insert(
                        index,
                        UnverifiedKeyChange {
                            reason: UnverifiedKeyChangeReason::RejectedSigningKey,
                            key_dropped: true,
                            conversation_id: parsed.conversation_id.clone(),
                            conversation_key_version: version.to_string(),
                            sender_id: parsed.sender_id.clone(),
                            public_key_version: signature_key_version(&parsed).map(str::to_string),
                        },
                    );
                    errors.insert(
                        index,
                        format!(
                            "Sender signing key for conversation key version '{version}' was rejected"
                        ),
                    );
                }
                SignatureCheck::Mismatch(msg) => {
                    unverified_key_changes.insert(
                        index,
                        UnverifiedKeyChange {
                            reason: UnverifiedKeyChangeReason::InvalidSignature,
                            key_dropped: true,
                            conversation_id: parsed.conversation_id.clone(),
                            conversation_key_version: version.to_string(),
                            sender_id: parsed.sender_id.clone(),
                            public_key_version: signature_key_version(&parsed).map(str::to_string),
                        },
                    );
                    errors.insert(
                        index,
                        format!(
                            "Invalid signature on conversation key version '{version}': {msg}"
                        ),
                    );
                }
                SignatureCheck::Unsigned
                | SignatureCheck::UnacceptedVersion(_)
                | SignatureCheck::NoConversationKey
                | SignatureCheck::NoPayload => {
                    unverified_key_changes.insert(
                        index,
                        UnverifiedKeyChange {
                            reason: UnverifiedKeyChangeReason::Unverifiable,
                            key_dropped: true,
                            conversation_id: parsed.conversation_id.clone(),
                            conversation_key_version: version.to_string(),
                            sender_id: parsed.sender_id.clone(),
                            public_key_version: signature_key_version(&parsed).map(str::to_string),
                        },
                    );
                    errors.insert(
                        index,
                        format!(
                            "Conversation key version '{version}' has an unverifiable signature"
                        ),
                    );
                }
            }
        }

        // Build by-version map (omitting versions shared across multiple conversations).
        let mut keys_by_version: HashMap<String, XChatConversationKey> = HashMap::new();
        let mut shared_versions: Vec<String> = Vec::new();
        for versions in verified_by_conversation.values() {
            for (ver, key) in versions {
                if keys_by_version.insert(ver.clone(), key.clone()).is_some() {
                    shared_versions.push(ver.clone());
                }
            }
        }
        for ver in shared_versions {
            keys_by_version.remove(&ver);
        }

        let high_water = self
            .conversation_key_high_water
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let latest_versions: HashMap<String, String> = verified_conversations
            .iter()
            .filter_map(|c| {
                high_water
                    .get(c)
                    .map(|ver| (c.clone(), ver.to_string()))
            })
            .collect();
        let latest_version = match verified_conversations.as_slice() {
            [conv] => latest_versions.get(conv).cloned(),
            _ => None,
        };

        AddConversationKeysResult {
            conversation_keys: ConversationKeyResult {
                keys: keys_by_version,
                keys_by_conversation: verified_by_conversation,
                latest_version,
                latest_versions,
            },
            errors,
            unverified_key_changes,
            undecryptable_key_changes,
            rejected_signing_keys: signing_keys.rejected,
            missing_signing_keys,
        }
    }

    /// The users whose public keys `result` from [`Self::add_conversation_keys`]
    /// was missing, respecting [`PUBLIC_KEYS_RETRY_MS`].
    pub fn missing_public_keys_from_conversation_keys(
        &self,
        result: &AddConversationKeysResult,
    ) -> Vec<String> {
        let mut by_index: Vec<(&usize, &MissingSigningKey)> =
            result.missing_signing_keys.iter().collect();
        by_index.sort_by_key(|(index, _)| **index);
        let missing: Vec<MissingSigningKey> =
            by_index.into_iter().map(|(_, key)| key.clone()).collect();
        self.missing_public_keys_among(&missing)
    }

    /// The conversation keys `result` from [`Self::decrypt_events`] was
    /// missing, grouped by REST-format conversation id (`A-B` or `g…`) to
    /// deduplicated valid positive-integer `key_versions`, respecting
    /// [`CONVERSATION_KEYS_RETRY_MS`].
    pub fn missing_conversation_keys(
        &self,
        result: &DecryptEventsResult,
    ) -> BTreeMap<String, Vec<String>> {
        let mut by_index: Vec<(&usize, &MissingConversationKey)> =
            result.missing_conversation_keys.iter().collect();
        by_index.sort_by_key(|(index, _)| **index);
        let missing: Vec<MissingConversationKey> =
            by_index.into_iter().map(|(_, key)| key.clone()).collect();
        self.missing_conversation_keys_among(&missing)
    }

    /// [`Self::missing_conversation_keys`] over a slice of
    /// [`MissingConversationKey`] entries in batch order.
    pub fn missing_conversation_keys_among(
        &self,
        missing: &[MissingConversationKey],
    ) -> BTreeMap<String, Vec<String>> {
        self.missing_conversation_keys_among_at(missing, crate::clock::now_ms())
    }

    pub(super) fn missing_conversation_keys_among_at(
        &self,
        missing: &[MissingConversationKey],
        now: u64,
    ) -> BTreeMap<String, Vec<String>> {
        let mut lookups = self
            .conversation_key_lookups
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        lookups.retain(|_, until| *until > now);

        let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for item in missing {
            if item.conversation_id.trim().is_empty()
                || !is_valid_api_key_version(&item.conversation_key_version)
            {
                continue;
            }
            let canonical = canonical_event_conversation_id(&item.conversation_id).into_owned();
            let key = (canonical.clone(), Some(item.conversation_key_version.clone()));
            if lookups.contains_key(&key) {
                continue;
            }
            lookups.insert(key, now.saturating_add(CONVERSATION_KEYS_RETRY_MS));
            let rest_id = rest_conversation_id(&canonical);
            let versions = grouped.entry(rest_id).or_default();
            if !versions.contains(&item.conversation_key_version) {
                versions.push(item.conversation_key_version.clone());
            }
        }
        grouped
    }

    /// Whether a lookup for `(canonical_conv_id, version_or_latest)` is
    /// currently outside its negative-lookup cooldown.
    pub(super) fn conversation_key_lookup_allowed(
        &self,
        canonical_conv_id: &str,
        version: Option<&str>,
    ) -> bool {
        let now = crate::clock::now_ms();
        let mut lookups = self
            .conversation_key_lookups
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        lookups.retain(|_, until| *until > now);
        !lookups.contains_key(&(canonical_conv_id.to_string(), version.map(str::to_string)))
    }

    /// Remember a lookup for `(canonical_conv_id, version_or_latest)` for
    /// [`CONVERSATION_KEYS_RETRY_MS`].
    pub(super) fn record_conversation_key_lookup(
        &self,
        canonical_conv_id: &str,
        version: Option<&str>,
    ) {
        let until = crate::clock::now_ms().saturating_add(CONVERSATION_KEYS_RETRY_MS);
        let mut lookups = self
            .conversation_key_lookups
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        lookups.insert(
            (canonical_conv_id.to_string(), version.map(str::to_string)),
            until,
        );
    }

    /// Clear any remembered negative lookup for
    /// `(canonical_conv_id, version_or_latest)`.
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

    /// Look up the newest cached conversation key for `canonical`, or fetch it
    /// once through the `resolve_conversation_keys` hook if registered and
    /// outside cooldown.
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
        let rest_id = rest_conversation_id(canonical);
        self.record_conversation_key_lookup(canonical, None);
        let records = resolve(&rest_id, &[]);
        let _ = self.add_conversation_keys(&records);
        self.newest_cached_key(canonical)
    }

    /// Helper for language bindings: if `conversation_id` currently has no
    /// cached newest key and is outside cooldown, records the lookup cooldown
    /// and returns the REST-format conversation id (`A-B` or `g…`) to fetch
    /// through the binding's `resolve_conversation_keys` hook. Returns `None`
    /// when a cached key is already present or the lookup is in cooldown.
    pub fn needs_conversation_key(
        &self,
        conversation_id: &str,
        sender_id: Option<&str>,
    ) -> Option<String> {
        let canonical = self.canonicalize_conversation_id_for_lookup(conversation_id, sender_id);
        if canonical.is_empty() {
            return None;
        }
        if self.newest_cached_key(&canonical).is_some() {
            return None;
        }
        if !self.conversation_key_lookup_allowed(&canonical, None) {
            return None;
        }
        self.record_conversation_key_lookup(&canonical, None);
        Some(rest_conversation_id(&canonical))
    }

    /// Helper for language bindings: like [`Self::needs_conversation_key`]
    /// for an outgoing file whose message is in `event_b64`.
    pub fn needs_conversation_key_for_event(&self, event_b64: &str) -> Option<String> {
        let parsed = Self::parse_event_b64(event_b64).ok()?;
        let MessageEventDetail::MessageCreateEvent(_) = parsed.detail.as_ref()? else {
            return None;
        };
        self.needs_conversation_key(
            parsed.conversation_id.as_deref().unwrap_or_default(),
            parsed.sender_id.as_deref(),
        )
    }

    /// Validate `conversation_id` and `key_versions`, clear negative-lookup
    /// cooldowns for the requested keys, and return a chunked refresh plan.
    pub fn prepare_conversation_keys_refresh(
        &self,
        conversation_id: &str,
        key_versions: &[String],
    ) -> Result<ConversationKeysRefreshPlan, SdkError> {
        let canonical = self.canonicalize_conversation_id_for_lookup(conversation_id, None);
        if canonical.is_empty() {
            return Err(SdkError::InvalidInput(
                "conversation_id cannot be empty".into(),
            ));
        }
        let chunks = validate_and_chunk_key_versions(key_versions)?;
        if key_versions.is_empty() {
            self.clear_conversation_key_lookup(&canonical, None);
        } else {
            for chunk in &chunks {
                for ver in chunk {
                    self.clear_conversation_key_lookup(&canonical, Some(ver));
                }
            }
        }
        Ok(ConversationKeysRefreshPlan {
            conversation_id: rest_conversation_id(&canonical),
            chunks,
        })
    }

    /// Force-fetch conversation keys for `conversation_id` through the
    /// registered `resolve_conversation_keys` hook, verify them, and update
    /// the store.
    ///
    /// Pass an empty `key_versions` slice to fetch the latest key, or specific
    /// positive integer key versions (automatically validated, deduplicated,
    /// and chunked into requests of at most
    /// [`CONVERSATION_KEYS_MAX_VERSIONS`]).
    pub fn refresh_conversation_keys(
        &self,
        conversation_id: &str,
        key_versions: &[String],
    ) -> Result<AddConversationKeysResult, SdkError> {
        let resolve = self.conversation_keys_hook().ok_or_else(|| {
            SdkError::InvalidState(
                "no resolve_conversation_keys hook is set: register one with \
                 set_resolve_conversation_keys before calling refresh_conversation_keys"
                    .into(),
            )
        })?;
        let plan = self.prepare_conversation_keys_refresh(conversation_id, key_versions)?;
        let canonical = self.canonicalize_conversation_id_for_lookup(conversation_id, None);
        let mut all_records = Vec::new();
        for chunk in &plan.chunks {
            if chunk.is_empty() {
                self.record_conversation_key_lookup(&canonical, None);
            } else {
                for ver in chunk {
                    self.record_conversation_key_lookup(&canonical, Some(ver));
                }
            }
            all_records.extend(resolve(&plan.conversation_id, chunk));
        }
        Ok(self.add_conversation_keys(&all_records))
    }

    /// Force-fetch public keys for `user_ids` through the registered
    /// `resolve_public_keys` hook (bypassing cooldown) and add them to the
    /// store.
    pub fn refresh_public_keys(&self, user_ids: &[String]) -> Result<(), SdkError> {
        let mut unique: Vec<String> = Vec::with_capacity(user_ids.len());
        for user_id in user_ids {
            if !user_id.is_empty() && !unique.contains(user_id) {
                unique.push(user_id.clone());
            }
        }
        if unique.is_empty() {
            return Ok(());
        }
        let resolve = self.public_keys_hook().ok_or_else(|| {
            SdkError::InvalidState(
                "no resolve_public_keys hook is set: register one with \
                 set_resolve_public_keys before calling refresh_public_keys"
                    .into(),
            )
        })?;
        self.clear_public_key_lookups(&unique);
        self.add_public_keys(&resolve(&unique));
        Ok(())
    }

    /// Resolve the participant user ids for recovering from
    /// `recipient-key-changed` on `canonical`.
    fn recovery_participants(
        &self,
        canonical: &str,
        sender_id: &str,
        params: &RecoverSendParams,
    ) -> Result<Vec<String>, SdkError> {
        let mut participants: Vec<String> = Vec::new();
        let mut push_unique = |id: &str| {
            if !id.is_empty() && !participants.iter().any(|p| p == id) {
                participants.push(id.to_string());
            }
        };

        if let Some(member_ids) = params.member_ids.as_deref().filter(|ids| !ids.is_empty()) {
            for id in member_ids {
                push_unique(id);
            }
            push_unique(sender_id);
            return Ok(participants);
        }

        if let Some((a, b)) = canonical.split_once(':') {
            if is_numeric_user_id(a) && is_numeric_user_id(b) {
                push_unique(a);
                push_unique(b);
                push_unique(sender_id);
                return Ok(participants);
            }
        }

        if let Some(public_keys) = params.public_keys.as_ref().filter(|m| !m.is_empty()) {
            let mut ids: Vec<&String> = public_keys.keys().collect();
            ids.sort();
            for id in ids {
                push_unique(id);
            }
            push_unique(sender_id);
            return Ok(participants);
        }

        Err(SdkError::InvalidInput(format!(
            "member_ids is required to recover from recipient-key-changed for group conversation '{canonical}'"
        )))
    }

    /// Compute the fetch plan for [`Self::recover_send`] and clear any
    /// negative-lookup cooldowns for the keys that will be fetched.
    pub fn prepare_send_recovery(
        &self,
        params: &RecoverSendParams,
    ) -> Result<SendRecoveryPlan, SdkError> {
        let trimmed = params.conversation_id.trim();
        if trimmed.is_empty() {
            return Err(SdkError::InvalidInput(
                "conversation_id cannot be empty".into(),
            ));
        }

        match params.problem {
            SendProblem::ConversationKeyOutOfDate => {
                let canonical = self.canonicalize_conversation_id_for_lookup(
                    trimmed,
                    params.sender_id.as_deref(),
                );
                self.clear_conversation_key_lookup(&canonical, None);
                Ok(SendRecoveryPlan {
                    problem: params.problem,
                    conversation_id: rest_conversation_id(&canonical),
                    fetch_conversation_keys: params.conversation_keys.is_none(),
                    fetch_public_keys: Vec::new(),
                })
            }
            SendProblem::RecipientKeyChanged => {
                let sender_id = self.resolve_sender_id(params.sender_id.as_deref())?;
                let canonical =
                    crate::pipeline::canonical_conversation_id(trimmed, &sender_id).into_owned();
                let participants = self.recovery_participants(&canonical, &sender_id, params)?;
                let fetch_public_keys = if params.public_keys.is_none() {
                    self.clear_public_key_lookups(&participants);
                    participants
                } else {
                    Vec::new()
                };
                Ok(SendRecoveryPlan {
                    problem: params.problem,
                    conversation_id: rest_conversation_id(&canonical),
                    fetch_conversation_keys: false,
                    fetch_public_keys,
                })
            }
        }
    }

    /// Recover from a `POST /2/chat/conversations/:id/messages` send problem
    /// (`conversation-key-out-of-date` or `recipient-key-changed`).
    ///
    /// - For `conversation-key-out-of-date`: verifies and stores the supplied
    ///   `conversation_keys` (or fetches the latest key via
    ///   `resolve_conversation_keys`), rejects tampered, undecryptable, or
    ///   downgraded keys, and returns [`SendRecoveryAction::Reencrypt`].
    /// - For `recipient-key-changed`: ingests the supplied `public_keys` (or
    ///   forces a fresh fetch via `resolve_public_keys`), prepares and caches
    ///   a new conversation key change encrypted to every participant's latest
    ///   verified identity key, and returns [`SendRecoveryAction::RotateKey`].
    pub fn recover_send(&self, params: &RecoverSendParams) -> Result<SendRecovery, SdkError> {
        self.recover_send_with_version(params, &now_millis())
    }

    /// Like [`Self::recover_send`] but uses the caller-supplied
    /// `conversation_key_version` when rotating keys for
    /// `recipient-key-changed` (required in WebAssembly where there is no
    /// system clock).
    pub fn recover_send_with_version(
        &self,
        params: &RecoverSendParams,
        conversation_key_version: &str,
    ) -> Result<SendRecovery, SdkError> {
        let plan = self.prepare_send_recovery(params)?;

        match params.problem {
            SendProblem::ConversationKeyOutOfDate => {
                let canonical = self.canonicalize_conversation_id_for_lookup(
                    &params.conversation_id,
                    params.sender_id.as_deref(),
                );
                let records = match params.conversation_keys.as_ref() {
                    Some(records) => records.clone(),
                    None => {
                        let resolve = self.conversation_keys_hook().ok_or_else(|| {
                            SdkError::InvalidState(
                                "no conversation_keys provided and no resolve_conversation_keys \
                                 hook is set"
                                    .into(),
                            )
                        })?;
                        self.record_conversation_key_lookup(&canonical, None);
                        resolve(&plan.conversation_id, &[])
                    }
                };

                let add_result = self.add_conversation_keys(&records);

                // Match the verified conversation in add_result. When the
                // caller passed a bare recipient id without owner_user_id set,
                // accept a single verified 1:1 conversation that includes it.
                let target_conv = if add_result
                    .conversation_keys
                    .keys_by_conversation
                    .contains_key(&canonical)
                {
                    Some(canonical.clone())
                } else if is_numeric_user_id(&canonical)
                    && add_result.conversation_keys.keys_by_conversation.len() == 1
                {
                    add_result
                        .conversation_keys
                        .keys_by_conversation
                        .keys()
                        .next()
                        .filter(|cid| cid.split(':').any(|part| part == canonical))
                        .cloned()
                } else {
                    None
                };

                let Some(target_conv) = target_conv else {
                    let detail = add_result
                        .errors
                        .iter()
                        .min_by_key(|(idx, _)| **idx)
                        .map(|(_, msg)| msg.as_str())
                        .unwrap_or("no verified conversation key was returned");
                    return Err(SdkError::InvalidState(format!(
                        "Failed to recover conversation key for '{canonical}': {detail}"
                    )));
                };

                let fetched_max = add_result
                    .conversation_keys
                    .keys_by_conversation
                    .get(&target_conv)
                    .and_then(|versions| {
                        versions
                            .keys()
                            .filter_map(|v| v.parse::<u64>().ok())
                            .max()
                    })
                    .ok_or_else(|| {
                        SdkError::InvalidState(format!(
                            "No valid conversation key version verified for '{target_conv}'"
                        ))
                    })?;

                let current_high_water = self
                    .conversation_key_high_water
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&target_conv)
                    .copied()
                    .unwrap_or(0);

                if fetched_max < current_high_water {
                    return Err(SdkError::InvalidState(format!(
                        "Refusing to downgrade conversation key for '{target_conv}': fetched \
                         version '{fetched_max}' is older than verified version '{current_high_water}'"
                    )));
                }

                Ok(SendRecovery {
                    action: SendRecoveryAction::Reencrypt,
                    conversation_key_version: fetched_max.to_string(),
                    conversation_keys: Some(add_result),
                    key_change: None,
                })
            }
            SendProblem::RecipientKeyChanged => {
                self.set_cache_keys(true);
                let sender_id = self.resolve_sender_id(params.sender_id.as_deref())?;
                let signing_key_version =
                    self.resolve_signing_key_version(params.signing_key_version.as_deref())?;
                let canonical = crate::pipeline::canonical_conversation_id(
                    &params.conversation_id,
                    &sender_id,
                )
                .into_owned();
                let participants = self.recovery_participants(&canonical, &sender_id, params)?;

                if let Some(public_keys) = params.public_keys.as_ref() {
                    self.add_public_keys(public_keys);
                } else {
                    let resolve = self.public_keys_hook().ok_or_else(|| {
                        SdkError::InvalidState(
                            "no public_keys provided and no resolve_public_keys hook is set".into(),
                        )
                    })?;
                    self.add_public_keys(&resolve(&participants));
                }

                let (mut verified_keys, mut missing_users) = self.stored_public_keys(&participants);

                // A sender-only app may have loaded its own keys without adding
                // its own public key record to the signing-key store. Fill in
                // the sender's own identity key from the loaded keypair if needed.
                if missing_users.iter().any(|u| u == &sender_id) {
                    if let Ok(identity) = self.keypair_manager.get_identity_keypair() {
                        let own_pub = STANDARD_NO_PAD.encode(identity.public.encoded());
                        verified_keys.push(PublicKeyInput::new(
                            sender_id.as_str(),
                            own_pub,
                            signing_key_version.as_str(),
                        ));
                        missing_users.retain(|u| u != &sender_id);
                    }
                }

                if !missing_users.is_empty() {
                    return Err(SdkError::InvalidState(format!(
                        "Missing verified public keys for participant(s) {} while recovering from \
                         recipient-key-changed",
                        missing_users.join(", ")
                    )));
                }

                let mut kc_params = ConversationKeyChangeParams::new(verified_keys)
                    .with_conversation_id(&canonical)
                    .with_identity(&sender_id, &signing_key_version);
                kc_params.member_ids = participants;

                let key_change = self.prepare_conversation_key_change_with_version(
                    &kc_params,
                    conversation_key_version,
                )?;
                Ok(SendRecovery {
                    action: SendRecoveryAction::RotateKey,
                    conversation_key_version: key_change.conversation_key_version.clone(),
                    conversation_keys: None,
                    key_change: Some(key_change),
                })
            }
        }
    }
}
