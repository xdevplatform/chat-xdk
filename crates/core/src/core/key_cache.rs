//! The conversation-key cache: what enters it and how calls read it.
//!
//! The cache keeps every key it is given per conversation, by key version,
//! under the id [`canonical_event_conversation_id`] files a conversation by.
//! Verified v6+ key changes and keys this instance prepared enter as
//! send-eligible; historical pre-v6 key changes enter for decryption only.
//! Sends use a conversation's newest send-eligible key; decrypts use the key
//! at the version an event names.
//!
//! Two key changes can carry different keys at one key version. The cache
//! keeps both: one is the version's key, and the other an alternate that
//! decrypts what the version's key does not open.

use super::*;
use std::collections::HashSet;
use std::sync::atomic::Ordering;

/// Minimum and maximum numeric `conversation_key_version` treated as a Unix
/// epoch millisecond timestamp (13 digits: 2001-09-09 through 2286-11-20).
/// Small synthetic versions (such as `"1"` or `"1001"`) and 19-digit Snowflake
/// IDs fall outside this range and are never misinterpreted as timestamps.
const MIN_KEY_VERSION_MS: u64 = 1_000_000_000_000;
const MAX_KEY_VERSION_MS: u64 = 9_999_999_999_999;

/// Parse a `conversation_key_version` as a Unix epoch millisecond timestamp
/// when it falls in the 13-digit millisecond range.
pub(super) fn key_version_timestamp_ms(version: &str) -> Option<i64> {
    let n = version.parse::<u64>().ok()?;
    if (MIN_KEY_VERSION_MS..=MAX_KEY_VERSION_MS).contains(&n) {
        Some(n as i64)
    } else {
        None
    }
}

/// Parse an event's `sequence_id` as a signed 64-bit integer.
pub(super) fn parse_event_sequence_id(event: &MessageEvent) -> Option<i64> {
    event.sequence_id.as_deref()?.parse::<i64>().ok()
}

/// Parse an event's `created_at_msec` as a signed 64-bit integer.
pub(super) fn parse_event_created_at_msec(event: &MessageEvent) -> Option<i64> {
    event.created_at_msec.as_deref()?.parse::<i64>().ok()
}

fn min_opt(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// Earliest known encryption boundary for one canonical conversation.
///
/// Tracks the earliest boundary at which a conversation is known to be
/// encrypted so pre-encryption unencrypted messages strictly before that point
/// stay readable under the default `reject_unverified = true`, while
/// unencrypted messages at or after it — or whose order cannot be established
/// against it — are rejected as downgrades.
#[derive(Debug, Clone, Default)]
pub(super) struct EncryptionStart {
    /// Earliest numeric `sequence_id` observed on a KeyChange or encrypted message.
    earliest_event_seq: Option<i64>,
    /// Earliest numeric `created_at_msec` observed on a KeyChange or encrypted
    /// message that lacked a numeric `sequence_id`.
    earliest_ts_only_event_ts: Option<i64>,
    /// Earliest Unix-ms `conversation_key_version` among key-only sources
    /// (supplied/cached keys or orderless key changes not covered by an
    /// observed event position).
    earliest_key_only_ts: Option<i64>,
    /// Whether any key-only source carried a non-timestamp key version, or an
    /// encrypted event carried no ordering metadata at all (fail closed).
    has_unbounded_encryption: bool,
    /// Key versions whose KeyChange or encrypted event was observed with an
    /// event position (`sequence_id` or `created_at_msec`), so re-supplying
    /// those same versions in `decrypt_event` uses the observed event position
    /// rather than treating them as key-only sources.
    observed_event_versions: HashSet<String>,
}

impl EncryptionStart {
    pub(super) fn is_known_encrypted(&self) -> bool {
        self.earliest_event_seq.is_some()
            || self.earliest_ts_only_event_ts.is_some()
            || self.earliest_key_only_ts.is_some()
            || self.has_unbounded_encryption
    }

    pub(super) fn observe_event(
        &mut self,
        seq: Option<i64>,
        ts: Option<i64>,
        version: Option<&str>,
    ) {
        if let Some(s) = seq {
            self.earliest_event_seq = min_opt(self.earliest_event_seq, Some(s));
            if let Some(v) = version.filter(|v| !v.is_empty()) {
                self.observed_event_versions.insert(v.to_string());
            }
        } else if let Some(t) = ts {
            self.earliest_ts_only_event_ts = min_opt(self.earliest_ts_only_event_ts, Some(t));
            if let Some(v) = version.filter(|v| !v.is_empty()) {
                self.observed_event_versions.insert(v.to_string());
            }
        } else if let Some(v) = version.filter(|v| !v.is_empty()) {
            self.observe_key_only_version(v);
        } else {
            self.has_unbounded_encryption = true;
        }
    }

    pub(super) fn observe_key_only_version(&mut self, version: &str) {
        if self.observed_event_versions.contains(version) {
            return;
        }
        match key_version_timestamp_ms(version) {
            Some(ms) => {
                self.earliest_key_only_ts = min_opt(self.earliest_key_only_ts, Some(ms));
            }
            None => {
                self.has_unbounded_encryption = true;
            }
        }
    }

    pub(super) fn merge(&mut self, other: &Self) {
        self.earliest_event_seq = min_opt(self.earliest_event_seq, other.earliest_event_seq);
        self.earliest_ts_only_event_ts = min_opt(
            self.earliest_ts_only_event_ts,
            other.earliest_ts_only_event_ts,
        );
        self.earliest_key_only_ts = min_opt(self.earliest_key_only_ts, other.earliest_key_only_ts);
        self.has_unbounded_encryption |= other.has_unbounded_encryption;
        self.observed_event_versions
            .extend(other.observed_event_versions.iter().cloned());
    }

    /// Check whether an unencrypted message at `(msg_seq, msg_ts)` in
    /// `conv_id` is allowed under `reject_unverified = true`.
    pub(super) fn check_unencrypted_message(
        &self,
        conv_id: &str,
        msg_seq: Option<i64>,
        msg_ts: Option<i64>,
    ) -> Result<(), SdkError> {
        if !self.is_known_encrypted() {
            return Ok(());
        }
        if self.has_unbounded_encryption {
            return Err(SdkError::Crypto(CryptoError::VerificationFailed(format!(
                "Unencrypted message rejected: conversation '{conv_id}' is known to be encrypted \
                 and its encryption start point cannot be ordered against this message"
            ))));
        }
        if let Some(start_seq) = self.earliest_event_seq {
            match msg_seq {
                Some(s) if s < start_seq => {}
                Some(s) => {
                    return Err(SdkError::Crypto(CryptoError::VerificationFailed(format!(
                        "Unencrypted message rejected: conversation '{conv_id}' is known to be \
                         encrypted from sequence_id {start_seq} (message sequence_id {s} is not \
                         before it)"
                    ))));
                }
                None => {
                    return Err(SdkError::Crypto(CryptoError::VerificationFailed(format!(
                        "Unencrypted message rejected: conversation '{conv_id}' is known to be \
                         encrypted from sequence_id {start_seq}, and this message carries no \
                         numeric sequence_id"
                    ))));
                }
            }
        }
        if let Some(start_ts) = self.earliest_ts_only_event_ts {
            match msg_ts {
                Some(t) if t < start_ts => {}
                Some(t) => {
                    return Err(SdkError::Crypto(CryptoError::VerificationFailed(format!(
                        "Unencrypted message rejected: conversation '{conv_id}' is known to be \
                         encrypted from timestamp {start_ts} (message created_at_msec {t} is not \
                         before it)"
                    ))));
                }
                None => {
                    return Err(SdkError::Crypto(CryptoError::VerificationFailed(format!(
                        "Unencrypted message rejected: conversation '{conv_id}' is known to be \
                         encrypted from timestamp {start_ts}, and this message carries no numeric \
                         created_at_msec"
                    ))));
                }
            }
        }
        if let Some(key_ts) = self.earliest_key_only_ts {
            match msg_ts {
                Some(t) if t < key_ts => {}
                Some(t) => {
                    return Err(SdkError::Crypto(CryptoError::VerificationFailed(format!(
                        "Unencrypted message rejected: conversation '{conv_id}' is known to be \
                         encrypted from key version {key_ts} (message created_at_msec {t} is not \
                         before it)"
                    ))));
                }
                None => {
                    return Err(SdkError::Crypto(CryptoError::VerificationFailed(format!(
                        "Unencrypted message rejected: conversation '{conv_id}' is known to be \
                         encrypted from key version {key_ts}, and this message carries no numeric \
                         created_at_msec"
                    ))));
                }
            }
        }
        Ok(())
    }
}

impl CachedKeyEntry {
    /// File `key`, which a key change at `sequence_id` carried when it has
    /// one, at this entry's version. A key other than the entry's becomes
    /// the version's key, and the one it replaces an alternate, unless the
    /// entry's outranks it: a decrypt-only key never replaces a
    /// send-eligible one, and of two keys alike in that, each from a key
    /// change with a sequence id, the one sequenced last is the version's.
    fn file(&mut self, key: &XChatConversationKey, send_eligible: bool, sequence_id: Option<i64>) {
        if same_key(&self.key, key) {
            self.send_eligible |= send_eligible;
            self.sequence_id = self.sequence_id.max(sequence_id);
            return;
        }
        let sequenced_earlier = matches!(
            (sequence_id, self.sequence_id),
            (Some(new), Some(held)) if new < held
        );
        let outranked = if send_eligible == self.send_eligible {
            sequenced_earlier
        } else {
            self.send_eligible
        };
        if outranked {
            if !self.alternates.iter().any(|held| same_key(held, key)) {
                self.alternates.push(key.clone());
            }
            return;
        }
        self.alternates.retain(|held| !same_key(held, key));
        self.alternates
            .push(std::mem::replace(&mut self.key, key.clone()));
        self.send_eligible = send_eligible;
        self.sequence_id = sequence_id;
    }
}

impl ChatCore {
    /// File `key` as the key of `conversation_id` at `version`, while the
    /// cache is on, as [`CachedKeyEntry::file`] files it beside a key the
    /// version already has.
    fn cache_conversation_key(
        &self,
        conversation_id: &str,
        version: u64,
        key: &XChatConversationKey,
        send_eligible: bool,
        sequence_id: Option<i64>,
    ) {
        if !self.cache_keys.load(Ordering::Relaxed) {
            return;
        }
        let mut cache = self
            .conversation_key_cache
            .write()
            .unwrap_or_else(|e| e.into_inner());
        // Re-check under the write lock: a concurrent set_cache_keys(false)
        // clears the cache, and inserting after that clear would leave a
        // populated cache while the feature is off.
        if self.cache_keys.load(Ordering::Relaxed) {
            cache
                .entry(canonical_event_conversation_id(conversation_id).into_owned())
                .or_default()
                .entry(version)
                .and_modify(|existing| existing.file(key, send_eligible, sequence_id))
                .or_insert_with(|| CachedKeyEntry {
                    key: key.clone(),
                    send_eligible,
                    sequence_id,
                    alternates: Vec::new(),
                });
        }
    }

    /// Record a key change of `conversation_id`, sequenced at `sequence_id`
    /// when it has one, whose signature verified over `key` at `version`:
    /// the conversation's verified high-water version never goes below it,
    /// and the key is cached as send-eligible. A version that is not a
    /// number records nothing.
    pub(super) fn record_verified_key(
        &self,
        conversation_id: &str,
        version: &str,
        key: &XChatConversationKey,
        sequence_id: Option<i64>,
    ) {
        let Ok(number) = version.parse::<u64>() else {
            return;
        };
        let conversation_id = canonical_event_conversation_id(conversation_id);
        {
            let mut high_water = self
                .conversation_key_high_water
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let entry = high_water.entry(conversation_id.to_string()).or_insert(0);
            *entry = (*entry).max(number);
        }
        // The cache is read by the version as events carry it, so a version
        // written another way than its number reads is not cached.
        if number.to_string() == version {
            self.cache_conversation_key(&conversation_id, number, key, true, sequence_id);
        }
    }

    /// Cache a historical pre-v6 key for `conversation_id` at `version` for
    /// decryption only, from a key change sequenced at `sequence_id` when it
    /// has one. It never advances the verified high-water version and is
    /// never selected by [`Self::newest_cached_key`].
    pub(super) fn cache_decrypt_only_key(
        &self,
        conversation_id: &str,
        version: &str,
        key: &XChatConversationKey,
        sequence_id: Option<i64>,
    ) {
        let Ok(number) = version.parse::<u64>() else {
            return;
        };
        if number.to_string() == version {
            self.cache_conversation_key(conversation_id, number, key, false, sequence_id);
        }
    }

    /// [`Self::record_verified_key`] for `key_change`, an event whose
    /// signature verified over `key`. Only a signature that covers the
    /// plaintext key ties the key to the key change, so one signed below
    /// [`crate::signatures::CKEY_PLAINTEXT_SIGNATURE_VERSION`] records
    /// nothing, nor does one without a conversation id.
    pub(super) fn record_verified_key_change(
        &self,
        key_change: &MessageEvent,
        version: &str,
        key: &XChatConversationKey,
    ) {
        let signs_the_key = signature_version(key_change)
            .is_some_and(|v| v >= crate::signatures::CKEY_PLAINTEXT_SIGNATURE_VERSION);
        if let (true, Some(conversation_id)) =
            (signs_the_key, key_change.conversation_id.as_deref())
        {
            let sequence_id = parse_event_sequence_id(key_change);
            self.record_verified_key(conversation_id, version, key, sequence_id);
            self.record_encryption_start_event(
                conversation_id,
                sequence_id,
                parse_event_created_at_msec(key_change),
                Some(version),
            );
        }
    }

    /// Cache the key a prepare call of this instance made for
    /// `conversation_id` at `version`, so the calls that follow encrypt
    /// under it and decrypt what comes back under it.
    pub(super) fn cache_prepared_key(
        &self,
        conversation_id: &str,
        version: &str,
        key: &XChatConversationKey,
    ) {
        if let Ok(version) = version.parse::<u64>() {
            self.cache_conversation_key(conversation_id, version, key, true, None);
        }
    }

    /// The newest send-eligible cached key of the conversation
    /// `conversation_id`, in the form the cache files it by, with its version:
    /// the key sends use.
    pub(super) fn newest_cached_key(&self, conversation_id: &str) -> Option<CachedConversationKey> {
        if !self.cache_keys.load(Ordering::Relaxed) {
            return None;
        }
        let (version, key) = {
            let cache = self
                .conversation_key_cache
                .read()
                .unwrap_or_else(|e| e.into_inner());
            let (version, entry) = cache
                .get(conversation_id)?
                .iter()
                .rev()
                .find(|(_, entry)| entry.send_eligible)?;
            (*version, entry.key.clone())
        };
        let high_water = self
            .conversation_key_high_water
            .read()
            .unwrap_or_else(|e| e.into_inner());
        if high_water
            .get(conversation_id)
            .is_some_and(|&hw| version < hw)
        {
            return None;
        }
        Some(CachedConversationKey { version, key })
    }

    /// The cached key of `conversation_id` at key version `version`. Used by
    /// the decrypt path when the caller's key map lacks that version.
    pub(super) fn cached_key_for(
        &self,
        conversation_id: &str,
        version: &str,
    ) -> Option<XChatConversationKey> {
        self.cached_keys_at(conversation_id, version)
            .into_iter()
            .next()
    }

    /// Every key cached for `conversation_id` at key version `version`: the
    /// version's key, then its alternates. Used by the decrypt path on what
    /// the version's key does not open.
    pub(super) fn cached_keys_at(
        &self,
        conversation_id: &str,
        version: &str,
    ) -> Vec<XChatConversationKey> {
        if !self.cache_keys.load(Ordering::Relaxed) {
            return Vec::new();
        }
        // A version is looked up as events carry it, so one written another
        // way than its number reads (a leading zero, a sign) matches none.
        let Some(number) = version
            .parse::<u64>()
            .ok()
            .filter(|number| number.to_string() == version)
        else {
            return Vec::new();
        };
        let cache = self
            .conversation_key_cache
            .read()
            .unwrap_or_else(|e| e.into_inner());
        cache
            .get(canonical_event_conversation_id(conversation_id).as_ref())
            .and_then(|versions| versions.get(&number))
            .map(|entry| {
                std::iter::once(&entry.key)
                    .chain(&entry.alternates)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Every cached key of `conversation_id`, by key version: the key map a
    /// decrypt call takes, for a caller that passes none.
    pub(super) fn cached_keys_of(
        &self,
        conversation_id: &str,
    ) -> HashMap<String, XChatConversationKey> {
        if !self.cache_keys.load(Ordering::Relaxed) {
            return HashMap::new();
        }
        let cache = self
            .conversation_key_cache
            .read()
            .unwrap_or_else(|e| e.into_inner());
        cache
            .get(canonical_event_conversation_id(conversation_id).as_ref())
            .map(|versions| {
                versions
                    .iter()
                    .map(|(version, entry)| (version.to_string(), entry.key.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Record an observed encrypted event (verified KeyChange, verified
    /// encrypted message, or `add_conversation_keys` record) in the
    /// conversation's encryption start boundary. Boundaries only move earlier
    /// as older encrypted history is observed.
    pub(super) fn record_encryption_start_event(
        &self,
        conversation_id: &str,
        seq: Option<i64>,
        ts: Option<i64>,
        version: Option<&str>,
    ) {
        let canonical = canonical_event_conversation_id(conversation_id);
        if canonical.is_empty() {
            return;
        }
        let mut starts = self
            .conversation_encryption_start
            .write()
            .unwrap_or_else(|e| e.into_inner());
        starts
            .entry(canonical.into_owned())
            .or_default()
            .observe_event(seq, ts, version);
    }

    /// Compute the effective encryption start boundary for `conversation_id`
    /// combining stored observed events, any batch observed events, stored
    /// high-water / cached keys, and any caller-supplied key versions for this
    /// call.
    pub(super) fn encryption_start_for(
        &self,
        conversation_id: &str,
        batch_event_start: Option<&EncryptionStart>,
        supplied_key_versions: Option<&[&str]>,
    ) -> EncryptionStart {
        let canonical = canonical_event_conversation_id(conversation_id);
        let mut start = self
            .conversation_encryption_start
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(canonical.as_ref())
            .cloned()
            .unwrap_or_default();
        if let Some(batch) = batch_event_start {
            start.merge(batch);
        }

        // Merge key-only sources after observed events so any version already
        // anchored by an observed KeyChange or encrypted event uses that
        // event's authoritative position instead of falling back to key-only.
        if let Some(&hw) = self
            .conversation_key_high_water
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(canonical.as_ref())
        {
            start.observe_key_only_version(&hw.to_string());
        }
        if self.cache_keys.load(Ordering::Relaxed) {
            let cache = self
                .conversation_key_cache
                .read()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(versions) = cache.get(canonical.as_ref()) {
                for version in versions.keys() {
                    start.observe_key_only_version(&version.to_string());
                }
            }
        }
        if let Some(supplied) = supplied_key_versions {
            for version in supplied {
                start.observe_key_only_version(version);
            }
        }
        start
    }
}
