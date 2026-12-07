//! The conversation-key cache: what enters it and how calls read it.
//!
//! The cache keeps every key it is given per conversation, by key version,
//! under the id [`canonical_event_conversation_id`] files a conversation by.
//! Verified v6+ key changes and keys this instance prepared enter as
//! send-eligible; historical pre-v6 key changes enter for decryption only.
//! Sends use a conversation's newest send-eligible key; decrypts use the key
//! at the version an event names.

use super::*;
use std::sync::atomic::Ordering;

impl ChatCore {
    /// File `key` as the key of `conversation_id` at `version`, while the
    /// cache is on. A decrypt-only insert never downgrades an already
    /// send-eligible entry at the same version.
    fn cache_conversation_key(
        &self,
        conversation_id: &str,
        version: u64,
        key: &XChatConversationKey,
        send_eligible: bool,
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
                .and_modify(|existing| {
                    if send_eligible || !existing.send_eligible {
                        existing.key = key.clone();
                    }
                    existing.send_eligible |= send_eligible;
                })
                .or_insert_with(|| CachedKeyEntry {
                    key: key.clone(),
                    send_eligible,
                });
        }
    }

    /// Record a key change of `conversation_id` whose signature verified
    /// over `key` at `version`: the conversation's verified high-water
    /// version never goes below it, and the key is cached as send-eligible.
    /// A version that is not a number records nothing.
    pub(super) fn record_verified_key(
        &self,
        conversation_id: &str,
        version: &str,
        key: &XChatConversationKey,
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
            self.cache_conversation_key(&conversation_id, number, key, true);
        }
    }

    /// Cache a historical pre-v6 key for `conversation_id` at `version` for
    /// decryption only. It never advances the verified high-water version and
    /// is never selected by [`Self::newest_cached_key`].
    pub(super) fn cache_decrypt_only_key(
        &self,
        conversation_id: &str,
        version: &str,
        key: &XChatConversationKey,
    ) {
        let Ok(number) = version.parse::<u64>() else {
            return;
        };
        if number.to_string() == version {
            self.cache_conversation_key(conversation_id, number, key, false);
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
            self.record_verified_key(conversation_id, version, key);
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
            self.cache_conversation_key(conversation_id, version, key, true);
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
        if !self.cache_keys.load(Ordering::Relaxed) {
            return None;
        }
        let number = version.parse::<u64>().ok()?;
        // A version is looked up as events carry it, so one written another
        // way than its number reads (a leading zero, a sign) matches none.
        if number.to_string() != version {
            return None;
        }
        let cache = self
            .conversation_key_cache
            .read()
            .unwrap_or_else(|e| e.into_inner());
        cache
            .get(canonical_event_conversation_id(conversation_id).as_ref())?
            .get(&number)
            .map(|entry| entry.key.clone())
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

    /// Whether this instance already knows `conversation_id` to be encrypted:
    /// either a verified conversation-key high-water mark or a cached key is
    /// stored for it.
    pub(super) fn is_known_encrypted_conversation(&self, conversation_id: &str) -> bool {
        let canonical = canonical_event_conversation_id(conversation_id);
        let has_high_water = self
            .conversation_key_high_water
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(canonical.as_ref());
        if has_high_water {
            return true;
        }
        if !self.cache_keys.load(Ordering::Relaxed) {
            return false;
        }
        self.conversation_key_cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(canonical.as_ref())
            .is_some_and(|versions| !versions.is_empty())
    }
}
