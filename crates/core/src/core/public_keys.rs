//! Other users' public keys: adding the records the X API returns to the
//! stored signing keys, saying whose keys a call was missing, reading the
//! keys a key change encrypts to from the store, and the hook that fetches
//! what is missing.
//!
//! The store is the signing-key store: an entry holds a user's signing key
//! and identity key at one key version, so it verifies that user's events
//! and, once its identity binding verifies, says which key to encrypt a
//! conversation key to.

use super::conversation::compare_key_versions;
use super::*;
use crate::params::GroupMembersRemoveParams;
use std::borrow::Cow;

/// How long a lookup of a user's public keys that did not bring the key it
/// was made for is remembered, in milliseconds. Until then
/// [`ChatCore::missing_public_keys`] and
/// [`ChatCore::missing_public_keys_for`] leave that key out, so a hook is
/// not called again for a key it cannot find.
pub const PUBLIC_KEYS_RETRY_MS: u64 = 60_000;

/// A hook that fetches users' public keys: given user ids, it returns each
/// user's records from `GET /2/users/{id}/public_keys`, by user id. A user
/// it has nothing for is left out.
pub type ResolvePublicKeys =
    std::sync::Arc<dyn Fn(&[String]) -> HashMap<String, Vec<PublicKeyRecord>> + Send + Sync>;

/// The public-key lookups made and not yet answered: a user and the key
/// version an event named, or `None` for any key of the user, with the time
/// on the core's clock until which the lookup is not repeated.
pub(super) type PublicKeyLookups = HashMap<(String, Option<String>), u64>;

/// A prepare call that makes a conversation key and encrypts it to its
/// members' identity keys, with its params.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum KeyChangeCall<'a> {
    /// [`ChatCore::prepare_conversation_key_change`].
    ConversationKeyChange(&'a ConversationKeyChangeParams),
    /// [`ChatCore::prepare_group_create`].
    GroupCreate(&'a GroupCreateParams),
    /// [`ChatCore::prepare_group_members_change`].
    GroupMembersChange(&'a GroupMembersChangeParams),
    /// [`ChatCore::prepare_group_members_remove`].
    GroupMembersRemove(&'a GroupMembersRemoveParams),
}

impl<'a> KeyChangeCall<'a> {
    /// The public keys the call passes.
    fn public_keys(self) -> &'a [PublicKeyInput] {
        match self {
            Self::ConversationKeyChange(params) => &params.public_keys,
            Self::GroupCreate(params) => &params.public_keys,
            Self::GroupMembersChange(params) => &params.public_keys,
            Self::GroupMembersRemove(params) => &params.public_keys,
        }
    }
}

impl ChatCore {
    /// Add users' public keys to the stored signing keys, as
    /// [`Self::add_signing_keys`] adds entries: `records` holds, by user id,
    /// the records `GET /2/users/{id}/public_keys` returns for that user.
    ///
    /// The decrypt calls verify with the stored keys when they are passed
    /// none, and the prepare calls that encrypt a new conversation key
    /// ([`KeyChangeCall`]) read their members' identity keys from them when
    /// they are passed no public keys. A record without a key version, an
    /// identity key or a signing key is left out.
    pub fn add_public_keys(&self, records: &HashMap<String, Vec<PublicKeyRecord>>) {
        let entries: Vec<SigningKeyEntry> = records
            .iter()
            .filter(|(user_id, _)| !user_id.is_empty())
            .flat_map(|(user_id, records)| {
                records
                    .iter()
                    .filter(|record| {
                        !record.public_key_version.is_empty()
                            && !record.public_key.is_empty()
                            && !record.signing_public_key.is_empty()
                    })
                    .map(move |record| {
                        let mut entry = SigningKeyEntry::new(
                            user_id.as_str(),
                            record.public_key_version.as_str(),
                            record.signing_public_key.as_str(),
                            record.public_key.as_str(),
                            record.identity_public_key_signature.as_str(),
                        );
                        if !record.connected_apps.is_empty() {
                            entry.connected_apps = Some(record.connected_apps.clone());
                        }
                        entry.connected_apps_version = record.connected_apps_version.clone();
                        entry.connected_apps_binding_signature =
                            record.connected_apps_binding_signature.clone();
                        entry
                    })
            })
            .collect();
        self.add_signing_keys(&entries);
    }

    /// The users whose public keys `result` was missing: the sender of each
    /// event in its `missing_signing_keys`, once each, in batch order. Fetch
    /// their keys (`GET /2/users/{id}/public_keys`), add them with
    /// [`Self::add_public_keys`], and decrypt the batch again.
    ///
    /// A key this call returned a user for is not asked for again for
    /// [`PUBLIC_KEYS_RETRY_MS`]: a lookup that did not bring the key is not
    /// repeated with every batch. A key that arrives is no longer missing,
    /// and a key version not asked for before is asked for at once.
    pub fn missing_public_keys(&self, result: &DecryptEventsResult) -> Vec<String> {
        let mut by_index: Vec<(&usize, &MissingSigningKey)> =
            result.missing_signing_keys.iter().collect();
        by_index.sort_by_key(|(index, _)| **index);
        let missing: Vec<MissingSigningKey> =
            by_index.into_iter().map(|(_, key)| key.clone()).collect();
        self.missing_public_keys_among(&missing)
    }

    /// [`Self::missing_public_keys`] for the entries of a result's
    /// `missing_signing_keys`, in batch order.
    pub fn missing_public_keys_among(&self, missing: &[MissingSigningKey]) -> Vec<String> {
        self.users_to_look_up(
            missing
                .iter()
                .filter(|key| !key.user_id.is_empty())
                .map(|key| (key.user_id.clone(), Some(key.public_key_version.clone()))),
        )
    }

    /// The users whose public keys `call` would be missing: the members it
    /// encrypts its key to who have no stored key with a valid identity
    /// binding. Empty when the call passes its public keys. Fetch their
    /// keys, add them with [`Self::add_public_keys`], then make the call.
    ///
    /// As with [`Self::missing_public_keys`], a user this call returned is
    /// not returned again for [`PUBLIC_KEYS_RETRY_MS`] while the store still
    /// has no key for that user.
    pub fn missing_public_keys_for(&self, call: KeyChangeCall<'_>) -> Vec<String> {
        if !call.public_keys().is_empty() {
            return Vec::new();
        }
        if self.client_app_id().is_some() {
            let KeyChangeCall::ConversationKeyChange(params) = call else {
                return Vec::new();
            };
            let members = self.connected_app_key_change_users(params);
            if members.is_empty() {
                return Vec::new();
            }
            let (_, without) = self.stored_public_keys(&members);
            return self.users_to_look_up(without.into_iter().map(|user_id| (user_id, None)));
        }
        let members = self.key_change_members(call);
        let (_, without) = self.stored_public_keys(&members);
        self.users_to_look_up(without.into_iter().map(|user_id| (user_id, None)))
    }

    /// Set the hook that fetches users' public keys, or remove it with
    /// `None`. With a hook set:
    ///
    /// - [`Self::decrypt_events`], when it is passed no signing keys, calls
    ///   the hook for [`Self::missing_public_keys`] of its result, adds
    ///   what it returns, and decrypts the batch once more.
    /// - The prepare calls of [`KeyChangeCall`], when they are passed no
    ///   public keys, call it for [`Self::missing_public_keys_for`] the
    ///   call and add what it returns before they read the stored keys.
    ///
    /// Setting a hook turns the key cache on ([`Self::set_cache_keys`]);
    /// turn it off again afterwards to keep it off. The hook runs on the
    /// calling thread, with no lock of this instance held.
    pub fn set_resolve_public_keys(&self, hook: Option<ResolvePublicKeys>) {
        let set = hook.is_some();
        *self
            .resolve_public_keys
            .write()
            .unwrap_or_else(|e| e.into_inner()) = hook;
        if set {
            self.set_cache_keys(true);
        }
    }

    /// The hook [`Self::set_resolve_public_keys`] set.
    pub(super) fn public_keys_hook(&self) -> Option<ResolvePublicKeys> {
        self.resolve_public_keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The public keys `call` encrypts its key to: the keys it passes, or,
    /// when it passes none, the stored keys of its members, fetched first by
    /// the hook when one is set. A call that passes none and names no
    /// members gets its empty keys back, and reports them as it always has.
    pub(super) fn key_change_public_keys<'a>(
        &self,
        call: KeyChangeCall<'a>,
    ) -> Result<Cow<'a, [PublicKeyInput]>, SdkError> {
        let passed = call.public_keys();
        if !passed.is_empty() {
            return Ok(self.enrich_public_keys_with_stored_connected_apps(passed));
        }
        let members = self.key_change_members(call);
        if members.is_empty() {
            return Ok(Cow::Borrowed(passed));
        }
        if let Some(resolve) = self.public_keys_hook() {
            let missing = self.missing_public_keys_for(call);
            if !missing.is_empty() {
                self.add_public_keys(&resolve(&missing));
            }
        }
        let (public_keys, without) = self.stored_public_keys(&members);
        if !without.is_empty() {
            return Err(SdkError::InvalidInput(format!(
                "public_keys is empty and no public keys are stored for user(s) {}: pass \
                 public_keys, or add those users' keys with add_public_keys",
                without.join(", ")
            )));
        }
        Ok(Cow::Owned(public_keys))
    }

    /// The users whose public keys a connected-app send or read receipt would
    /// be missing: the participants of the 1:1 conversation (or the explicit
    /// `sender_id` when given) who have no stored key with a valid identity
    /// binding. Empty when not in connected-app mode or when the conversation
    /// is not a non-self 1:1.
    pub fn missing_public_keys_for_send(
        &self,
        conversation_id: Option<&str>,
        target_event: Option<&str>,
        sender_id: Option<&str>,
    ) -> Vec<String> {
        if self.client_app_id().is_none() {
            return Vec::new();
        }
        let conv_id: Cow<'_, str> = match conversation_id.filter(|s| !s.is_empty()) {
            Some(id) => Cow::Borrowed(id),
            None => match target_event
                .filter(|s| !s.is_empty())
                .and_then(|b64| Self::parse_event_b64(b64).ok())
                .and_then(|ev| ev.conversation_id)
                .filter(|s| !s.is_empty())
            {
                Some(id) => Cow::Owned(id),
                None => return Vec::new(),
            },
        };
        let explicit = sender_id.filter(|s| !s.is_empty());
        let Some((p1, p2)) = resolve_one_to_one_pair(&conv_id, explicit) else {
            return Vec::new();
        };
        if p1 == p2 {
            return Vec::new();
        }
        let needed: Vec<String> = match explicit {
            Some(s) if s == p1 || s == p2 => vec![s.to_string()],
            Some(_) => return Vec::new(),
            None => vec![p1, p2],
        };
        let (_, without) = self.stored_public_keys(&needed);
        self.users_to_look_up(without.into_iter().map(|user_id| (user_id, None)))
    }

    /// Resolve which participant a connected-app send or read receipt acts on
    /// behalf of using stored public keys (and the synchronous
    /// `resolve_public_keys` hook when set).
    pub(super) fn resolve_connected_app_sender_from_store(
        &self,
        p1: &str,
        p2: &str,
        client_app_id: &str,
        owner_id: &str,
        explicit_sender: Option<&str>,
    ) -> Result<String, SdkError> {
        let needed: Vec<String> = match explicit_sender {
            Some(s) => vec![s.to_string()],
            None => vec![p1.to_string(), p2.to_string()],
        };
        if let Some(resolve) = self.public_keys_hook() {
            let (_, without) = self.stored_public_keys(&needed);
            let missing = self.users_to_look_up(without.into_iter().map(|user_id| (user_id, None)));
            if !missing.is_empty() {
                self.add_public_keys(&resolve(&missing));
            }
        }
        let stored = self
            .signing_key_cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        let latest_bound_entry = |user_id: &str| -> Option<&SigningKeyEntry> {
            stored
                .iter()
                .filter(|entry| {
                    entry.user_id == user_id
                        && self
                            .verify_key_binding(
                                &entry.identity_public_key,
                                &entry.public_key,
                                &entry.identity_public_key_signature,
                            )
                            .unwrap_or(false)
                })
                .max_by(|a, b| compare_key_versions(&a.public_key_version, &b.public_key_version))
        };

        let mut missing_users = Vec::new();
        for uid in &needed {
            if latest_bound_entry(uid).is_none() {
                missing_users.push(uid.as_str());
            }
        }
        if !missing_users.is_empty() {
            return Err(SdkError::InvalidInput(format!(
                "Missing public keys for participant(s) {} in connected-app mode: \
                 load participants' public keys via add_public_keys or use an async call with \
                 resolve_public_keys",
                missing_users.join(", ")
            )));
        }

        let authorizes_app = |user_id: &str| -> bool {
            let Some(entry) = latest_bound_entry(user_id) else {
                return false;
            };
            entry.connected_apps.iter().flatten().any(|app| {
                app.client_app_id == client_app_id
                    && app.owner_id == owner_id
                    && crate::pipeline::validate_user_id("connected_apps owner_id", &app.owner_id)
                        .is_ok()
                    && crate::pipeline::validate_key_version(
                        "connected_apps public_key_version",
                        &app.public_key_version,
                    )
                    .is_ok()
                    && self.connected_app_binding_valid(app)
            })
        };

        if let Some(sender) = explicit_sender {
            if !authorizes_app(sender) {
                return Err(SdkError::InvalidInput(format!(
                    "sender_id '{sender}' does not list connected app '{client_app_id}' \
                     with a valid key binding for owner '{owner_id}'"
                )));
            }
            return Ok(sender.to_string());
        }

        let mut matches: Vec<&str> = Vec::new();
        for participant in [p1, p2] {
            if participant != owner_id && authorizes_app(participant) {
                matches.push(participant);
            }
        }
        match matches.as_slice() {
            [only] => Ok((*only).to_string()),
            [] => Err(SdkError::InvalidInput(format!(
                "Neither participant in conversation '{p1}:{p2}' authorizes connected app \
                 '{client_app_id}' for owner '{owner_id}'"
            ))),
            [first, second] => Err(SdkError::InvalidInput(format!(
                "Both participants ('{first}' and '{second}') authorize connected app \
                 '{client_app_id}': pass sender_id to choose which account to send as"
            ))),
            _ => unreachable!(),
        }
    }

    /// Whether a connected app's signing key vouches for its identity key.
    pub(super) fn connected_app_binding_valid(&self, app: &ConnectedApp) -> bool {
        !app.owner_id.is_empty()
            && !app.public_key.is_empty()
            && !app.public_key_version.is_empty()
            && !app.signing_public_key.is_empty()
            && !app.identity_public_key_signature.is_empty()
            && self
                .verify_key_binding(
                    &app.public_key,
                    &app.signing_public_key,
                    &app.identity_public_key_signature,
                )
                .unwrap_or(false)
    }

    /// Fill in `connected_apps` on slim [`PublicKeyInput`] entries that omit
    /// them (`None`), using bound stored entries for those users when present.
    ///
    /// Entries that explicitly carry `connected_apps: Some(_)` are left as
    /// passed so callers retain full control when they pass connected apps
    /// directly.
    pub(super) fn enrich_public_keys_with_stored_connected_apps<'a>(
        &self,
        passed: &'a [PublicKeyInput],
    ) -> Cow<'a, [PublicKeyInput]> {
        if !passed.iter().any(|pk| pk.connected_apps.is_none()) {
            return Cow::Borrowed(passed);
        }
        let stored = self
            .signing_key_cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if stored.is_empty() {
            return Cow::Borrowed(passed);
        }
        let mut enriched_any = false;
        let enriched: Vec<PublicKeyInput> = passed
            .iter()
            .map(|pk| {
                if pk.connected_apps.is_some() {
                    return pk.clone();
                }
                let bound_for_user = |entry: &&SigningKeyEntry| {
                    entry.user_id == pk.user_id
                        && self
                            .verify_key_binding(
                                &entry.identity_public_key,
                                &entry.public_key,
                                &entry.identity_public_key_signature,
                            )
                            .unwrap_or(false)
                };
                // Prefer the exact key version passed; otherwise fall back to
                // the highest stored bound version for this user.
                let matched = stored
                    .iter()
                    .find(|entry| {
                        entry.public_key_version == pk.public_key_version && bound_for_user(entry)
                    })
                    .or_else(|| {
                        stored.iter().filter(bound_for_user).max_by(|a, b| {
                            compare_key_versions(&a.public_key_version, &b.public_key_version)
                        })
                    });
                let mut out = pk.clone();
                if let Some(entry) = matched {
                    if let Some(apps) = entry.connected_apps.as_ref().filter(|a| !a.is_empty()) {
                        out.connected_apps = Some(apps.clone());
                        enriched_any = true;
                    }
                }
                out
            })
            .collect();
        if enriched_any {
            Cow::Owned(enriched)
        } else {
            Cow::Borrowed(passed)
        }
    }

    /// The users `call` encrypts its key to when it passes no public keys:
    /// the members its params name, once each.
    fn key_change_members(&self, call: KeyChangeCall<'_>) -> Vec<String> {
        let named: Vec<&[String]> = match call {
            KeyChangeCall::ConversationKeyChange(params) if params.member_ids.is_empty() => {
                return self.one_to_one_users(params);
            }
            KeyChangeCall::ConversationKeyChange(params) => vec![params.member_ids.as_slice()],
            KeyChangeCall::GroupCreate(params) => {
                vec![params.member_ids.as_slice(), params.admin_ids.as_slice()]
            }
            KeyChangeCall::GroupMembersChange(params) => vec![
                params.current_member_ids.as_slice(),
                params.new_member_ids.as_slice(),
            ],
            KeyChangeCall::GroupMembersRemove(params) => {
                vec![params.remaining_member_ids.as_slice()]
            }
        };
        let mut members: Vec<String> = Vec::new();
        for user_id in named.into_iter().flatten() {
            if !user_id.is_empty() && !members.contains(user_id) {
                members.push(user_id.clone());
            }
        }
        members
    }

    /// The two distinct participants of a non-self 1:1 key change in
    /// connected-app mode; empty for groups, self-DMs, or incomplete inputs.
    pub(super) fn connected_app_key_change_users(
        &self,
        params: &ConversationKeyChangeParams,
    ) -> Vec<String> {
        let explicit_sender = params.sender_id.as_deref().filter(|s| !s.is_empty());
        if let Some(conv_id) = params
            .conversation_id
            .as_deref()
            .filter(|id| !id.is_empty())
        {
            return match resolve_one_to_one_pair(conv_id, explicit_sender) {
                Some((p1, p2)) if p1 != p2 => vec![p1, p2],
                _ => Vec::new(),
            };
        }
        let is_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        let mut distinct: Vec<String> = Vec::new();
        for id in &params.member_ids {
            if is_digits(id) && !distinct.contains(id) {
                distinct.push(id.clone());
            }
        }
        if distinct.len() == 2 {
            let (p1, p2) = if (distinct[0].len(), distinct[0].as_str())
                <= (distinct[1].len(), distinct[1].as_str())
            {
                (distinct[0].clone(), distinct[1].clone())
            } else {
                (distinct[1].clone(), distinct[0].clone())
            };
            vec![p1, p2]
        } else {
            Vec::new()
        }
    }

    /// The two users of the one-to-one conversation a key change names by
    /// its id, in any form the call accepts; none for a group's id, no id,
    /// or an id that needs a sender this instance cannot resolve.
    fn one_to_one_users(&self, params: &ConversationKeyChangeParams) -> Vec<String> {
        if self.client_app_id().is_some() {
            return self.connected_app_key_change_users(params);
        }
        let Some(conversation_id) = params
            .conversation_id
            .as_deref()
            .filter(|id| !id.is_empty())
        else {
            return Vec::new();
        };
        let Ok(sender_id) = self.resolve_sender_id(params.sender_id.as_deref()) else {
            return Vec::new();
        };
        let is_user_id = |id: &str| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit());
        let canonical = crate::pipeline::canonical_conversation_id(conversation_id, &sender_id);
        match canonical.split_once(':') {
            Some((first, second)) if is_user_id(first) && is_user_id(second) => {
                vec![first.to_string(), second.to_string()]
            }
            _ => Vec::new(),
        }
    }

    /// The stored public keys of `user_ids` whose identity binding verifies,
    /// every key version of each, and the users among them with none.
    pub(super) fn stored_public_keys(
        &self,
        user_ids: &[String],
    ) -> (Vec<PublicKeyInput>, Vec<String>) {
        let stored = self
            .signing_key_cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut public_keys = Vec::new();
        let mut without = Vec::new();
        for user_id in user_ids {
            let held = public_keys.len();
            for entry in stored.iter().filter(|entry| &entry.user_id == user_id) {
                // An identity key is only encrypted to once the signing key
                // it came with vouches for it, as verification requires.
                let bound = self
                    .verify_key_binding(
                        &entry.identity_public_key,
                        &entry.public_key,
                        &entry.identity_public_key_signature,
                    )
                    .unwrap_or(false);
                if bound {
                    let mut input = PublicKeyInput::new(
                        user_id.as_str(),
                        entry.identity_public_key.as_str(),
                        entry.public_key_version.as_str(),
                    );
                    if let Some(apps) = entry.connected_apps.as_ref().filter(|a| !a.is_empty()) {
                        input.connected_apps = Some(apps.clone());
                    }
                    public_keys.push(input);
                }
            }
            if public_keys.len() == held {
                without.push(user_id.clone());
            }
        }
        (public_keys, without)
    }

    /// The users to look up now for `needs`, each a user and the key version
    /// needed (`None` for any key): the users of the needs no lookup is
    /// remembered for, once each, in order. Each of those needs is then
    /// remembered for [`PUBLIC_KEYS_RETRY_MS`].
    fn users_to_look_up(
        &self,
        needs: impl IntoIterator<Item = (String, Option<String>)>,
    ) -> Vec<String> {
        self.users_to_look_up_at(needs, crate::clock::now_ms())
    }

    /// [`Self::users_to_look_up`] at the time `now` on the core's clock.
    pub(super) fn users_to_look_up_at(
        &self,
        needs: impl IntoIterator<Item = (String, Option<String>)>,
        now: u64,
    ) -> Vec<String> {
        let mut lookups = self
            .public_key_lookups
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        lookups.retain(|_, until| *until > now);
        let mut users: Vec<String> = Vec::new();
        for need in needs {
            if lookups.contains_key(&need) {
                continue;
            }
            if !users.contains(&need.0) {
                users.push(need.0.clone());
            }
            lookups.insert(need, now.saturating_add(PUBLIC_KEYS_RETRY_MS));
        }
        users
    }

    /// Clear any remembered negative-lookup cooldown entries for `user_ids`
    /// so subsequent lookups (such as `recover_send(RecipientKeyChanged)`)
    /// fetch fresh keys immediately.
    pub(super) fn clear_public_key_lookups(&self, user_ids: &[String]) {
        if user_ids.is_empty() {
            return;
        }
        let mut lookups = self
            .public_key_lookups
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        lookups.retain(|(uid, _), _| !user_ids.iter().any(|target| target == uid));
    }
}

/// Split a conversation id into its two sorted numeric 1:1 participant user
/// ids, allowing a bare numeric recipient id only when `explicit_sender` is
/// also a numeric user id.
pub(super) fn resolve_one_to_one_pair(
    conversation_id: &str,
    explicit_sender: Option<&str>,
) -> Option<(String, String)> {
    if let Some(pair) = one_to_one_participants(conversation_id) {
        return Some(pair);
    }
    let is_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if is_digits(conversation_id) {
        if let Some(sender) = explicit_sender.filter(|s| is_digits(s)) {
            return if (sender.len(), sender) <= (conversation_id.len(), conversation_id) {
                Some((sender.to_string(), conversation_id.to_string()))
            } else {
                Some((conversation_id.to_string(), sender.to_string()))
            };
        }
    }
    None
}
