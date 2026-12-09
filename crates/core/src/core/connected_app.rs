//! Connected-app mode resolution for non-self 1:1 and group sends, actions,
//! key changes, and key-rotation recovery.

use super::conversation::compare_key_versions;
use super::*;
use crate::params::RecoverSendParams;
use std::borrow::Cow;

/// Whether `conversation_id` names a group conversation (`g<digits>`).
pub(super) fn is_group_conversation_id(conversation_id: &str) -> bool {
    conversation_id
        .strip_prefix('g')
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

/// Resolved connected-app signing context for an outgoing event.
pub(crate) struct ResolvedConnectedApp {
    pub(super) client_app_id: String,
    pub(super) owner_id: String,
}

impl ResolvedConnectedApp {
    pub(super) fn as_signing(&self) -> crate::pipeline::ConnectedAppSigning<'_> {
        crate::pipeline::ConnectedAppSigning {
            client_app_id: &self.client_app_id,
            owner_id: &self.owner_id,
        }
    }
}

/// Resolved sender, canonical conversation id, participant keys, and optional
/// connected-app signing context for a conversation key change.
pub(super) struct ResolvedKeyChange<'a> {
    pub(super) sender_id: String,
    pub(super) conversation_id: String,
    pub(super) public_keys: Cow<'a, [PublicKeyInput]>,
    pub(super) connected_app: Option<ResolvedConnectedApp>,
}

impl ChatCore {
    /// Read the session app owner id and validate an optional explicit
    /// `sender_id` override (which can never be the app owner).
    pub(super) fn connected_app_owner_and_sender<'a>(
        &self,
        param_sender: Option<&'a str>,
    ) -> Result<(String, Option<&'a str>), SdkError> {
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
        let explicit_sender = param_sender.filter(|v| !v.is_empty());
        if let Some(sender) = explicit_sender {
            crate::pipeline::validate_user_id("sender_id", sender)?;
            if sender == owner_id {
                return Err(SdkError::InvalidInput(format!(
                    "sender_id '{sender}' cannot be the app owner '{owner_id}' in connected-app \
                     mode: use a normal session (without clientAppId) to act as that user"
                )));
            }
        }
        Ok((owner_id, explicit_sender))
    }

    /// Parse a non-self 1:1 conversation id for connected-app mode and verify
    /// that any explicit `sender_id` is one of its two participants.
    pub(super) fn parse_connected_app_one_to_one_id(
        conv_id: &str,
        explicit_sender: Option<&str>,
        action: &str,
    ) -> Result<(String, String), SdkError> {
        let Some((p1, p2)) = super::public_keys::resolve_one_to_one_pair(conv_id, explicit_sender)
        else {
            let is_digits = !conv_id.is_empty() && conv_id.bytes().all(|b| b.is_ascii_digit());
            if is_digits {
                return Err(SdkError::InvalidInput(format!(
                    "conversation_id '{conv_id}' must be a 1:1 pair ('userA:userB' or \
                     'userA-userB') in connected-app mode so the SDK can identify both participants"
                )));
            }
            return Err(SdkError::InvalidInput(format!(
                "Connected apps cannot {action} in conversation '{conv_id}': \
                 pass a non-self 1:1 pair ('userA:userB' or 'userA-userB') or a group id ('g…')"
            )));
        };
        if p1 == p2 {
            return Err(SdkError::InvalidInput(format!(
                "Connected apps cannot {action} in self-DM conversation '{conv_id}': \
                 connected-app mode only supports 1:1 conversations between two distinct users"
            )));
        }
        if let Some(sender) = explicit_sender {
            if sender != p1 && sender != p2 {
                return Err(SdkError::InvalidInput(format!(
                    "sender_id '{sender}' is not a participant of 1:1 conversation '{p1}:{p2}'"
                )));
            }
        }
        Ok((p1, p2))
    }

    fn validate_connected_app_member_ids(
        member_ids: &[String],
        p1: &str,
        p2: &str,
    ) -> Result<(), SdkError> {
        let mut distinct: Vec<&str> = Vec::new();
        for id in member_ids {
            if !id.is_empty() && !distinct.contains(&id.as_str()) {
                distinct.push(id.as_str());
            }
        }
        if distinct.len() != 2 || !distinct.contains(&p1) || !distinct.contains(&p2) {
            return Err(SdkError::InvalidInput(format!(
                "member_ids must match the two participants of 1:1 conversation '{p1}:{p2}' \
                 in connected-app mode"
            )));
        }
        Ok(())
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

    fn connected_app_authorizes(
        &self,
        app: &ConnectedApp,
        client_app_id: &str,
        owner_id: &str,
    ) -> bool {
        app.client_app_id == client_app_id
            && app.owner_id == owner_id
            && crate::pipeline::validate_user_id("connected_apps owner_id", &app.owner_id).is_ok()
            && crate::pipeline::validate_key_version(
                "connected_apps public_key_version",
                &app.public_key_version,
            )
            .is_ok()
            && self.connected_app_binding_valid(app)
    }

    fn pick_authorizing_member(
        candidates: &[&str],
        scope_label: &str,
        is_group: bool,
        client_app_id: &str,
        owner_id: &str,
        explicit_sender: Option<&str>,
        authorizes: impl Fn(&str) -> bool,
    ) -> Result<String, SdkError> {
        if let Some(sender) = explicit_sender {
            if !authorizes(sender) {
                return Err(SdkError::InvalidInput(format!(
                    "sender_id '{sender}' does not list connected app '{client_app_id}' \
                     with a valid key binding for owner '{owner_id}'"
                )));
            }
            return Ok(sender.to_string());
        }

        let mut matches: Vec<&str> = Vec::new();
        let mut owner_self_authorized = false;
        for &participant in candidates {
            if matches.contains(&participant) {
                continue;
            }
            if authorizes(participant) {
                if participant == owner_id {
                    owner_self_authorized = true;
                } else {
                    matches.push(participant);
                }
            }
        }
        match matches.as_slice() {
            [only] => Ok((*only).to_string()),
            [] if owner_self_authorized => Err(SdkError::InvalidInput(format!(
                "Cannot act as the app owner '{owner_id}' in connected-app mode for conversation \
                 '{scope_label}': use a normal session (without clientAppId) to act as that user"
            ))),
            [] if is_group => Err(SdkError::InvalidInput(format!(
                "No participant in group conversation '{scope_label}' authorizes connected app \
                 '{client_app_id}' for owner '{owner_id}'"
            ))),
            [] => Err(SdkError::InvalidInput(format!(
                "Neither participant in conversation '{scope_label}' authorizes connected app \
                 '{client_app_id}' for owner '{owner_id}'"
            ))),
            [first, second] if !is_group => Err(SdkError::InvalidInput(format!(
                "Both participants ('{first}' and '{second}') authorize connected app \
                 '{client_app_id}': pass sender_id to choose which account to act as"
            ))),
            _ => Err(SdkError::InvalidInput(format!(
                "Multiple participants in group conversation '{scope_label}' authorize connected \
                 app '{client_app_id}': pass sender_id to choose which account to act as"
            ))),
        }
    }

    fn pick_authorizing_participant(
        p1: &str,
        p2: &str,
        client_app_id: &str,
        owner_id: &str,
        explicit_sender: Option<&str>,
        authorizes: impl Fn(&str) -> bool,
    ) -> Result<String, SdkError> {
        Self::pick_authorizing_member(
            &[p1, p2],
            &format!("{p1}:{p2}"),
            false,
            client_app_id,
            owner_id,
            explicit_sender,
            authorizes,
        )
    }

    /// Validate that an explicit `sender_id` (used for group conversations in
    /// connected-app mode) has a stored bound public key authorizing
    /// `(client_app_id, owner_id)`, fetching via `resolve_public_keys` when set.
    pub(super) fn resolve_connected_app_explicit_sender_from_store(
        &self,
        sender_id: &str,
        client_app_id: &str,
        owner_id: &str,
    ) -> Result<String, SdkError> {
        let needed = vec![sender_id.to_string()];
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
        let entry = stored
            .iter()
            .filter(|entry| {
                entry.user_id == sender_id
                    && self
                        .verify_key_binding(
                            &entry.identity_public_key,
                            &entry.public_key,
                            &entry.identity_public_key_signature,
                        )
                        .unwrap_or(false)
            })
            .max_by(|a, b| compare_key_versions(&a.public_key_version, &b.public_key_version))
            .ok_or_else(|| {
                SdkError::InvalidInput(format!(
                    "Missing public keys for sender '{sender_id}' in connected-app mode: \
                     load the user's public keys via add_public_keys or use an async call with \
                     resolve_public_keys"
                ))
            })?;
        let authorized = entry
            .connected_apps
            .iter()
            .flatten()
            .any(|app| self.connected_app_authorizes(app, client_app_id, owner_id));
        if !authorized {
            return Err(SdkError::InvalidInput(format!(
                "sender_id '{sender_id}' does not list connected app '{client_app_id}' \
                 with a valid key binding for owner '{owner_id}'"
            )));
        }
        Ok(sender_id.to_string())
    }

    /// Resolve which participant a connected-app 1:1 call acts on behalf of
    /// using stored public keys (and the synchronous `resolve_public_keys`
    /// hook when set).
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

        let missing_users: Vec<&str> = needed
            .iter()
            .map(String::as_str)
            .filter(|uid| latest_bound_entry(uid).is_none())
            .collect();
        if !missing_users.is_empty() {
            return Err(SdkError::InvalidInput(format!(
                "Missing public keys for participant(s) {} in connected-app mode: \
                 load participants' public keys via add_public_keys or use an async call with \
                 resolve_public_keys",
                missing_users.join(", ")
            )));
        }

        Self::pick_authorizing_participant(
            p1,
            p2,
            client_app_id,
            owner_id,
            explicit_sender,
            |uid| {
                latest_bound_entry(uid).is_some_and(|entry| {
                    entry
                        .connected_apps
                        .iter()
                        .flatten()
                        .any(|app| self.connected_app_authorizes(app, client_app_id, owner_id))
                })
            },
        )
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
            return match super::public_keys::resolve_one_to_one_pair(conv_id, explicit_sender) {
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
            let pair = crate::pipeline::join_sorted_pair(&distinct[0], &distinct[1]);
            match one_to_one_participants(&pair) {
                Some((p1, p2)) => vec![p1, p2],
                None => Vec::new(),
            }
        } else {
            Vec::new()
        }
    }

    /// Validate and canonicalize a `recover_send(RecipientKeyChanged)` target
    /// in connected-app mode (non-self 1:1 or group).
    pub(super) fn connected_app_recovery_target(
        &self,
        trimmed: &str,
        params: &RecoverSendParams,
    ) -> Result<(String, Vec<String>), SdkError> {
        let (_owner_id, explicit_sender) =
            self.connected_app_owner_and_sender(params.sender_id.as_deref())?;
        if is_group_conversation_id(trimmed) {
            let mut participants: Vec<String> = if let Some(ids) =
                params.member_ids.as_ref().filter(|ids| !ids.is_empty())
            {
                ids.clone()
            } else if let Some(records) = params.public_keys.as_ref().filter(|m| !m.is_empty()) {
                let mut keys: Vec<String> = records.keys().cloned().collect();
                keys.sort();
                keys
            } else {
                return Err(SdkError::InvalidInput(format!(
                    "member_ids is required to recover from {} in group \
                     conversation '{trimmed}'",
                    params.problem.as_str()
                )));
            };
            if let Some(sender) = explicit_sender {
                if !participants.iter().any(|id| id == sender) {
                    participants.push(sender.to_string());
                }
            }
            let mut dedup = Vec::with_capacity(participants.len());
            for id in participants {
                if !id.is_empty() && !dedup.contains(&id) {
                    dedup.push(id);
                }
            }
            return Ok((trimmed.to_string(), dedup));
        }
        let (p1, p2) =
            Self::parse_connected_app_one_to_one_id(trimmed, explicit_sender, "recover keys")?;
        if let Some(ids) = params.member_ids.as_ref().filter(|ids| !ids.is_empty()) {
            Self::validate_connected_app_member_ids(ids, &p1, &p2)?;
        }
        Ok((format!("{p1}:{p2}"), vec![p1, p2]))
    }

    /// Participants of a connected-app key change whose passed `public_keys`
    /// omitted `connected_apps` (or whose explicit `sender_id` was absent from
    /// `public_keys`) and who have no stored bound key yet, filtered by the
    /// negative-lookup cooldown.
    pub(super) fn connected_app_missing_public_keys_for_passed_call(
        &self,
        call: KeyChangeCall<'_>,
    ) -> Vec<String> {
        let (passed, param_sender, group_conv_id) = match call {
            KeyChangeCall::ConversationKeyChange(params) => {
                if let Some(conv_id) = params
                    .conversation_id
                    .as_deref()
                    .filter(|id| is_group_conversation_id(id))
                {
                    (
                        params.public_keys.as_slice(),
                        params.sender_id.as_deref(),
                        Some(conv_id),
                    )
                } else {
                    return self.connected_app_missing_public_keys_for_passed(params);
                }
            }
            KeyChangeCall::GroupCreate(params) => (
                params.public_keys.as_slice(),
                params.sender_id.as_deref(),
                Some(params.conversation_id.as_str()),
            ),
            KeyChangeCall::GroupMembersChange(params) => (
                params.public_keys.as_slice(),
                params.sender_id.as_deref(),
                Some(params.conversation_id.as_str()),
            ),
            KeyChangeCall::GroupMembersRemove(params) => (
                params.public_keys.as_slice(),
                params.sender_id.as_deref(),
                Some(params.conversation_id.as_str()),
            ),
        };
        if !group_conv_id.is_some_and(is_group_conversation_id) {
            return Vec::new();
        }
        let explicit_sender = param_sender.filter(|s| !s.is_empty());
        if let Some(sender) = explicit_sender {
            if crate::pipeline::validate_user_id("sender_id", sender).is_err() {
                return Vec::new();
            }
            let owner_id = self
                .owner_user_id
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if owner_id.as_deref() == Some(sender) {
                return Vec::new();
            }
        }
        let enriched = self.enrich_public_keys_with_stored_connected_apps(passed);
        let best = latest_public_key_by_user(enriched.as_ref());
        let candidates: Vec<&str> = match explicit_sender {
            Some(sender) => vec![sender],
            None => {
                let mut ids = Vec::new();
                for pk in passed {
                    if !pk.user_id.is_empty() && !ids.contains(&pk.user_id.as_str()) {
                        ids.push(pk.user_id.as_str());
                    }
                }
                ids
            }
        };
        let missing_connected_apps: Vec<String> = candidates
            .into_iter()
            .filter(|uid| {
                best.get(uid)
                    .and_then(|pk| pk.connected_apps.as_ref())
                    .is_none()
            })
            .map(str::to_string)
            .collect();
        if missing_connected_apps.is_empty() {
            return Vec::new();
        }
        let (_, without) = self.stored_public_keys(&missing_connected_apps);
        self.users_to_look_up(without.into_iter().map(|uid| (uid, None)))
    }

    /// Resolve participant keys and the acted-for user for a group key-change
    /// call (`prepare_conversation_key_change` on `g…`, `prepare_group_create`,
    /// `prepare_group_members_change`, `prepare_group_members_remove`) in
    /// connected-app mode.
    pub(super) fn resolve_connected_app_group_key_change<'a>(
        &self,
        conversation_id: &str,
        passed: &'a [PublicKeyInput],
        call: KeyChangeCall<'a>,
        param_sender: Option<&str>,
        client_app_id: String,
    ) -> Result<ResolvedKeyChange<'a>, SdkError> {
        if !is_group_conversation_id(conversation_id) {
            return Err(SdkError::InvalidInput(format!(
                "Group conversation id '{conversation_id}' must start with 'g' followed by digits \
                 in connected-app mode"
            )));
        }
        let (owner_id, explicit_sender) = self.connected_app_owner_and_sender(param_sender)?;
        for pk in passed {
            crate::pipeline::validate_user_id("public_keys user_id", &pk.user_id)?;
            crate::pipeline::validate_key_version(
                "public_keys public_key_version",
                &pk.public_key_version,
            )?;
        }

        let (public_keys, sender_id) = if !passed.is_empty() {
            let mut enriched = self.enrich_public_keys_with_stored_connected_apps(passed);
            let candidates: Vec<String> = match explicit_sender {
                Some(sender) => vec![sender.to_string()],
                None => {
                    let mut ids = Vec::new();
                    for pk in passed {
                        if !ids.contains(&pk.user_id) {
                            ids.push(pk.user_id.clone());
                        }
                    }
                    ids
                }
            };
            let missing_connected_apps: Vec<String> = {
                let best = latest_public_key_by_user(enriched.as_ref());
                candidates
                    .iter()
                    .filter(|uid| {
                        best.get(uid.as_str())
                            .and_then(|pk| pk.connected_apps.as_ref())
                            .is_none()
                    })
                    .cloned()
                    .collect()
            };
            if !missing_connected_apps.is_empty() {
                if let Some(resolve) = self.public_keys_hook() {
                    let (_, without) = self.stored_public_keys(&missing_connected_apps);
                    let to_fetch =
                        self.users_to_look_up(without.into_iter().map(|uid| (uid, None)));
                    if !to_fetch.is_empty() {
                        self.add_public_keys(&resolve(&to_fetch));
                        enriched = self.enrich_public_keys_with_stored_connected_apps(passed);
                    }
                }
            }

            let resolved_sender = if let Some(sender) = explicit_sender {
                let in_passed = latest_public_key_by_user(enriched.as_ref())
                    .get(sender)
                    .and_then(|pk| pk.connected_apps.as_ref())
                    .is_some();
                if in_passed {
                    let best = latest_public_key_by_user(enriched.as_ref());
                    Self::pick_authorizing_member(
                        &[sender],
                        conversation_id,
                        true,
                        &client_app_id,
                        &owner_id,
                        Some(sender),
                        |uid| {
                            best.get(uid)
                                .and_then(|pk| pk.connected_apps.as_ref())
                                .is_some_and(|apps| {
                                    apps.iter().any(|app| {
                                        self.connected_app_authorizes(
                                            app,
                                            &client_app_id,
                                            &owner_id,
                                        )
                                    })
                                })
                        },
                    )?
                } else {
                    self.resolve_connected_app_explicit_sender_from_store(
                        sender,
                        &client_app_id,
                        &owner_id,
                    )?
                }
            } else {
                let best = latest_public_key_by_user(enriched.as_ref());
                let candidate_refs: Vec<&str> = candidates.iter().map(String::as_str).collect();
                Self::pick_authorizing_member(
                    &candidate_refs,
                    conversation_id,
                    true,
                    &client_app_id,
                    &owner_id,
                    None,
                    |uid| {
                        best.get(uid)
                            .and_then(|pk| pk.connected_apps.as_ref())
                            .is_some_and(|apps| {
                                apps.iter().any(|app| {
                                    self.connected_app_authorizes(app, &client_app_id, &owner_id)
                                })
                            })
                    },
                )?
            };
            (enriched, resolved_sender)
        } else {
            let public_keys = self.key_change_public_keys(call)?;
            if public_keys.is_empty() {
                return Err(SdkError::InvalidInput(
                    "public_keys or member_ids are required in connected-app mode".into(),
                ));
            }
            let resolved_sender = if let Some(sender) = explicit_sender {
                self.resolve_connected_app_explicit_sender_from_store(
                    sender,
                    &client_app_id,
                    &owner_id,
                )?
            } else {
                let mut candidates: Vec<&str> = Vec::new();
                for pk in public_keys.as_ref() {
                    if !candidates.contains(&pk.user_id.as_str()) {
                        candidates.push(pk.user_id.as_str());
                    }
                }
                let best = latest_public_key_by_user(public_keys.as_ref());
                Self::pick_authorizing_member(
                    &candidates,
                    conversation_id,
                    true,
                    &client_app_id,
                    &owner_id,
                    None,
                    |uid| {
                        best.get(uid)
                            .and_then(|pk| pk.connected_apps.as_ref())
                            .is_some_and(|apps| {
                                apps.iter().any(|app| {
                                    self.connected_app_authorizes(app, &client_app_id, &owner_id)
                                })
                            })
                    },
                )?
            };
            (public_keys, resolved_sender)
        };

        Ok(ResolvedKeyChange {
            sender_id,
            conversation_id: conversation_id.to_string(),
            public_keys,
            connected_app: Some(ResolvedConnectedApp {
                client_app_id,
                owner_id,
            }),
        })
    }

    /// Participants of a connected-app 1:1 key change whose passed
    /// `public_keys` omitted `connected_apps` and who have no stored bound key
    /// yet, filtered by the negative-lookup cooldown.
    pub(super) fn connected_app_missing_public_keys_for_passed(
        &self,
        params: &ConversationKeyChangeParams,
    ) -> Vec<String> {
        let explicit_sender = params.sender_id.as_deref().filter(|s| !s.is_empty());
        if let Some(sender) = explicit_sender {
            let owner_id = self
                .owner_user_id
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if owner_id.as_deref() == Some(sender) {
                return Vec::new();
            }
        }
        let pair = if let Some(conv_id) = params
            .conversation_id
            .as_deref()
            .filter(|id| !id.is_empty())
        {
            super::public_keys::resolve_one_to_one_pair(conv_id, explicit_sender)
        } else {
            Self::derive_one_to_one_conversation_id(&params.public_keys)
                .ok()
                .and_then(|derived| {
                    super::public_keys::resolve_one_to_one_pair(&derived, explicit_sender)
                })
        };
        let Some((p1, p2)) = pair.filter(|(a, b)| a != b) else {
            return Vec::new();
        };
        if let Some(sender) = explicit_sender {
            if sender != p1 && sender != p2 {
                return Vec::new();
            }
        }
        let enriched = self.enrich_public_keys_with_stored_connected_apps(&params.public_keys);
        let best = latest_public_key_by_user(enriched.as_ref());
        if best.len() != 2 || !best.contains_key(p1.as_str()) || !best.contains_key(p2.as_str()) {
            return Vec::new();
        }
        let needed: &[&str] = match explicit_sender {
            Some(sender) => &[sender],
            None => &[p1.as_str(), p2.as_str()],
        };
        let missing_connected_apps: Vec<String> = needed
            .iter()
            .copied()
            .filter(|uid| {
                best.get(uid)
                    .and_then(|pk| pk.connected_apps.as_ref())
                    .is_none()
            })
            .map(str::to_string)
            .collect();
        if missing_connected_apps.is_empty() {
            return Vec::new();
        }
        let (_, without) = self.stored_public_keys(&missing_connected_apps);
        self.users_to_look_up(without.into_iter().map(|uid| (uid, None)))
    }

    /// Resolve participant keys, canonical conversation id, and the acted-for
    /// user for `prepare_conversation_key_change` in connected-app mode.
    pub(super) fn resolve_connected_app_key_change<'a>(
        &self,
        params: &'a ConversationKeyChangeParams,
        client_app_id: String,
    ) -> Result<ResolvedKeyChange<'a>, SdkError> {
        if let Some(conv_id) = params
            .conversation_id
            .as_deref()
            .filter(|id| is_group_conversation_id(id))
        {
            return self.resolve_connected_app_group_key_change(
                conv_id,
                &params.public_keys,
                KeyChangeCall::ConversationKeyChange(params),
                params.sender_id.as_deref(),
                client_app_id,
            );
        }

        let (owner_id, explicit_sender) =
            self.connected_app_owner_and_sender(params.sender_id.as_deref())?;

        for pk in &params.public_keys {
            crate::pipeline::validate_user_id("public_keys user_id", &pk.user_id)?;
            crate::pipeline::validate_key_version(
                "public_keys public_key_version",
                &pk.public_key_version,
            )?;
        }

        let mut derived_from_member_ids = false;
        let (p1, p2) = if let Some(conv_id) = params
            .conversation_id
            .as_deref()
            .filter(|id| !id.is_empty())
        {
            Self::parse_connected_app_one_to_one_id(conv_id, explicit_sender, "prepare keys")?
        } else if !params.public_keys.is_empty() {
            let derived = Self::derive_one_to_one_conversation_id(&params.public_keys)?;
            Self::parse_connected_app_one_to_one_id(&derived, explicit_sender, "prepare keys")?
        } else if !params.member_ids.is_empty() {
            derived_from_member_ids = true;
            let mut distinct: Vec<&str> = Vec::new();
            for id in &params.member_ids {
                if !id.is_empty() {
                    crate::pipeline::validate_user_id("member_ids", id)?;
                    if !distinct.contains(&id.as_str()) {
                        distinct.push(id.as_str());
                    }
                }
            }
            if distinct.len() != 2 {
                return Err(SdkError::InvalidInput(format!(
                    "Connected apps only support 1:1 conversations between two distinct users, \
                     got {} member(s)",
                    distinct.len()
                )));
            }
            let pair = crate::pipeline::join_sorted_pair(distinct[0], distinct[1]);
            Self::parse_connected_app_one_to_one_id(&pair, explicit_sender, "prepare keys")?
        } else {
            return Err(SdkError::InvalidInput(
                "conversation_id or two participants' public_keys are required in connected-app \
                 mode"
                    .into(),
            ));
        };

        if !derived_from_member_ids && !params.member_ids.is_empty() {
            Self::validate_connected_app_member_ids(&params.member_ids, &p1, &p2)?;
        }

        let (public_keys, sender_id) = if !params.public_keys.is_empty() {
            let mut enriched =
                self.enrich_public_keys_with_stored_connected_apps(&params.public_keys);

            let missing_connected_apps: Vec<String> = {
                let best = latest_public_key_by_user(enriched.as_ref());
                if best.len() != 2
                    || !best.contains_key(p1.as_str())
                    || !best.contains_key(p2.as_str())
                {
                    return Err(SdkError::InvalidInput(format!(
                        "public_keys must contain both participants of 1:1 conversation '{p1}:{p2}' \
                         in connected-app mode"
                    )));
                }
                let needed: &[&str] = match explicit_sender {
                    Some(sender) => &[sender],
                    None => &[p1.as_str(), p2.as_str()],
                };
                needed
                    .iter()
                    .copied()
                    .filter(|uid| {
                        best.get(uid)
                            .and_then(|pk| pk.connected_apps.as_ref())
                            .is_none()
                    })
                    .map(str::to_string)
                    .collect()
            };

            // Fetch any participant whose passed PublicKeyInput omitted
            // connected_apps and is not already cached so authorization and
            // wrapped app keys stay consistent across both participants.
            if !missing_connected_apps.is_empty() {
                if let Some(resolve) = self.public_keys_hook() {
                    let (_, without) = self.stored_public_keys(&missing_connected_apps);
                    let to_fetch =
                        self.users_to_look_up(without.into_iter().map(|uid| (uid, None)));
                    if !to_fetch.is_empty() {
                        self.add_public_keys(&resolve(&to_fetch));
                        enriched =
                            self.enrich_public_keys_with_stored_connected_apps(&params.public_keys);
                    }
                }
            }

            let resolved_sender = {
                let best = latest_public_key_by_user(enriched.as_ref());
                Self::pick_authorizing_participant(
                    &p1,
                    &p2,
                    &client_app_id,
                    &owner_id,
                    explicit_sender,
                    |uid| {
                        best.get(uid)
                            .and_then(|pk| pk.connected_apps.as_ref())
                            .is_some_and(|apps| {
                                apps.iter().any(|app| {
                                    self.connected_app_authorizes(app, &client_app_id, &owner_id)
                                })
                            })
                    },
                )?
            };
            (enriched, resolved_sender)
        } else {
            let public_keys =
                self.key_change_public_keys(KeyChangeCall::ConversationKeyChange(params))?;
            let resolved_sender = self.resolve_connected_app_sender_from_store(
                &p1,
                &p2,
                &client_app_id,
                &owner_id,
                explicit_sender,
            )?;
            (public_keys, resolved_sender)
        };

        Ok(ResolvedKeyChange {
            sender_id,
            conversation_id: format!("{p1}:{p2}"),
            public_keys,
            connected_app: Some(ResolvedConnectedApp {
                client_app_id,
                owner_id,
            }),
        })
    }
}

fn latest_public_key_by_user<'b>(
    keys: &'b [PublicKeyInput],
) -> HashMap<&'b str, &'b PublicKeyInput> {
    let mut best: HashMap<&'b str, &'b PublicKeyInput> = HashMap::new();
    for pk in keys {
        let is_newer = match best.get(pk.user_id.as_str()) {
            None => true,
            Some(current) => {
                compare_key_versions(&pk.public_key_version, &current.public_key_version)
                    == std::cmp::Ordering::Greater
            }
        };
        if is_newer {
            best.insert(pk.user_id.as_str(), pk);
        }
    }
    best
}
