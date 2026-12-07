//! Conversation keys: decrypting, extracting and preparing key changes.

use super::*;

pub(super) type BuiltParticipantKeys = (
    XChatConversationKey,
    Vec<ConversationParticipantKey>,
    Vec<ConversationParticipantKey>,
    Vec<SkippedConnectedApp>,
);

struct ResolvedKeyChange<'a> {
    sender_id: String,
    conversation_id: String,
    public_keys: std::borrow::Cow<'a, [PublicKeyInput]>,
    connected_app: Option<super::encrypt::ResolvedConnectedApp>,
}

impl ChatCore {
    // Conversation Keys

    /// Decrypt an encrypted conversation key (ECIES).
    pub fn decrypt_conversation_key(
        &self,
        encrypted_key_b64: &str,
    ) -> Result<XChatConversationKey, SdkError> {
        let encrypted_bytes = base64_decode(encrypted_key_b64)?;
        let identity = self.keypair_manager.get_identity_keypair()?;
        let ckey =
            conversation_keys::decrypt_conversation_key(&encrypted_bytes, &identity.private)?;
        Ok(ckey)
    }

    /// Generate a new conversation key.
    pub(crate) fn generate_conversation_key(&self) -> Result<XChatConversationKey, SdkError> {
        Ok(KeyFactory::generate_conversation_key()?)
    }

    /// Encrypt a conversation key for one or more recipients.
    ///
    /// Public keys may be SEC1 uncompressed (65 bytes), SEC1 compressed (33 bytes),
    /// or SPKI/DER encoded (91 bytes). SPKI keys are automatically unwrapped.
    pub(crate) fn encrypt_conversation_key_for_recipients(
        &self,
        ckey: &XChatConversationKey,
        recipients: &[RecipientInput],
    ) -> Result<Vec<ConversationParticipantKey>, SdkError> {
        let recipients_parsed: Vec<(String, crate::crypto::keys::XChatPublicKey, String)> =
            recipients
                .iter()
                .map(|r| {
                    let pk_bytes = base64_decode(&r.public_key)?;
                    // Strip 26-byte SPKI header if present (91-byte DER-encoded key)
                    let raw = if pk_bytes.len() == 91 {
                        &pk_bytes[26..]
                    } else {
                        &pk_bytes
                    };
                    let pk = KeyFactory::reconstruct_public_key(raw, KeypairPurpose::Identity)?;
                    Ok((r.user_id.clone(), pk, r.key_version.clone()))
                })
                .collect::<Result<Vec<_>, SdkError>>()?;

        let encrypted =
            conversation_keys::encrypt_conversation_key_for_recipients(ckey, &recipients_parsed)?;

        Ok(encrypted
            .into_iter()
            .map(|e| ConversationParticipantKey {
                user_id: e.user_id,
                encrypted_conversation_key: base64_encode(&e.encrypted_key),
                public_key_version: e.public_key_version,
            })
            .collect())
    }

    /// Generate a conversation key and encrypt it for every participant, plus
    /// every eligible connected-app owner when `include_connected_apps` is true.
    ///
    /// Groups `public_keys` by user and keeps the highest version per user.
    /// Connected-app copies are only produced for non-self 1:1 conversations
    /// (`include_connected_apps` and two distinct participants), skipping any
    /// owner who is already a participant and deduplicating by `owner_id`
    /// (keeping the highest `public_key_version`). Invalid or broken
    /// connected-app entries are skipped and reported in the returned
    /// `skipped_connected_apps` list identically whether keys were passed in,
    /// stored, or fetched via a hook.
    pub(super) fn build_participant_keys(
        &self,
        public_keys: &[PublicKeyInput],
        include_connected_apps: bool,
    ) -> Result<BuiltParticipantKeys, SdkError> {
        if public_keys.is_empty() {
            return Err(SdkError::InvalidInput(
                "public_keys must not be empty".to_string(),
            ));
        }
        for pk in public_keys {
            crate::pipeline::validate_user_id("public_keys user_id", &pk.user_id)?;
            crate::pipeline::validate_key_version(
                "public_keys public_key_version",
                &pk.public_key_version,
            )?;
        }

        let mut best_by_user: HashMap<String, &PublicKeyInput> = HashMap::new();
        for pk in public_keys {
            let is_newer = match best_by_user.get(&pk.user_id) {
                None => true,
                Some(current) => {
                    compare_key_versions(&pk.public_key_version, &current.public_key_version)
                        == std::cmp::Ordering::Greater
                }
            };
            if is_newer {
                best_by_user.insert(pk.user_id.clone(), pk);
            }
        }

        let mut best_app_by_owner: HashMap<String, &ConnectedApp> = HashMap::new();
        let mut skipped_connected_apps: Vec<SkippedConnectedApp> = Vec::new();
        if include_connected_apps && best_by_user.len() == 2 {
            let mut sorted_users: Vec<(&String, &&PublicKeyInput)> = best_by_user.iter().collect();
            sorted_users.sort_by(|(a, _), (b, _)| a.cmp(b));
            for (_, pk) in sorted_users {
                for app in pk.connected_apps.iter().flatten() {
                    // Participants already receive a key in conversation_participant_keys;
                    // POST /2/chat/conversations/{id}/keys expects connected-app owners to be non-participants.
                    if best_by_user.contains_key(&app.owner_id) {
                        continue;
                    }
                    if crate::pipeline::validate_user_id("connected_apps owner_id", &app.owner_id)
                        .is_err()
                    {
                        skipped_connected_apps.push(SkippedConnectedApp {
                            client_app_id: app.client_app_id.clone(),
                            reason: "invalid owner_id".to_string(),
                        });
                        continue;
                    }
                    if crate::pipeline::validate_key_version(
                        "connected_apps public_key_version",
                        &app.public_key_version,
                    )
                    .is_err()
                    {
                        skipped_connected_apps.push(SkippedConnectedApp {
                            client_app_id: app.client_app_id.clone(),
                            reason: "invalid public_key_version".to_string(),
                        });
                        continue;
                    }
                    let valid_public_key = base64_decode(&app.public_key)
                        .ok()
                        .and_then(|pk_bytes| {
                            let raw = if pk_bytes.len() == 91 {
                                &pk_bytes[26..]
                            } else {
                                &pk_bytes
                            };
                            KeyFactory::reconstruct_public_key(raw, KeypairPurpose::Identity).ok()
                        })
                        .is_some();
                    if !valid_public_key {
                        skipped_connected_apps.push(SkippedConnectedApp {
                            client_app_id: app.client_app_id.clone(),
                            reason: "invalid public_key".to_string(),
                        });
                        continue;
                    }
                    if app.signing_public_key.is_empty() {
                        skipped_connected_apps.push(SkippedConnectedApp {
                            client_app_id: app.client_app_id.clone(),
                            reason: "missing signing_public_key".to_string(),
                        });
                        continue;
                    }
                    if !self.connected_app_binding_valid(app) {
                        skipped_connected_apps.push(SkippedConnectedApp {
                            client_app_id: app.client_app_id.clone(),
                            reason: "invalid key binding signature".to_string(),
                        });
                        continue;
                    }
                    let is_newer = match best_app_by_owner.get(&app.owner_id) {
                        None => true,
                        Some(current) => {
                            compare_key_versions(
                                &app.public_key_version,
                                &current.public_key_version,
                            ) == std::cmp::Ordering::Greater
                        }
                    };
                    if is_newer {
                        best_app_by_owner.insert(app.owner_id.clone(), app);
                    }
                }
            }
        }

        let recipients: Vec<RecipientInput> = best_by_user
            .values()
            .map(|pk| RecipientInput {
                user_id: pk.user_id.clone(),
                public_key: pk.identity_public_key.clone(),
                key_version: pk.public_key_version.clone(),
            })
            .collect();

        let ckey = self.generate_conversation_key()?;
        let participant_keys = self.encrypt_conversation_key_for_recipients(&ckey, &recipients)?;
        let connected_app_conversation_keys = if best_app_by_owner.is_empty() {
            Vec::new()
        } else {
            let mut app_recipients: Vec<RecipientInput> = best_app_by_owner
                .values()
                .map(|app| RecipientInput {
                    user_id: app.owner_id.clone(),
                    public_key: app.public_key.clone(),
                    key_version: app.public_key_version.clone(),
                })
                .collect();
            app_recipients.sort_by(|a, b| a.user_id.cmp(&b.user_id));
            self.encrypt_conversation_key_for_recipients(&ckey, &app_recipients)?
        };
        Ok((
            ckey,
            participant_keys,
            connected_app_conversation_keys,
            skipped_connected_apps,
        ))
    }

    /// Derive the canonical id for a one-to-one conversation.
    ///
    /// The id is the two distinct user ids ordered by
    /// [`crate::pipeline::join_sorted_pair`] — length then lexically, which
    /// equals numeric order for decimal ids — and joined with a colon.
    /// Signer and verifier derive the same string from the same pair, so the
    /// signed payload only matches when this exact form is used. Requires
    /// exactly two distinct users; a group must pass its id explicitly.
    pub(super) fn derive_one_to_one_conversation_id(
        public_keys: &[PublicKeyInput],
    ) -> Result<String, SdkError> {
        let mut ids: Vec<&str> = Vec::new();
        for pk in public_keys {
            if !ids.contains(&pk.user_id.as_str()) {
                ids.push(pk.user_id.as_str());
            }
        }
        if ids.len() != 2 {
            return Err(SdkError::InvalidInput(format!(
                "cannot derive a one-to-one conversation id from {} distinct user(s); \
                 pass conversation_id explicitly for group conversations",
                ids.len()
            )));
        }
        Ok(crate::pipeline::join_sorted_pair(ids[0], ids[1]))
    }

    /// Generate a random message id for a signed action.
    pub(super) fn generate_message_id() -> String {
        use rand::RngCore;
        let mut bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        uuid::Builder::from_random_bytes(bytes)
            .into_uuid()
            .to_string()
    }

    /// The id of an outgoing message or reply. In v1 its files are encrypted
    /// after the message is built and uploaded under keys derived from this
    /// id, so a message with files takes an id derived from what identifies it
    /// (see [`message_keys::derive_media_message_id`]): building the same
    /// message again keeps its uploaded files valid. v0 files use the
    /// conversation key, so v0 messages, like messages without files, take a
    /// random id, as 0.5.x did.
    pub(super) fn outgoing_message_id(
        send_version: crate::pipeline::SendVersion,
        conversation_key: &XChatConversationKey,
        conversation_key_version: &str,
        sender_id: &str,
        conversation_id: &str,
        attachments: Option<&[AttachmentDescriptor]>,
    ) -> Result<String, SdkError> {
        let media_hash_keys = attachments
            .map(crate::pipeline::file_media_hash_keys)
            .unwrap_or_default();
        if send_version == crate::pipeline::SendVersion::V0 || media_hash_keys.is_empty() {
            return Ok(Self::generate_message_id());
        }
        let conversation_id =
            crate::pipeline::canonical_conversation_id(conversation_id, sender_id);
        Ok(message_keys::derive_media_message_id(
            conversation_key,
            conversation_key_version,
            sender_id,
            &conversation_id,
            &media_hash_keys,
        )?)
    }

    /// Prepare a signed conversation-key change, ready to send to the X API.
    ///
    /// Use this to start a one-to-one or rotate an existing conversation's key
    /// (one-to-one or group). Creating a group or adding members requires a
    /// paired group signature as well — use [`Self::prepare_group_create`] or
    /// [`Self::prepare_group_members_change`] for those.
    ///
    /// Generates a fresh conversation key, encrypts it for every participant,
    /// and signs the change so recipients can verify it came from the sender.
    /// Omit `conversation_id` for a one-to-one and it is derived from the two
    /// participants; pass the existing id for a group key rotation.
    ///
    /// With `public_keys` empty, the participants' identity keys come from
    /// the stored public keys ([`Self::add_public_keys`]): of `member_ids`,
    /// or of the two users of a one-to-one `conversation_id`. Only a stored
    /// key whose identity binding verifies is used, and the call fails when
    /// a participant has none. The other prepare calls that make a
    /// conversation key read the store the same way for the members their
    /// params name ([`KeyChangeCall`]).
    ///
    /// The returned `conversation_key` is the raw key to store locally for
    /// encrypting messages. While the key cache is on
    /// ([`Self::set_cache_keys`]) the call caches it as the conversation's
    /// newest key, as every prepare call that makes a conversation key does.
    pub fn prepare_conversation_key_change(
        &self,
        params: &ConversationKeyChangeParams,
    ) -> Result<PreparedConversationChange, SdkError> {
        self.prepare_conversation_key_change_with_version(params, &now_millis())
    }

    /// Like [`Self::prepare_conversation_key_change`] but uses the caller-supplied
    /// conversation-key version instead of the system clock.
    pub fn prepare_conversation_key_change_with_version(
        &self,
        params: &ConversationKeyChangeParams,
        conversation_key_version: &str,
    ) -> Result<PreparedConversationChange, SdkError> {
        crate::pipeline::validate_key_version(
            "conversation_key_version",
            conversation_key_version,
        )?;
        let signing_key_version =
            self.resolve_signing_key_version(params.signing_key_version.as_deref())?;

        let ResolvedKeyChange {
            sender_id,
            conversation_id,
            public_keys,
            connected_app,
        } = if let Some(client_app_id) = self.client_app_id() {
            self.resolve_connected_app_key_change(params, client_app_id)?
        } else {
            let sender_id = self.resolve_sender_id(params.sender_id.as_deref())?;
            let public_keys =
                self.key_change_public_keys(KeyChangeCall::ConversationKeyChange(params))?;
            // An empty id means "derive": FFI layers cannot express Option and
            // send "" for "not set".
            let conversation_id = match params
                .conversation_id
                .as_deref()
                .filter(|id| !id.is_empty())
            {
                // Canonicalize caller-supplied forms (hyphen pair, unsorted pair,
                // bare recipient id) so the signature covers the id the backend
                // fans out.
                Some(id) => crate::pipeline::canonical_conversation_id(id, &sender_id).into_owned(),
                None => Self::derive_one_to_one_conversation_id(&public_keys)?,
            };
            ResolvedKeyChange {
                sender_id,
                conversation_id,
                public_keys,
                connected_app: None,
            }
        };

        let include_connected_apps = is_non_self_one_to_one(&conversation_id);
        let (ckey, participant_keys, connected_app_conversation_keys, skipped_connected_apps) =
            self.build_participant_keys(&public_keys, include_connected_apps)?;
        let signature = self.sign_key_change_with_connected_app(
            &signing_key_version,
            &sender_id,
            &conversation_id,
            conversation_key_version,
            &ckey,
            &participant_keys,
            &connected_app_conversation_keys,
            self.send_version(),
            connected_app.as_ref(),
        )?;
        self.cache_prepared_key(&conversation_id, conversation_key_version, &ckey);
        let action_signatures = vec![signature];
        let rest_conversation_id =
            super::conversation_key_store::rest_conversation_id(&conversation_id);
        let mut body = serde_json::Map::new();
        body.insert(
            "conversation_key_version".into(),
            serde_json::json!(conversation_key_version),
        );
        body.insert(
            "conversation_participant_keys".into(),
            serde_json::json!(&participant_keys),
        );
        body.insert(
            "action_signatures".into(),
            serde_json::json!(&action_signatures),
        );
        if !connected_app_conversation_keys.is_empty() {
            body.insert(
                "connected_app_conversation_keys".into(),
                serde_json::json!(&connected_app_conversation_keys),
            );
        }
        Ok(PreparedConversationChange {
            conversation_id,
            conversation_key: Some(ckey),
            conversation_key_version: conversation_key_version.to_string(),
            conversation_participant_keys: participant_keys,
            connected_app_conversation_keys,
            action_signatures,
            encrypted_title: None,
            encrypted_description: None,
            rest_conversation_id,
            request_body: serde_json::Value::Object(body),
            skipped_connected_apps,
        })
    }

    fn resolve_connected_app_key_change<'a>(
        &self,
        params: &'a ConversationKeyChangeParams,
        client_app_id: String,
    ) -> Result<ResolvedKeyChange<'a>, SdkError> {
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
                     mode: omit sender_id to infer the user account or pass its user id"
                )));
            }
        }

        let (p1, p2) = if let Some(conv_id) = params
            .conversation_id
            .as_deref()
            .filter(|id| !id.is_empty())
        {
            let Some((a, b)) =
                super::public_keys::resolve_one_to_one_pair(conv_id, explicit_sender)
            else {
                let is_digits = !conv_id.is_empty() && conv_id.bytes().all(|b| b.is_ascii_digit());
                if is_digits {
                    return Err(SdkError::InvalidInput(format!(
                        "conversation_id '{conv_id}' must be a 1:1 pair ('userA:userB' or \
                         'userA-userB') in connected-app mode so the SDK can identify both \
                         participants"
                    )));
                }
                return Err(SdkError::InvalidInput(format!(
                    "Connected apps cannot prepare keys for group or non-1:1 conversation \
                     '{conv_id}': connected-app mode only supports 1:1 conversations"
                )));
            };
            if a == b {
                return Err(SdkError::InvalidInput(format!(
                    "Connected apps cannot prepare keys for self-DM conversation '{conv_id}': \
                     connected-app mode only supports 1:1 conversations between two distinct users"
                )));
            }
            (a, b)
        } else if !params.public_keys.is_empty() {
            for pk in &params.public_keys {
                crate::pipeline::validate_user_id("public_keys user_id", &pk.user_id)?;
                crate::pipeline::validate_key_version(
                    "public_keys public_key_version",
                    &pk.public_key_version,
                )?;
            }
            let derived = Self::derive_one_to_one_conversation_id(&params.public_keys)?;
            let Some((a, b)) = one_to_one_participants(&derived) else {
                return Err(SdkError::InvalidInput(format!(
                    "Connected apps only support 1:1 conversations between two distinct users, \
                     got '{derived}'"
                )));
            };
            if a == b {
                return Err(SdkError::InvalidInput(format!(
                    "Connected apps cannot prepare keys for self-DM conversation '{derived}'"
                )));
            }
            (a, b)
        } else if !params.member_ids.is_empty() {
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
            let (a, b) = one_to_one_participants(&pair).unwrap();
            (a, b)
        } else {
            return Err(SdkError::InvalidInput(
                "conversation_id or two participants' public_keys are required in connected-app \
                 mode"
                    .into(),
            ));
        };

        if !params.member_ids.is_empty() {
            let mut distinct: Vec<&str> = Vec::new();
            for id in &params.member_ids {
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

        if let Some(sender) = explicit_sender {
            if sender != p1 && sender != p2 {
                return Err(SdkError::InvalidInput(format!(
                    "sender_id '{sender}' is not a participant of 1:1 conversation '{p1}:{p2}'"
                )));
            }
        }

        let (public_keys, sender_id) = if !params.public_keys.is_empty() {
            let mut enriched =
                self.enrich_public_keys_with_stored_connected_apps(&params.public_keys);
            let resolution: Result<Option<String>, SdkError> = {
                let mut best_by_user: HashMap<&str, &PublicKeyInput> = HashMap::new();
                for pk in enriched.iter() {
                    crate::pipeline::validate_user_id("public_keys user_id", &pk.user_id)?;
                    crate::pipeline::validate_key_version(
                        "public_keys public_key_version",
                        &pk.public_key_version,
                    )?;
                    let is_newer = match best_by_user.get(pk.user_id.as_str()) {
                        None => true,
                        Some(current) => {
                            compare_key_versions(
                                &pk.public_key_version,
                                &current.public_key_version,
                            ) == std::cmp::Ordering::Greater
                        }
                    };
                    if is_newer {
                        best_by_user.insert(pk.user_id.as_str(), pk);
                    }
                }
                if best_by_user.len() != 2
                    || !best_by_user.contains_key(p1.as_str())
                    || !best_by_user.contains_key(p2.as_str())
                {
                    return Err(SdkError::InvalidInput(format!(
                        "public_keys must contain both participants of 1:1 conversation '{p1}:{p2}' \
                         in connected-app mode"
                    )));
                }

                let authorizes_in_passed = |uid: &str| -> Option<bool> {
                    let pk = best_by_user.get(uid)?;
                    let apps = pk.connected_apps.as_ref()?;
                    Some(apps.iter().any(|app| {
                        app.client_app_id == client_app_id
                            && app.owner_id == owner_id
                            && crate::pipeline::validate_user_id(
                                "connected_apps owner_id",
                                &app.owner_id,
                            )
                            .is_ok()
                            && crate::pipeline::validate_key_version(
                                "connected_apps public_key_version",
                                &app.public_key_version,
                            )
                            .is_ok()
                            && self.connected_app_binding_valid(app)
                    }))
                };

                let needs_store_lookup = match explicit_sender {
                    Some(sender) => authorizes_in_passed(sender).is_none(),
                    None => {
                        let a1 = authorizes_in_passed(&p1);
                        let a2 = authorizes_in_passed(&p2);
                        (a1.is_none() || a2.is_none()) && a1 != Some(true) && a2 != Some(true)
                    }
                };

                if needs_store_lookup && self.public_keys_hook().is_some() {
                    Ok(None)
                } else if let Some(sender) = explicit_sender {
                    if authorizes_in_passed(sender) != Some(true) {
                        Err(SdkError::InvalidInput(format!(
                            "sender_id '{sender}' does not list connected app '{client_app_id}' \
                             with a valid key binding for owner '{owner_id}'"
                        )))
                    } else {
                        Ok(Some(sender.to_string()))
                    }
                } else {
                    let mut matches: Vec<&str> = Vec::new();
                    for participant in [p1.as_str(), p2.as_str()] {
                        if participant != owner_id
                            && authorizes_in_passed(participant) == Some(true)
                        {
                            matches.push(participant);
                        }
                    }
                    match matches.as_slice() {
                        [only] => Ok(Some((*only).to_string())),
                        [] => Err(SdkError::InvalidInput(format!(
                            "Neither participant in conversation '{p1}:{p2}' authorizes connected \
                             app '{client_app_id}' for owner '{owner_id}'"
                        ))),
                        [first, second] => Err(SdkError::InvalidInput(format!(
                            "Both participants ('{first}' and '{second}') authorize connected app \
                             '{client_app_id}': pass sender_id to choose which account to act as"
                        ))),
                        _ => unreachable!(),
                    }
                }
            };

            let resolved_sender = match resolution? {
                Some(sender) => sender,
                None => {
                    let sender = self.resolve_connected_app_sender_from_store(
                        &p1,
                        &p2,
                        &client_app_id,
                        &owner_id,
                        explicit_sender,
                    )?;
                    // Re-enrich after hook fetch so build_participant_keys also wraps the app key.
                    enriched =
                        self.enrich_public_keys_with_stored_connected_apps(&params.public_keys);
                    sender
                }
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

        let conversation_id = format!("{p1}:{p2}");
        Ok(ResolvedKeyChange {
            sender_id,
            conversation_id,
            public_keys,
            connected_app: Some(super::encrypt::ResolvedConnectedApp {
                client_app_id,
                owner_id,
            }),
        })
    }

    /// Sign the change to the conversation key `ckey` at
    /// `conversation_key_version`: a `ConversationKeyChangeEvent` carrying
    /// the per-participant encrypted keys and any connected-app owner keys,
    /// the event the API persists and relays. Its signed payload covers the
    /// plaintext key, which recipients decrypt from their participant key.
    /// It signs at [`Self::key_change_signature_version`] under `send_version`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sign_key_change(
        &self,
        public_key_version: &str,
        sender_id: &str,
        conversation_id: &str,
        conversation_key_version: &str,
        ckey: &XChatConversationKey,
        participant_keys: &[ConversationParticipantKey],
        third_party_app_keys: &[ConversationParticipantKey],
        send_version: crate::pipeline::SendVersion,
    ) -> Result<crate::signatures::ActionSignature, SdkError> {
        self.sign_key_change_with_connected_app(
            public_key_version,
            sender_id,
            conversation_id,
            conversation_key_version,
            ckey,
            participant_keys,
            third_party_app_keys,
            send_version,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_key_change_with_connected_app(
        &self,
        public_key_version: &str,
        sender_id: &str,
        conversation_id: &str,
        conversation_key_version: &str,
        ckey: &XChatConversationKey,
        participant_keys: &[ConversationParticipantKey],
        third_party_app_keys: &[ConversationParticipantKey],
        send_version: crate::pipeline::SendVersion,
        connected_app: Option<&super::encrypt::ResolvedConnectedApp>,
    ) -> Result<crate::signatures::ActionSignature, SdkError> {
        let to_thrift =
            |keys: &[ConversationParticipantKey]| -> Vec<crate::thrift::event::ConversationParticipantKey> {
                keys.iter()
                    .map(|pk| crate::thrift::event::ConversationParticipantKey {
                        user_id: Some(pk.user_id.clone()),
                        encrypted_conversation_key: Some(pk.encrypted_conversation_key.clone()),
                        public_key_version: Some(pk.public_key_version.clone()),
                    })
                    .collect()
            };
        let participant_keys = to_thrift(participant_keys);
        let third_party_app_keys = if third_party_app_keys.is_empty() {
            None
        } else {
            Some(to_thrift(third_party_app_keys))
        };
        let detail = crate::thrift::event::MessageEventDetail::ConversationKeyChangeEvent(
            crate::thrift::event::ConversationKeyChangeEvent {
                conversation_key_version: Some(conversation_key_version.to_string()),
                conversation_participant_keys: Some(participant_keys),
                ratchet_tree_change: None,
                for_key_rotation: Some(false),
                third_party_app_keys,
            },
        );
        let signature_version = self.key_change_signature_version(conversation_id, send_version);
        let signature = match connected_app {
            Some(app) => self.sign_connected_app_action_event_at(
                &app.client_app_id,
                &app.owner_id,
                public_key_version,
                sender_id,
                conversation_id,
                signature_version,
                detail,
                Some(ckey.encoded()),
            )?,
            None => self.sign_action_event_at(
                public_key_version,
                sender_id,
                conversation_id,
                signature_version,
                detail,
                Some(ckey.encoded()),
            )?,
        };
        self.raise_key_change_signature_floor(conversation_id, signature_version);
        Ok(signature)
    }

    /// The `GroupCreate` event the API persists and relays: the full group
    /// roster, the encrypted title, and the conversation-key version. The
    /// backend matches on `member_ids`, `admin_ids`, `title`, `avatar_url`
    /// and `conversation_key_version`; a create sets no avatar.
    pub(super) fn group_create_detail(
        member_ids: &[String],
        admin_ids: &[String],
        title: Option<&str>,
        conversation_key_version: &str,
        ttl_msec: Option<i64>,
        is_legacy_group_upgrade: Option<bool>,
    ) -> crate::thrift::event::MessageEventDetail {
        let group_create = crate::thrift::event::GroupCreate {
            member_ids: Some(member_ids.to_vec()),
            admin_ids: Some(admin_ids.to_vec()),
            title: title.map(|s| s.to_string()),
            avatar_url: None,
            conversation_key_version: Some(conversation_key_version.to_string()),
            is_legacy_group_upgrade,
            ttl_msec,
            group_type: None,
        };
        crate::thrift::event::MessageEventDetail::GroupChangeEvent(
            crate::thrift::event::GroupChangeEvent {
                group_change: Some(crate::thrift::event::GroupChange::GroupCreate(group_create)),
                for_key_rotation: Some(false),
            },
        )
    }

    /// The `GroupMemberAddChange` event the API persists and relays: the new
    /// members plus the current roster snapshot the backend matches against,
    /// its title and description encrypted under the new key.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn group_member_add_detail(
        new_member_ids: &[String],
        current_member_ids: &[String],
        current_admin_ids: &[String],
        current_pending_member_ids: &[String],
        current_title: Option<&str>,
        current_avatar_url: Option<&str>,
        current_description: Option<&str>,
        current_ttl_msec: Option<i64>,
        current_screen_capture_blocking_enabled: Option<bool>,
        conversation_key_version: &str,
    ) -> crate::thrift::event::MessageEventDetail {
        let change = crate::thrift::event::GroupMemberAddChange {
            member_ids: Some(new_member_ids.to_vec()),
            current_member_ids: Some(current_member_ids.to_vec()),
            current_admin_ids: Some(current_admin_ids.to_vec()),
            current_title: current_title.map(|s| s.to_string()),
            current_avatar_url: current_avatar_url.map(|s| s.to_string()),
            conversation_key_version: Some(conversation_key_version.to_string()),
            current_ttl_msec,
            current_pending_member_ids: Some(current_pending_member_ids.to_vec()),
            screen_capture_blocking_enabled: current_screen_capture_blocking_enabled,
            group_invite_enable: None,
            admin_settings: None,
            current_pmk_bundle: None,
            group_created_by_user_id: None,
            rotated_pmk_bundle: None,
            current_description: current_description.map(str::to_string),
        };
        crate::thrift::event::MessageEventDetail::GroupChangeEvent(
            crate::thrift::event::GroupChangeEvent {
                group_change: Some(crate::thrift::event::GroupChange::GroupMemberAdd(change)),
                for_key_rotation: Some(false),
            },
        )
    }

    /// Prepare a signed group create, ready to send to the X API.
    ///
    /// Use this once, when creating a group (`conversation_id` is the `g…` id
    /// minted by the initialize endpoint). Later key rotations use
    /// [`Self::prepare_conversation_key_change`]; roster additions use
    /// [`Self::prepare_group_members_change`].
    ///
    /// Generates a fresh conversation key for the new group, encrypts it for
    /// every participant, and emits the two action signatures the backend
    /// requires: a conversation-key change and the group-create itself. The
    /// returned `conversation_key` is the raw key to store locally.
    ///
    /// `title` is plaintext. The call encrypts it under the new conversation
    /// key, as [`Self::prepare_group_title_change`] encrypts a title, signs
    /// the ciphertext, and returns it as `encrypted_title`: the `group_name`
    /// the create request sends. A create sets no avatar; set it afterwards
    /// with [`Self::prepare_group_avatar_change`].
    pub fn prepare_group_create(
        &self,
        params: &GroupCreateParams,
    ) -> Result<PreparedConversationChange, SdkError> {
        self.prepare_group_create_with_version(params, &now_millis())
    }

    /// Like [`Self::prepare_group_create`] but uses the caller-supplied
    /// conversation-key version instead of the system clock.
    pub fn prepare_group_create_with_version(
        &self,
        params: &GroupCreateParams,
        conversation_key_version: &str,
    ) -> Result<PreparedConversationChange, SdkError> {
        self.reject_if_connected_app_mode("prepare_group_create")?;
        let sender_id = self.resolve_sender_id(params.sender_id.as_deref())?;
        let signing_key_version =
            self.resolve_signing_key_version(params.signing_key_version.as_deref())?;
        crate::pipeline::validate_key_version(
            "conversation_key_version",
            conversation_key_version,
        )?;
        // Normalize absent-value encodings so every binding signs identical
        // bytes: FFI layers cannot express Option and pass "" / a negative
        // TTL for "not set".
        let title = params.title.as_deref().filter(|t| !t.is_empty());
        let ttl_msec = params.ttl_msec.filter(|t| *t >= 0);

        crate::pipeline::validate_user_ids("member_ids", &params.member_ids)?;
        crate::pipeline::validate_user_ids("admin_ids", &params.admin_ids)?;
        let public_keys = self.key_change_public_keys(KeyChangeCall::GroupCreate(params))?;
        let (ckey, participant_keys, connected_app_conversation_keys, skipped_connected_apps) =
            self.build_participant_keys(&public_keys, false)?;
        let encrypted_title = title
            .map(|title| group_actions::encrypt_group_metadata(&ckey, title))
            .transpose()?;

        // A group create needs two signed actions: the conversation-key change
        // that seeds the group's key, and the group-create action itself.
        let send_version = self.send_version();
        let ckce_sig = self.sign_key_change(
            &signing_key_version,
            &sender_id,
            &params.conversation_id,
            conversation_key_version,
            &ckey,
            &participant_keys,
            &connected_app_conversation_keys,
            send_version,
        )?;
        let create_sig = self.sign_action_event_at(
            &signing_key_version,
            &sender_id,
            &params.conversation_id,
            signing::action_signature_version(
                send_version,
                crate::signatures::CURRENT_SIGNATURE_VERSION,
            ),
            Self::group_create_detail(
                &params.member_ids,
                &params.admin_ids,
                encrypted_title.as_deref(),
                conversation_key_version,
                ttl_msec,
                None,
            ),
            None,
        )?;

        self.cache_prepared_key(&params.conversation_id, conversation_key_version, &ckey);
        let action_signatures = vec![ckce_sig, create_sig];
        let rest_conversation_id =
            super::conversation_key_store::rest_conversation_id(&params.conversation_id);
        let mut body = serde_json::Map::new();
        body.insert(
            "conversation_id".into(),
            serde_json::json!(&params.conversation_id),
        );
        body.insert(
            "conversation_key_version".into(),
            serde_json::json!(conversation_key_version),
        );
        body.insert(
            "conversation_participant_keys".into(),
            serde_json::json!(&participant_keys),
        );
        body.insert(
            "group_members".into(),
            serde_json::json!(&params.member_ids),
        );
        if !params.admin_ids.is_empty() {
            body.insert("group_admins".into(), serde_json::json!(&params.admin_ids));
        }
        if let Some(ref group_name) = encrypted_title {
            body.insert("group_name".into(), serde_json::json!(group_name));
        }
        if let Some(ttl) = ttl_msec {
            body.insert("ttl_msec".into(), serde_json::json!(ttl.to_string()));
        }
        body.insert(
            "action_signatures".into(),
            serde_json::json!(&action_signatures),
        );
        Ok(PreparedConversationChange {
            conversation_id: params.conversation_id.clone(),
            conversation_key: Some(ckey),
            conversation_key_version: conversation_key_version.to_string(),
            conversation_participant_keys: participant_keys,
            connected_app_conversation_keys,
            action_signatures,
            encrypted_title,
            encrypted_description: None,
            rest_conversation_id,
            request_body: serde_json::Value::Object(body),
            skipped_connected_apps,
        })
    }

    /// Prepare a signed group member-add change, ready to send to the X API.
    ///
    /// Use this when adding members to an existing group. Creating the group is
    /// [`Self::prepare_group_create`]; a key rotation without a roster change is
    /// [`Self::prepare_conversation_key_change`].
    ///
    /// Generates a fresh conversation key for the updated roster, encrypts it
    /// for every participant in `public_keys`, and emits the two action
    /// signatures the backend requires: a conversation-key change and the
    /// member add itself. The returned `conversation_key` is the raw key to
    /// store locally.
    ///
    /// `current_title` and `current_description` are plaintext. The call
    /// encrypts each under the new key, signs the ciphertext, and returns it
    /// as `encrypted_title` and `encrypted_description`. While sends are v0,
    /// a member add that carries a description signs at version 8, the first
    /// that covers it, and any other at 7; while they are v1, every add signs
    /// at 10. `current_avatar_url` is the avatar's media URL, signed as is.
    pub fn prepare_group_members_change(
        &self,
        params: &GroupMembersChangeParams,
    ) -> Result<PreparedConversationChange, SdkError> {
        self.prepare_group_members_change_with_version(params, &now_millis())
    }

    /// Like [`Self::prepare_group_members_change`] but uses the caller-supplied
    /// conversation-key version instead of the system clock.
    pub fn prepare_group_members_change_with_version(
        &self,
        params: &GroupMembersChangeParams,
        conversation_key_version: &str,
    ) -> Result<PreparedConversationChange, SdkError> {
        self.reject_if_connected_app_mode("prepare_group_members_change")?;
        let sender_id = self.resolve_sender_id(params.sender_id.as_deref())?;
        let signing_key_version =
            self.resolve_signing_key_version(params.signing_key_version.as_deref())?;
        crate::pipeline::validate_key_version(
            "conversation_key_version",
            conversation_key_version,
        )?;
        // Normalize absent-value encodings so every binding signs identical
        // bytes: FFI layers cannot express Option and pass "" / a negative
        // TTL for "not set".
        let current_title = params.current_title.as_deref().filter(|t| !t.is_empty());
        let current_avatar_url = params
            .current_avatar_url
            .as_deref()
            .filter(|a| !a.is_empty());
        let current_description = params
            .current_description
            .as_deref()
            .filter(|d| !d.is_empty());
        let current_ttl_msec = params.current_ttl_msec.filter(|t| *t >= 0);

        crate::pipeline::validate_user_ids("new_member_ids", &params.new_member_ids)?;
        crate::pipeline::validate_user_ids("current_member_ids", &params.current_member_ids)?;
        crate::pipeline::validate_user_ids("current_admin_ids", &params.current_admin_ids)?;
        crate::pipeline::validate_user_ids(
            "current_pending_member_ids",
            &params.current_pending_member_ids,
        )?;
        let public_keys = self.key_change_public_keys(KeyChangeCall::GroupMembersChange(params))?;
        let (ckey, participant_keys, connected_app_conversation_keys, skipped_connected_apps) =
            self.build_participant_keys(&public_keys, false)?;
        let encrypted_title = current_title
            .map(|title| group_actions::encrypt_group_metadata(&ckey, title))
            .transpose()?;
        let encrypted_description = current_description
            .map(|description| group_actions::encrypt_group_metadata(&ckey, description))
            .transpose()?;

        // A member add needs two signed actions: the conversation-key change
        // that rotates the group's key, and the member-add action itself.
        let send_version = self.send_version();
        let ckce_sig = self.sign_key_change(
            &signing_key_version,
            &sender_id,
            &params.conversation_id,
            conversation_key_version,
            &ckey,
            &participant_keys,
            &connected_app_conversation_keys,
            send_version,
        )?;
        // A description is first part of the member-add payload at version
        // 8, so a v0 add that carries one signs at 8.
        let legacy_version = if encrypted_description.is_some() {
            crate::signatures::MEMBER_ADD_DESCRIPTION_SIGNATURE_VERSION
        } else {
            crate::signatures::CURRENT_SIGNATURE_VERSION
        };
        let member_add_sig = self.sign_action_event_at(
            &signing_key_version,
            &sender_id,
            &params.conversation_id,
            signing::action_signature_version(send_version, legacy_version),
            Self::group_member_add_detail(
                &params.new_member_ids,
                &params.current_member_ids,
                &params.current_admin_ids,
                &params.current_pending_member_ids,
                encrypted_title.as_deref(),
                current_avatar_url,
                encrypted_description.as_deref(),
                current_ttl_msec,
                params.current_screen_capture_blocking_enabled,
                conversation_key_version,
            ),
            None,
        )?;

        self.cache_prepared_key(&params.conversation_id, conversation_key_version, &ckey);
        let action_signatures = vec![ckce_sig, member_add_sig];
        let rest_conversation_id =
            super::conversation_key_store::rest_conversation_id(&params.conversation_id);
        let mut body = serde_json::Map::new();
        body.insert("user_ids".into(), serde_json::json!(&params.new_member_ids));
        body.insert(
            "conversation_key_version".into(),
            serde_json::json!(conversation_key_version),
        );
        body.insert(
            "conversation_participant_keys".into(),
            serde_json::json!(&participant_keys),
        );
        if let Some(ref title) = encrypted_title {
            body.insert("encrypted_title".into(), serde_json::json!(title));
        }
        if let Some(avatar_url) = current_avatar_url {
            body.insert("encrypted_avatar_url".into(), serde_json::json!(avatar_url));
        }
        body.insert(
            "action_signatures".into(),
            serde_json::json!(&action_signatures),
        );
        Ok(PreparedConversationChange {
            conversation_id: params.conversation_id.clone(),
            conversation_key: Some(ckey),
            conversation_key_version: conversation_key_version.to_string(),
            conversation_participant_keys: participant_keys,
            connected_app_conversation_keys,
            action_signatures,
            encrypted_title,
            encrypted_description,
            rest_conversation_id,
            request_body: serde_json::Value::Object(body),
            skipped_connected_apps,
        })
    }
}

pub(super) fn compare_key_versions(a: &str, b: &str) -> std::cmp::Ordering {
    match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(av), Ok(bv)) => av.cmp(&bv),
        _ => a.cmp(b),
    }
}

/// Whether a canonical conversation id names a non-self one-to-one
/// conversation (`<userA>:<userB>` with two distinct numeric user ids).
fn is_non_self_one_to_one(canonical_conversation_id: &str) -> bool {
    let is_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    canonical_conversation_id
        .split_once(':')
        .is_some_and(|(a, b)| a != b && is_digits(a) && is_digits(b))
}
