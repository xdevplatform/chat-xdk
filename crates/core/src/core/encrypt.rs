//! Message encryption: messages, forwards, replies, reactions, edits and their
//! signatures.

use super::*;

/// Resolved connected-app signing context for an outgoing message or read
/// receipt.
pub(super) struct ResolvedConnectedApp {
    pub(super) client_app_id: String,
    pub(super) owner_id: String,
}

impl ResolvedConnectedApp {
    fn as_signing(&self) -> crate::pipeline::ConnectedAppSigning<'_> {
        crate::pipeline::ConnectedAppSigning {
            client_app_id: &self.client_app_id,
            owner_id: &self.owner_id,
        }
    }
}

impl ChatCore {
    // Message Encryption

    /// Resolve the event's `sender_id` and optional connected-app signing
    /// context, enforcing the 1:1 participant check on both paths.
    ///
    /// When connected-app mode is off (`set_identity` has no `client_app_id`),
    /// `sender_id` resolves from `param_sender` or the session identity and
    /// must be one of the two participants of any 1:1 conversation id.
    ///
    /// When connected-app mode is on, the session identity is the app owner
    /// (never the event sender). The SDK splits the 1:1 conversation id into
    /// its two participants, loads their public keys, and picks the
    /// participant whose `connected_apps` authorizes this `client_app_id` with
    /// a valid key binding. An explicit `param_sender` overrides inference but
    /// must be a participant, differ from the app owner, and list this app.
    pub(super) fn resolve_message_sender(
        &self,
        conversation_id: &str,
        param_sender: Option<&str>,
    ) -> Result<(String, Option<ResolvedConnectedApp>), SdkError> {
        if conversation_id.is_empty() {
            return Err(SdkError::InvalidInput(
                "conversation_id is empty: pass the conversation id".into(),
            ));
        }
        let Some(client_app_id) = self.client_app_id() else {
            let sender_id = self.resolve_sender_id(param_sender)?;
            let canonical = crate::pipeline::canonical_conversation_id(conversation_id, &sender_id);
            check_one_to_one_participant(&canonical, &sender_id)?;
            return Ok((sender_id, None));
        };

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
                     mode: omit sender_id to infer the business account or pass its user id"
                )));
            }
        }

        let Some((p1, p2)) =
            super::public_keys::resolve_one_to_one_pair(conversation_id, explicit_sender)
        else {
            let is_digits =
                !conversation_id.is_empty() && conversation_id.bytes().all(|b| b.is_ascii_digit());
            if is_digits {
                return Err(SdkError::InvalidInput(format!(
                    "conversation_id '{conversation_id}' must be a 1:1 pair ('userA:userB' or \
                     'userA-userB') in connected-app mode so the SDK can identify both participants"
                )));
            }
            return Err(SdkError::InvalidInput(format!(
                "Connected apps cannot send in group or non-1:1 conversation '{conversation_id}': \
                 connected-app mode only supports 1:1 conversations"
            )));
        };

        if p1 == p2 {
            return Err(SdkError::InvalidInput(format!(
                "Connected apps cannot send in self-DM conversation '{conversation_id}': \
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

        let resolved_sender = self.resolve_connected_app_sender_from_store(
            &p1,
            &p2,
            &client_app_id,
            &owner_id,
            explicit_sender,
        )?;
        Ok((
            resolved_sender,
            Some(ResolvedConnectedApp {
                client_app_id,
                owner_id,
            }),
        ))
    }

    /// Parse a raw conversation key supplied in a params struct.
    pub(crate) fn conversation_key_from_bytes(
        bytes: &[u8],
    ) -> Result<XChatConversationKey, SdkError> {
        XChatConversationKey::from_bytes(bytes.to_vec()).ok_or_else(|| {
            SdkError::InvalidInput("Invalid conversation key (expected 32 bytes)".into())
        })
    }

    /// Encrypt a text message.
    pub fn encrypt_message(&self, params: &EncryptMessageParams) -> Result<SendPayload, SdkError> {
        let (sender_id, connected_app) =
            self.resolve_message_sender(&params.conversation_id, params.sender_id.as_deref())?;
        let signing_key_version =
            self.resolve_signing_key_version(params.signing_key_version.as_deref())?;
        let (ckey, conversation_key_version) = self.resolve_conversation_key(
            params.conversation_key.as_deref(),
            params.conversation_key_version.as_deref(),
            &params.conversation_id,
            &sender_id,
        )?;
        let signing_kp = self.get_signing_keypair_arc()?;
        let thrift_entities = params
            .entities
            .as_deref()
            .map(|entities| crate::pipeline::build_thrift_entities(entities, Some(&params.text)))
            .transpose()?;
        if let Some(a) = params.attachments.as_deref() {
            crate::pipeline::validate_attachment_descriptors(a)?;
            crate::pipeline::validate_attachment_fields(a)?;
        }
        let send_version = self.send_version();
        let message_id = Self::outgoing_message_id(
            send_version,
            &ckey,
            &conversation_key_version,
            &sender_id,
            &params.conversation_id,
            params.attachments.as_deref(),
        )?;
        let thrift_attachments = params
            .attachments
            .as_deref()
            .map(|a| crate::pipeline::build_outgoing_attachments(a, &message_id, send_version));
        let thrift_quick_reply = params
            .quick_reply
            .as_ref()
            .map(crate::pipeline::build_thrift_quick_reply);
        let thrift_ctas = params
            .ctas
            .as_deref()
            .map(crate::pipeline::build_thrift_ctas)
            .transpose()?
            .flatten();
        let content_bytes = crate::pipeline::build_message_content(
            &params.text,
            thrift_entities,
            thrift_attachments,
            thrift_quick_reply,
            thrift_ctas,
        )?;

        let mut api_params = crate::pipeline::EncryptAndSignParams::new(
            &ckey,
            &signing_kp.private,
            &message_id,
            &sender_id,
            &params.conversation_id,
            &content_bytes,
            &conversation_key_version,
            &signing_key_version,
        )
        .send_version(send_version)
        .connected_app(connected_app.as_ref().map(ResolvedConnectedApp::as_signing));
        api_params.should_notify = params.should_notify;
        api_params.ttl_msec = params.ttl_msec;
        crate::pipeline::encrypt_and_sign(api_params)
    }

    /// Encrypt a forward of an existing message.
    ///
    /// The forward is a new message in `conversation_id`, built the way the
    /// X apps send one from their forward sheet: the original's full text
    /// and entities travel as the message's `forwarded_message`, the
    /// optional comment is the message's own text, `attachments` are the
    /// original's attachments uploaded again for this conversation, and the
    /// message is marked as sent from the forward sheet. Its id and files
    /// work as for [`Self::encrypt_message`].
    pub fn encrypt_forward(&self, params: &EncryptForwardParams) -> Result<SendPayload, SdkError> {
        let has_attachments = params.attachments.as_ref().is_some_and(|a| !a.is_empty());
        if params.forwarded_text.is_empty() && !has_attachments {
            return Err(SdkError::InvalidInput(
                "nothing to forward: pass the original message's text in forwarded_text, or its \
                 attachments, uploaded again to this conversation, in attachments"
                    .into(),
            ));
        }
        let comment = params.text.as_deref().filter(|t| !t.is_empty());
        if comment.is_none() && params.entities.as_ref().is_some_and(|e| !e.is_empty()) {
            return Err(SdkError::InvalidInput(
                "entities is set but text is empty: entities describe the comment, so pass the \
                 comment in text or leave entities unset"
                    .into(),
            ));
        }
        let (sender_id, connected_app) =
            self.resolve_message_sender(&params.conversation_id, params.sender_id.as_deref())?;
        let signing_key_version =
            self.resolve_signing_key_version(params.signing_key_version.as_deref())?;
        let (ckey, conversation_key_version) = self.resolve_conversation_key(
            params.conversation_key.as_deref(),
            params.conversation_key_version.as_deref(),
            &params.conversation_id,
            &sender_id,
        )?;
        let signing_kp = self.get_signing_keypair_arc()?;
        let thrift_entities = params
            .entities
            .as_deref()
            .map(|entities| crate::pipeline::build_thrift_entities(entities, comment))
            .transpose()?;
        // The forwarded message carries its entities unboxed.
        let forwarded_entities = params
            .forwarded_entities
            .as_deref()
            .map(|entities| {
                crate::pipeline::build_thrift_entities(entities, Some(&params.forwarded_text))
            })
            .transpose()?
            .map(|entities| entities.into_iter().map(|e| *e).collect::<Vec<_>>());
        if let Some(a) = params.attachments.as_deref() {
            crate::pipeline::validate_attachment_descriptors(a)?;
            crate::pipeline::validate_attachment_fields(a)?;
        }
        let send_version = self.send_version();
        let message_id = Self::outgoing_message_id(
            send_version,
            &ckey,
            &conversation_key_version,
            &sender_id,
            &params.conversation_id,
            params.attachments.as_deref(),
        )?;
        let thrift_attachments = params
            .attachments
            .as_deref()
            .map(|a| crate::pipeline::build_outgoing_attachments(a, &message_id, send_version));
        let forwarded = crate::thrift::product::ForwardedMessage::new(
            Some(params.forwarded_text.clone()),
            forwarded_entities,
        );
        let content_bytes = crate::pipeline::build_forward_content(
            comment,
            thrift_entities,
            thrift_attachments,
            forwarded,
        )?;

        let mut api_params = crate::pipeline::EncryptAndSignParams::new(
            &ckey,
            &signing_kp.private,
            &message_id,
            &sender_id,
            &params.conversation_id,
            &content_bytes,
            &conversation_key_version,
            &signing_key_version,
        )
        .send_version(send_version)
        .connected_app(connected_app.as_ref().map(ResolvedConnectedApp::as_signing));
        api_params.should_notify = params.should_notify;
        api_params.ttl_msec = params.ttl_msec;
        crate::pipeline::encrypt_and_sign(api_params)
    }

    /// Encrypt a reply.
    ///
    /// When `reply_to_event` is set, the reply preview (sequence id, message
    /// id, sender, text, entities, attachments) is derived from that raw
    /// signed event and the event itself is embedded so recipients can
    /// validate the preview. Explicit `reply_to_*` fields override the
    /// derived values, apart from `reply_to_message_id`, which must be the id
    /// the event carries.
    pub fn encrypt_reply(&self, params: &EncryptReplyParams) -> Result<SendPayload, SdkError> {
        let (sender_id, connected_app) =
            self.resolve_message_sender(&params.conversation_id, params.sender_id.as_deref())?;
        let signing_key_version =
            self.resolve_signing_key_version(params.signing_key_version.as_deref())?;
        let (ckey, conversation_key_version) = self.resolve_conversation_key(
            params.conversation_key.as_deref(),
            params.conversation_key_version.as_deref(),
            &params.conversation_id,
            &sender_id,
        )?;
        let signing_kp = self.get_signing_keypair_arc()?;
        let thrift_entities = params
            .entities
            .as_deref()
            .map(|entities| crate::pipeline::build_thrift_entities(entities, Some(&params.text)))
            .transpose()?;
        if let Some(a) = params.attachments.as_deref() {
            crate::pipeline::validate_attachment_descriptors(a)?;
            crate::pipeline::validate_attachment_fields(a)?;
        }
        let send_version = self.send_version();
        let message_id = Self::outgoing_message_id(
            send_version,
            &ckey,
            &conversation_key_version,
            &sender_id,
            &params.conversation_id,
            params.attachments.as_deref(),
        )?;
        let thrift_attachments = params
            .attachments
            .as_deref()
            .map(|a| crate::pipeline::build_outgoing_attachments(a, &message_id, send_version));

        let thrift_quick_reply = params
            .quick_reply
            .as_ref()
            .map(crate::pipeline::build_thrift_quick_reply);
        let thrift_ctas = params
            .ctas
            .as_deref()
            .map(crate::pipeline::build_thrift_ctas)
            .transpose()?
            .flatten();

        let (preview, embedded_signers) =
            self.build_reply_preview(params, &ckey, &conversation_key_version)?;

        let content_bytes = crate::pipeline::build_message_content_with_preview(
            &params.text,
            preview,
            thrift_entities,
            thrift_attachments,
            thrift_quick_reply,
            thrift_ctas,
        )?;

        let mut api_params = crate::pipeline::EncryptAndSignParams::new(
            &ckey,
            &signing_kp.private,
            &message_id,
            &sender_id,
            &params.conversation_id,
            &content_bytes,
            &conversation_key_version,
            &signing_key_version,
        )
        .send_version(send_version)
        .embedded_signers(embedded_signers)
        .connected_app(connected_app.as_ref().map(ResolvedConnectedApp::as_signing));
        api_params.should_notify = params.should_notify;
        api_params.ttl_msec = params.ttl_msec;
        crate::pipeline::encrypt_and_sign(api_params)
    }

    /// Encrypt a reaction-add.
    ///
    /// When `target_event` is set, the conversation id and target sequence id
    /// are derived from that raw event; explicit fields override them.
    /// `target_attachment_id` narrows the reaction to one attachment of the
    /// target and requires `target_event`.
    pub fn encrypt_add_reaction(
        &self,
        params: &EncryptReactionParams,
    ) -> Result<SendPayload, SdkError> {
        let (conversation_id, target_sequence_id) = Self::resolve_reaction_target(params)?;
        let (sender_id, connected_app) =
            self.resolve_message_sender(&conversation_id, params.sender_id.as_deref())?;
        let signing_key_version =
            self.resolve_signing_key_version(params.signing_key_version.as_deref())?;
        let (ckey, conversation_key_version) = self.resolve_conversation_key(
            params.conversation_key.as_deref(),
            params.conversation_key_version.as_deref(),
            &conversation_id,
            &sender_id,
        )?;
        let attachment_id = self.resolve_reaction_attachment(
            params,
            &conversation_id,
            &target_sequence_id,
            &ckey,
            &conversation_key_version,
        )?;
        let signing_kp = self.get_signing_keypair_arc()?;
        let content_bytes = crate::pipeline::build_reaction_add_content(
            &target_sequence_id,
            &params.emoji,
            attachment_id.as_deref(),
        )?;
        let message_id = Self::generate_message_id();
        let send_version = self.send_version();
        let mut api_params = crate::pipeline::EncryptAndSignParams::new(
            &ckey,
            &signing_kp.private,
            &message_id,
            &sender_id,
            &conversation_id,
            &content_bytes,
            &conversation_key_version,
            &signing_key_version,
        )
        .send_version(send_version)
        .connected_app(connected_app.as_ref().map(ResolvedConnectedApp::as_signing));
        if send_version == crate::pipeline::SendVersion::V1 {
            api_params.should_notify =
                Some(crate::pipeline::is_one_to_one(&conversation_id, &sender_id));
        }
        crate::pipeline::encrypt_and_sign(api_params)
    }

    /// Encrypt a reaction-remove.
    ///
    /// When `target_event` is set, the conversation id and target sequence id
    /// are derived from that raw event; explicit fields override them.
    /// `target_attachment_id` must be the one the reaction was added with.
    pub fn encrypt_remove_reaction(
        &self,
        params: &EncryptReactionParams,
    ) -> Result<SendPayload, SdkError> {
        let (conversation_id, target_sequence_id) = Self::resolve_reaction_target(params)?;
        let (sender_id, connected_app) =
            self.resolve_message_sender(&conversation_id, params.sender_id.as_deref())?;
        let signing_key_version =
            self.resolve_signing_key_version(params.signing_key_version.as_deref())?;
        let (ckey, conversation_key_version) = self.resolve_conversation_key(
            params.conversation_key.as_deref(),
            params.conversation_key_version.as_deref(),
            &conversation_id,
            &sender_id,
        )?;
        let attachment_id = self.resolve_reaction_attachment(
            params,
            &conversation_id,
            &target_sequence_id,
            &ckey,
            &conversation_key_version,
        )?;
        let signing_kp = self.get_signing_keypair_arc()?;
        let content_bytes = crate::pipeline::build_reaction_remove_content(
            &target_sequence_id,
            &params.emoji,
            attachment_id.as_deref(),
        )?;
        let message_id = Self::generate_message_id();
        let send_version = self.send_version();
        let mut api_params = crate::pipeline::EncryptAndSignParams::new(
            &ckey,
            &signing_kp.private,
            &message_id,
            &sender_id,
            &conversation_id,
            &content_bytes,
            &conversation_key_version,
            &signing_key_version,
        )
        .send_version(send_version)
        .connected_app(connected_app.as_ref().map(ResolvedConnectedApp::as_signing));
        if send_version == crate::pipeline::SendVersion::V1 {
            api_params.should_notify = Some(false);
        }
        crate::pipeline::encrypt_and_sign(api_params)
    }

    /// Encrypt a message edit.
    ///
    /// The edit replaces the target message's text (and entities) for every
    /// recipient; it is sent through the same message-create channel as a
    /// regular message and carries its own fresh message id.
    ///
    /// When `target_event` is set, the conversation id, the target sequence
    /// id and, for a v1 edit, the target message id are derived from that raw
    /// event; explicit fields override them, apart from `target_message_id`,
    /// which must be the id the event carries.
    pub fn encrypt_edit(&self, params: &EncryptEditParams) -> Result<SendPayload, SdkError> {
        let (conversation_id, target_sequence_id) = Self::resolve_event_target(
            params.target_event.as_deref(),
            params.conversation_id.as_deref(),
            params.target_message_sequence_id.as_deref(),
        )?;
        let (sender_id, connected_app) =
            self.resolve_message_sender(&conversation_id, params.sender_id.as_deref())?;
        let signing_key_version =
            self.resolve_signing_key_version(params.signing_key_version.as_deref())?;
        let (ckey, conversation_key_version) = self.resolve_conversation_key(
            params.conversation_key.as_deref(),
            params.conversation_key_version.as_deref(),
            &conversation_id,
            &sender_id,
        )?;
        let signing_kp = self.get_signing_keypair_arc()?;
        // The target event is read leniently: an unparsable one already fails
        // above unless explicit fields made it unnecessary, and then only the
        // message id it would give is lost.
        let target_message_id = same_message_id(
            "target_message_id",
            params.target_message_id.clone().filter(|v| !v.is_empty()),
            "target_event",
            params
                .target_event
                .as_deref()
                .filter(|v| !v.is_empty())
                .and_then(|b64| Self::parse_event_b64(b64).ok())
                .and_then(|event| event.message_id),
        )?;
        // Only v1 edits name the message they edit; a v0 edit carries no
        // target message id.
        let send_version = self.send_version();
        let target_message_id =
            target_message_id.filter(|_| send_version == crate::pipeline::SendVersion::V1);
        let content_bytes = crate::pipeline::build_message_edit_content(
            &target_sequence_id,
            &params.updated_text,
            params.entities.as_deref(),
            target_message_id.as_deref(),
        )?;
        let message_id = Self::generate_message_id();
        let mut api_params = crate::pipeline::EncryptAndSignParams::new(
            &ckey,
            &signing_kp.private,
            &message_id,
            &sender_id,
            &conversation_id,
            &content_bytes,
            &conversation_key_version,
            &signing_key_version,
        )
        .send_version(send_version)
        .connected_app(connected_app.as_ref().map(ResolvedConnectedApp::as_signing));
        if send_version == crate::pipeline::SendVersion::V1 {
            api_params.should_notify = Some(false);
        }
        crate::pipeline::encrypt_and_sign(api_params)
    }

    /// Build the signed action for deleting messages from a conversation.
    ///
    /// A delete is a plaintext `MessageDeleteEvent`, not an encrypted
    /// message: the result's one `action_signatures` entry carries the
    /// encoded event detail and its signature, nested as the request nests
    /// it. The SDK generates the action's message id; read it back from the
    /// entry.
    pub fn prepare_message_delete(
        &self,
        params: &MessageDeleteParams,
    ) -> Result<PreparedAction, SdkError> {
        self.reject_if_connected_app_mode("prepare_message_delete")?;
        if params.sequence_ids.is_empty() {
            return Err(SdkError::InvalidInput(
                "sequence_ids is empty: pass at least one message to delete".into(),
            ));
        }
        if params.sequence_ids.iter().any(String::is_empty) {
            return Err(SdkError::InvalidInput(
                "sequence_ids contains an empty id: every entry must name a message".into(),
            ));
        }
        if params.conversation_id.is_empty() {
            return Err(SdkError::InvalidInput(
                "conversation_id is empty: pass the conversation the messages belong to".into(),
            ));
        }
        let sender_id = self.resolve_sender_id(params.sender_id.as_deref())?;
        let signing_key_version =
            self.resolve_signing_key_version(params.signing_key_version.as_deref())?;
        let conversation_id =
            crate::pipeline::canonical_conversation_id(&params.conversation_id, &sender_id);

        let delete_action = if params.delete_for_all {
            crate::thrift::event::DeleteMessageAction::DELETE_FOR_ALL
        } else {
            crate::thrift::event::DeleteMessageAction::DELETE_FOR_SELF
        };
        let detail = crate::thrift::event::MessageEventDetail::MessageDeleteEvent(
            crate::thrift::event::MessageDeleteEvent {
                sequence_ids: Some(params.sequence_ids.clone()),
                delete_message_action: Some(delete_action),
                pme_sequence_ids: None,
            },
        );
        let signature = self.sign_action_event(
            &signing_key_version,
            &sender_id,
            &conversation_id,
            crate::signatures::CURRENT_SIGNATURE_VERSION,
            detail,
            None,
        )?;
        let action_signatures = vec![signature];
        let rest_conversation_id =
            super::conversation_key_store::rest_conversation_id(&conversation_id);
        let delete_message_action = if params.delete_for_all {
            "delete_for_all"
        } else {
            "delete_for_self"
        };
        let request_body = serde_json::json!({
            "sequence_ids": &params.sequence_ids,
            "delete_message_action": delete_message_action,
            "action_signatures": &action_signatures,
        });
        Ok(PreparedAction {
            action_signatures,
            rest_conversation_id,
            request_body,
        })
    }

    /// Build the signed action for marking a conversation read.
    ///
    /// A read receipt is a plaintext `MarkConversationReadEvent`, not an
    /// encrypted message: the result's one `action_signatures` entry carries
    /// the encoded event detail and its signature, nested as the
    /// conversation-change requests nest theirs, for the mark-read request
    /// (`POST /2/chat/conversations/{id}/read`). The SDK generates the
    /// action's message id; read it back from the entry. An unset
    /// `seen_at_msec` reads the system clock.
    pub fn prepare_mark_conversation_read(
        &self,
        params: &MarkConversationReadParams,
    ) -> Result<PreparedAction, SdkError> {
        if params.conversation_id.is_empty() {
            return Err(SdkError::InvalidInput(
                "conversation_id is empty: pass the conversation being marked read".into(),
            ));
        }
        if params.seen_until_sequence_id.is_empty() {
            return Err(SdkError::InvalidInput(
                "seen_until_sequence_id is empty: pass the sequence_id of the newest event read"
                    .into(),
            ));
        }
        let (sender_id, connected_app) =
            self.resolve_message_sender(&params.conversation_id, params.sender_id.as_deref())?;
        let signing_key_version =
            self.resolve_signing_key_version(params.signing_key_version.as_deref())?;
        let conversation_id =
            crate::pipeline::canonical_conversation_id(&params.conversation_id, &sender_id);
        let seen_at_msec = params.seen_at_msec.unwrap_or_else(now_msec);

        let detail = crate::thrift::event::MessageEventDetail::MarkConversationReadEvent(
            crate::thrift::event::MarkConversationReadEvent {
                seen_until_sequence_id: Some(params.seen_until_sequence_id.clone()),
                seen_at_millis: Some(seen_at_msec),
                is_grok: None,
            },
        );
        let signature = match connected_app {
            Some(app) => self.sign_connected_app_action_event(
                &app.client_app_id,
                &app.owner_id,
                &signing_key_version,
                &sender_id,
                &conversation_id,
                crate::signatures::CURRENT_SIGNATURE_VERSION,
                detail,
            )?,
            None => self.sign_action_event(
                &signing_key_version,
                &sender_id,
                &conversation_id,
                crate::signatures::CURRENT_SIGNATURE_VERSION,
                detail,
                None,
            )?,
        };
        let action_signatures = vec![signature];
        let rest_conversation_id =
            super::conversation_key_store::rest_conversation_id(&conversation_id);
        let request_body = serde_json::json!({
            "action_signatures": &action_signatures,
        });
        Ok(PreparedAction {
            action_signatures,
            rest_conversation_id,
            request_body,
        })
    }

    /// Check a reaction's `target_attachment_id` against the decrypted
    /// `target_event` and return it, or `None` when the reaction targets the
    /// whole message.
    fn resolve_reaction_attachment(
        &self,
        params: &EncryptReactionParams,
        conversation_id: &str,
        target_sequence_id: &str,
        ckey: &XChatConversationKey,
        conversation_key_version: &str,
    ) -> Result<Option<String>, SdkError> {
        let Some(attachment_id) = params
            .target_attachment_id
            .as_deref()
            .filter(|v| !v.is_empty())
        else {
            return Ok(None);
        };
        let raw_b64 = params
            .target_event
            .as_deref()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                SdkError::InvalidInput(
                    "target_attachment_id needs target_event: pass the raw event being \
                     reacted to so the SDK can check the attachment belongs to it"
                        .into(),
                )
            })?;
        let raw = Self::parse_event_b64(raw_b64)?;
        // Explicit ids override target_event, so they must name the same
        // message or the check below would vouch for a different one.
        if raw.conversation_id.as_deref() != Some(conversation_id) {
            return Err(SdkError::InvalidInput(
                "conversation_id does not match target_event: leave conversation_id unset \
                 or pass the conversation target_event belongs to"
                    .into(),
            ));
        }
        if raw.sequence_id.as_deref() != Some(target_sequence_id) {
            return Err(SdkError::InvalidInput(
                "target_message_sequence_id does not match target_event: leave \
                 target_message_sequence_id unset or pass target_event's sequence id"
                    .into(),
            ));
        }
        let key = self
            .raw_event_contents_key(
                &raw,
                Some(ckey),
                Some(conversation_key_version),
                &[],
                &HashMap::new(),
            )
            .map_err(|e| match e {
                SdkError::Crypto(CryptoError::DecryptionFailed(_)) => {
                    SdkError::Crypto(CryptoError::DecryptionFailed(
                        "cannot decrypt target_event to check target_attachment_id: no known \
                         conversation key opens it; decrypt the conversation's events with the \
                         key cache on first, or leave target_attachment_id unset to react to \
                         the whole message"
                            .into(),
                    ))
                }
                other => other,
            })?;
        let plaintext = Self::open_raw_event(&raw, key.as_ref())?;
        let MessageEntryContents::Message(original) =
            Self::parse_thrift_entry_contents(&plaintext)?
        else {
            return Err(SdkError::InvalidInput(
                "target_event is not a message, so it has no attachments: leave \
                 target_attachment_id unset"
                    .into(),
            ));
        };
        find_attachment(
            original.attachments.as_deref(),
            attachment_id,
            "target_attachment_id",
            "target_event",
        )?;
        Ok(Some(attachment_id.to_string()))
    }

    /// Resolve a reaction's conversation id and target sequence id from the
    /// explicit fields or, when unset, from the parsed `target_event`.
    pub(super) fn resolve_reaction_target(
        params: &EncryptReactionParams,
    ) -> Result<(String, String), SdkError> {
        Self::resolve_event_target(
            params.target_event.as_deref(),
            params.conversation_id.as_deref(),
            params.target_message_sequence_id.as_deref(),
        )
    }

    /// Resolve a target message's conversation id and sequence id from the
    /// explicit fields or, when unset, from the parsed `target_event`.
    pub(super) fn resolve_event_target(
        target_event: Option<&str>,
        conversation_id: Option<&str>,
        target_message_sequence_id: Option<&str>,
    ) -> Result<(String, String), SdkError> {
        let explicit_conv = conversation_id.filter(|v| !v.is_empty());
        let explicit_seq = target_message_sequence_id.filter(|v| !v.is_empty());
        if let (Some(conv), Some(seq)) = (explicit_conv, explicit_seq) {
            return Ok((conv.to_string(), seq.to_string()));
        }

        let parsed = match target_event.filter(|v| !v.is_empty()) {
            Some(event_b64) => Some(Self::parse_event_b64(event_b64)?),
            None => None,
        };
        let conversation_id = match explicit_conv {
            Some(v) => v.to_string(),
            None => parsed
                .as_ref()
                .and_then(|p| p.conversation_id.clone())
                .ok_or_else(|| {
                    SdkError::InvalidInput(
                        "conversation_id is not set: pass target_event or conversation_id".into(),
                    )
                })?,
        };
        let target_sequence_id = match explicit_seq {
            Some(v) => v.to_string(),
            None => parsed
                .as_ref()
                .and_then(|p| p.sequence_id.clone())
                .ok_or_else(|| {
                    SdkError::InvalidInput(
                        "target_message_sequence_id is not set: pass target_event or \
                         target_message_sequence_id"
                            .into(),
                    )
                })?,
        };
        Ok((conversation_id, target_sequence_id))
    }

    /// Parse decrypted content bytes into the wire-level entry contents.
    pub(super) fn parse_thrift_entry_contents(
        data: &[u8],
    ) -> Result<MessageEntryContents, SdkError> {
        let cursor = Cursor::new(data);
        let mut raw = TBinaryInputProtocol::new(cursor, true);
        let mut protocol = BoundedProtocol::new(&mut raw);
        let holder = MessageEntryHolder::read_from_in_protocol(&mut protocol)
            .map_err(|e| SdkError::Parse(format!("Content parse error: {}", e)))?;
        holder
            .contents
            .map(|c| *c)
            .ok_or_else(|| SdkError::Parse("content carries no entry".into()))
    }

    /// Parse decrypted content bytes into the wire-level `MessageContents`.
    ///
    /// Errors when the content is not a text message (reactions, edits, and
    /// markers cannot anchor a reply preview).
    pub(super) fn parse_thrift_message_contents(
        data: &[u8],
    ) -> Result<crate::thrift::product::MessageContents, SdkError> {
        match Self::parse_thrift_entry_contents(data)? {
            MessageEntryContents::Message(msg) => Ok(*msg),
            _ => Err(SdkError::Parse("reply target is not a text message".into())),
        }
    }

    /// Parse decrypted content bytes into the wire-level `MessageEdit`.
    pub(super) fn parse_thrift_message_edit(
        data: &[u8],
    ) -> Result<crate::thrift::product::MessageEdit, SdkError> {
        match Self::parse_thrift_entry_contents(data)? {
            MessageEntryContents::MessageEdit(edit) => Ok(*edit),
            _ => Err(SdkError::Parse("edit event is not a message edit".into())),
        }
    }

    /// The message key of a `MessageCreateEvent` that uses one, derived from
    /// its conversation key and the event's own sender and message id;
    /// `None` when the event uses the conversation key directly.
    pub(super) fn message_key_for(
        event: &MessageEvent,
        conversation_key: &XChatConversationKey,
    ) -> Result<Option<XChatConversationKey>, SdkError> {
        let Some(MessageEventDetail::MessageCreateEvent(mce)) = &event.detail else {
            return Ok(None);
        };
        if !message_keys::uses_message_key(mce.contents_encryption_version) {
            return Ok(None);
        }
        let (Some(sender_id), Some(message_id)) =
            (event.sender_id.as_deref(), event.message_id.as_deref())
        else {
            return Err(SdkError::Crypto(CryptoError::DecryptionFailed(
                "message key needs the event's sender id and message id".into(),
            )));
        };
        Ok(Some(message_keys::derive_message_key(
            conversation_key,
            sender_id,
            message_id,
        )?))
    }

    /// Whether a raw event is a `MessageCreateEvent` encrypted under a
    /// message key.
    pub(super) fn uses_message_key(raw: &MessageEvent) -> bool {
        matches!(
            &raw.detail,
            Some(MessageEventDetail::MessageCreateEvent(mce))
                if message_keys::uses_message_key(mce.contents_encryption_version)
        )
    }

    /// The key that opens a raw `MessageCreateEvent`'s contents: its message
    /// key when it uses one, otherwise the conversation key for its key
    /// version, from `extra_keys`, the outer message's key, the key cache, or
    /// the supplied key-change events, in that order. `None` when the
    /// contents are plaintext.
    ///
    /// A wrong key cannot yield wrong plaintext — the cipher authenticates —
    /// so key-change events are usable here without their own verification.
    pub(super) fn raw_event_contents_key(
        &self,
        raw: &MessageEvent,
        outer_key: Option<&XChatConversationKey>,
        outer_version: Option<&str>,
        key_changes: &[MessageEvent],
        extra_keys: &HashMap<String, XChatConversationKey>,
    ) -> Result<Option<XChatConversationKey>, SdkError> {
        let Some(MessageEventDetail::MessageCreateEvent(mce)) = &raw.detail else {
            return Err(SdkError::Parse(
                "raw event is not a MessageCreateEvent".into(),
            ));
        };
        let Some(version) = mce.conversation_key_version.as_deref() else {
            return Ok(None);
        };

        let conversation_key = extra_keys
            .get(version)
            .cloned()
            .or_else(|| {
                outer_key
                    .filter(|_| outer_version == Some(version))
                    .cloned()
            })
            .or_else(|| {
                raw.conversation_id
                    .as_deref()
                    .and_then(|conv_id| self.cached_key_for(conv_id, version))
            })
            .or_else(|| {
                key_changes
                    .iter()
                    .find_map(|kce_event| match &kce_event.detail {
                        Some(MessageEventDetail::ConversationKeyChangeEvent(kce))
                            if kce.conversation_key_version.as_deref() == Some(version) =>
                        {
                            self.decrypt_key_change_ckey(kce)
                        }
                        _ => None,
                    })
            })
            .ok_or_else(|| {
                SdkError::Crypto(CryptoError::DecryptionFailed(format!(
                    "no conversation key for version '{}' of the replied-to message; \
                     pass reply_to_ckces with its key-change event",
                    version
                )))
            })?;
        Ok(Some(
            Self::message_key_for(raw, &conversation_key)?.unwrap_or(conversation_key),
        ))
    }

    /// Decrypt a raw `MessageCreateEvent`'s contents with `key`, or return
    /// them as is when the event carries plaintext (`key` is `None`).
    pub(super) fn open_raw_event(
        raw: &MessageEvent,
        key: Option<&XChatConversationKey>,
    ) -> Result<Vec<u8>, SdkError> {
        let Some(MessageEventDetail::MessageCreateEvent(mce)) = &raw.detail else {
            return Err(SdkError::Parse(
                "raw event is not a MessageCreateEvent".into(),
            ));
        };
        let contents = mce
            .contents
            .as_ref()
            .ok_or_else(|| SdkError::Parse("raw event has no contents".into()))?;
        match key {
            Some(key) => Ok(decrypt_message_bytes(key, contents)?),
            None => Ok(contents.clone()),
        }
    }

    /// Decrypt an event quoted by a received reply. A message-key event
    /// opens with the key the reply carries for it when there is one, which
    /// must be a 32-byte key; otherwise its key is resolved like any raw
    /// event's, from the receiver's own keys. Returns the plaintext and, for
    /// a message-key event, the message key that opened it.
    pub(super) fn open_quoted_event(
        &self,
        raw: &MessageEvent,
        carried_key: Option<&[u8]>,
        conversation_keys: &HashMap<String, XChatConversationKey>,
    ) -> Result<(Vec<u8>, Option<XChatConversationKey>), SdkError> {
        let uses_message_key = Self::uses_message_key(raw);
        let key =
            match carried_key.filter(|_| uses_message_key) {
                Some(bytes) => Some(XChatConversationKey::from_bytes(bytes.to_vec()).ok_or_else(
                    || SdkError::Parse("carried message key must be 32 bytes".into()),
                )?),
                None => self.raw_event_contents_key(raw, None, None, &[], conversation_keys)?,
            };
        let plaintext = Self::open_raw_event(raw, key.as_ref())?;
        Ok((plaintext, key.filter(|_| uses_message_key)))
    }

    /// Build the wire `ReplyingToPreview` for an outgoing reply, with the
    /// signers of the events it embeds.
    ///
    /// When `reply_to_event` is set, the preview fields are derived from the
    /// decrypted original and the raw signed event is embedded so recipients
    /// can validate the preview; explicit `reply_to_*` fields override the
    /// derived values. Without it, the preview is built from the explicit
    /// fields alone and embeds no event.
    pub(super) fn build_reply_preview(
        &self,
        params: &EncryptReplyParams,
        outer_key: &XChatConversationKey,
        outer_version: &str,
    ) -> Result<
        (
            crate::thrift::product::ReplyingToPreview,
            Vec<crate::pipeline::EmbeddedSigner>,
        ),
        SdkError,
    > {
        // A preview's entities index the quoted message's text, which the
        // preview may carry only the start of, so their end isn't bounded by
        // the preview's text.
        let thrift_reply_entities = params
            .reply_to_entities
            .as_deref()
            .map(|entities| crate::pipeline::build_thrift_entities(entities, None))
            .transpose()?
            .map(|v| v.into_iter().map(|b| *b).collect::<Vec<_>>());
        // Only the attachments' plaintext hashes are checked here. The
        // attachment-combination guard deliberately does not apply: a reply
        // preview mirrors an already-sent original (which receivers validate
        // against the embedded raw event), so rejecting it would block
        // replying to messages that carry such lists.
        if let Some(attachments) = params.reply_to_attachments.as_deref() {
            crate::pipeline::validate_plaintext_sha256s(attachments)?;
        }
        let thrift_reply_attachments = params
            .reply_to_attachments
            .as_deref()
            .map(crate::pipeline::build_thrift_attachments);
        let explicit_sequence_id = params
            .reply_to_sequence_id
            .clone()
            .filter(|v| !v.is_empty());
        let explicit_message_id = params.reply_to_message_id.clone().filter(|v| !v.is_empty());
        let explicit_sender_id = match params
            .reply_to_sender_id
            .as_deref()
            .filter(|v| !v.is_empty())
        {
            Some(id) => {
                crate::pipeline::validate_user_id("reply_to_sender_id", id)?;
                id.parse::<i64>().ok()
            }
            None => None,
        };
        let reply_attachment_id = params
            .reply_to_attachment_id
            .clone()
            .filter(|v| !v.is_empty());
        if reply_attachment_id.is_some() && params.reply_to_attachments.is_some() {
            return Err(SdkError::InvalidInput(
                "reply_to_attachment_id and reply_to_attachments cannot both be set: the SDK \
                 quotes the chosen attachment itself, so leave reply_to_attachments unset"
                    .into(),
            ));
        }

        let Some(raw_b64) = params.reply_to_event.as_deref().filter(|v| !v.is_empty()) else {
            if reply_attachment_id.is_some() {
                return Err(SdkError::InvalidInput(
                    "reply_to_attachment_id needs reply_to_event: pass the raw event being \
                     replied to so the SDK can find the attachment and quote it"
                        .into(),
                ));
            }
            let sequence_id = explicit_sequence_id.ok_or_else(|| {
                SdkError::InvalidInput(
                    "reply target is not set: pass reply_to_event or reply_to_sequence_id".into(),
                )
            })?;
            let preview = crate::thrift::product::ReplyingToPreview::new(
                explicit_sender_id,
                params.reply_to_text.clone(),
                thrift_reply_entities,
                thrift_reply_attachments,
                None::<String>,
                Some(sequence_id),
                explicit_message_id,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            );
            return Ok((preview, Vec::new()));
        };

        let raw = Self::parse_event_b64(raw_b64)?;
        let edit_event = match params
            .reply_to_edit_event
            .as_deref()
            .filter(|v| !v.is_empty())
        {
            Some(b64) => Some(Self::parse_event_b64(b64)?),
            None => None,
        };
        let key_changes: Vec<MessageEvent> = params
            .reply_to_ckces
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter(|b64| !b64.is_empty())
            .map(|b64| Self::parse_event_b64(b64))
            .collect::<Result<_, _>>()?;

        // Each override stands on its own: the original is decrypted whenever
        // any preview field is left unset, and skipped only when the
        // overrides cover every derived field.
        let need_original = params.reply_to_text.is_none()
            || thrift_reply_entities.is_none()
            || thrift_reply_attachments.is_none()
            || reply_attachment_id.is_some();
        // When the original was edited, the preview quotes what the message
        // says now, so text and entities derive from the edit's contents;
        // attachments stay with the original (edits do not carry them).
        let need_edit = edit_event.is_some()
            && (params.reply_to_text.is_none() || thrift_reply_entities.is_none());

        // A quoted message-key event's key is resolved even when its
        // contents are not needed, so the reply can carry it; failing to
        // resolve it then only means the reply carries no key.
        let original_key = if need_original || Self::uses_message_key(&raw) {
            match self.raw_event_contents_key(
                &raw,
                Some(outer_key),
                Some(outer_version),
                &key_changes,
                &HashMap::new(),
            ) {
                Ok(key) => key,
                Err(e) if need_original => return Err(e),
                Err(_) => None,
            }
        } else {
            None
        };
        let edit_key = match &edit_event {
            Some(edit) if need_edit || Self::uses_message_key(edit) => {
                match self.raw_event_contents_key(
                    edit,
                    Some(outer_key),
                    Some(outer_version),
                    &key_changes,
                    &HashMap::new(),
                ) {
                    Ok(key) => key,
                    Err(e) if need_edit => return Err(e),
                    Err(_) => None,
                }
            }
            _ => None,
        };

        let original = if need_original {
            let plaintext = Self::open_raw_event(&raw, original_key.as_ref())?;
            Some(Self::parse_thrift_message_contents(&plaintext)?)
        } else {
            None
        };
        let edited = match &edit_event {
            Some(edit) if need_edit => {
                let plaintext = Self::open_raw_event(edit, edit_key.as_ref())?;
                Some(Self::parse_thrift_message_edit(&plaintext)?)
            }
            _ => None,
        };

        // Only per-message keys are carried; a conversation key never is.
        let raw_event_message_key = original_key
            .filter(|_| Self::uses_message_key(&raw))
            .map(|k| k.to_bytes());
        let raw_event_edit_message_key = match &edit_event {
            Some(edit) if Self::uses_message_key(edit) => edit_key.map(|k| k.to_bytes()),
            _ => None,
        };

        let sequence_id = explicit_sequence_id
            .or_else(|| raw.sequence_id.clone())
            .ok_or_else(|| {
                SdkError::InvalidInput("reply_to_event carries no sequence_id".into())
            })?;
        let sender_id = explicit_sender_id
            .or_else(|| raw.sender_id.as_deref().and_then(|s| s.parse::<i64>().ok()));
        let message_text = params.reply_to_text.clone().or_else(|| match &edited {
            Some(edit) => edit.updated_text.clone(),
            None => original.as_ref().and_then(|m| m.message_text.clone()),
        });
        let entities = thrift_reply_entities.or_else(|| match &edited {
            Some(edit) => edit.entities.clone(),
            None => original
                .as_ref()
                .and_then(|m| m.entities.as_ref())
                .map(|e| e.iter().map(|b| (**b).clone()).collect()),
        });
        // A reply to one attachment quotes only that attachment.
        let attachments = match reply_attachment_id.as_deref() {
            Some(id) => Some(vec![Box::new(
                find_attachment(
                    original.as_ref().and_then(|m| m.attachments.as_deref()),
                    id,
                    "reply_to_attachment_id",
                    "reply_to_event",
                )?
                .clone(),
            )]),
            None => thrift_reply_attachments
                .or_else(|| original.as_ref().and_then(|m| m.attachments.clone())),
        };

        let embedded_signers = std::iter::once(&raw)
            .chain(edit_event.as_ref())
            .filter_map(crate::pipeline::EmbeddedSigner::of)
            .collect();
        let message_id = same_message_id(
            "reply_to_message_id",
            explicit_message_id,
            "reply_to_event",
            raw.message_id.clone(),
        )?;

        // The preview embeds no key change: the ones `reply_to_ckces` carries
        // open the original only for this sender, and recipients open it with
        // their own keys.
        let preview = crate::thrift::product::ReplyingToPreview::new(
            sender_id,
            message_text,
            entities,
            attachments,
            None::<String>,
            Some(sequence_id),
            message_id,
            raw,
            edit_event,
            None::<Vec<MessageEvent>>,
            None,
            reply_attachment_id,
            raw_event_message_key,
            raw_event_edit_message_key,
        );
        Ok((preview, embedded_signers))
    }

    /// Validate a received reply preview against the raw signed original
    /// event embedded in it: verify the raw event's signature, decrypt its
    /// contents, and check every claim the preview makes against the
    /// decrypted original.
    pub(super) fn validate_reply_preview(
        &self,
        outer: &MessageEvent,
        preview: &crate::thrift::product::ReplyingToPreview,
        conversation_keys: &HashMap<String, XChatConversationKey>,
        all_signing_keys: &[SigningKeyEntry],
    ) -> ReplyPreviewValidation {
        let Some(raw) = preview.raw_event_message_create.as_ref() else {
            return ReplyPreviewValidation::Invalid;
        };
        // The original must belong to the same conversation as the reply;
        // otherwise a participant could attribute words from elsewhere.
        if raw.conversation_id.is_none() || raw.conversation_id != outer.conversation_id {
            return ReplyPreviewValidation::Invalid;
        }
        let Some(raw_detail) = raw.detail.as_ref() else {
            return ReplyPreviewValidation::Invalid;
        };
        if !matches!(raw_detail, MessageEventDetail::MessageCreateEvent(_)) {
            return ReplyPreviewValidation::Invalid;
        }
        // Same key selection as top-level events: filter to the raw event's
        // sender, then match the version embedded in its signature.
        let sender_keys: Vec<SigningKeyEntry> = match raw.sender_id.as_deref() {
            Some(sid) => all_signing_keys
                .iter()
                .filter(|k| k.user_id == sid)
                .cloned()
                .collect(),
            None => return ReplyPreviewValidation::Invalid,
        };
        if !self
            .check_event_signature(raw, raw_detail, &sender_keys, None)
            .is_verified()
        {
            return ReplyPreviewValidation::Invalid;
        }

        let Ok((plaintext, original_message_key)) = self.open_quoted_event(
            raw,
            preview.raw_event_message_key.as_deref(),
            conversation_keys,
        ) else {
            return ReplyPreviewValidation::Invalid;
        };
        let Ok(original) = Self::parse_thrift_message_contents(&plaintext) else {
            return ReplyPreviewValidation::Invalid;
        };

        if let Some(claimed_sender) = preview.sender_id {
            if raw.sender_id.as_deref() != Some(claimed_sender.to_string().as_str()) {
                return ReplyPreviewValidation::Invalid;
            }
        }
        if let Some(claimed_seq) = preview.replying_to_message_sequence_id.as_deref() {
            if raw.sequence_id.as_deref() != Some(claimed_seq) {
                return ReplyPreviewValidation::Invalid;
            }
        }
        if let Some(claimed_id) = preview.replying_to_message_id.as_deref() {
            if raw.message_id.as_deref() != Some(claimed_id) {
                return ReplyPreviewValidation::Invalid;
            }
        }

        // When an edit event is embedded, the preview quotes the edited
        // contents, so the text and entity claims are checked against the
        // edit; the edit itself must verify like the original and come from
        // the original's author. Attachment claims always check against the
        // original (edits do not carry attachments).
        let edited = match preview.raw_event_edit_message.as_ref() {
            None => None,
            Some(edit) => {
                if edit.conversation_id.is_none()
                    || edit.conversation_id != outer.conversation_id
                    || edit.sender_id.is_none()
                    || edit.sender_id != raw.sender_id
                {
                    return ReplyPreviewValidation::Invalid;
                }
                let Some(edit_detail) = edit.detail.as_ref() else {
                    return ReplyPreviewValidation::Invalid;
                };
                if !matches!(edit_detail, MessageEventDetail::MessageCreateEvent(_)) {
                    return ReplyPreviewValidation::Invalid;
                }
                if !self
                    .check_event_signature(edit, edit_detail, &sender_keys, None)
                    .is_verified()
                {
                    return ReplyPreviewValidation::Invalid;
                }
                let Ok((edit_plaintext, _)) = self.open_quoted_event(
                    edit,
                    preview.raw_event_edit_message_key.as_deref(),
                    conversation_keys,
                ) else {
                    return ReplyPreviewValidation::Invalid;
                };
                let Ok(edit_contents) = Self::parse_thrift_message_edit(&edit_plaintext) else {
                    return ReplyPreviewValidation::Invalid;
                };
                // An edit quoted with a message-key original must name that
                // original by its signed message id; an edit without one
                // cannot be tied to it.
                if original_message_key.is_some()
                    && (edit_contents.message_id.is_none()
                        || edit_contents.message_id != raw.message_id)
                {
                    return ReplyPreviewValidation::Invalid;
                }
                Some(edit_contents)
            }
        };
        let (quoted_text, entities_match) = match &edited {
            Some(edit) => (
                edit.updated_text.as_deref(),
                preview.entities == edit.entities,
            ),
            None => (
                original.message_text.as_deref(),
                match (&preview.entities, &original.entities) {
                    (None, None) => true,
                    (Some(claimed), Some(quoted)) => {
                        claimed.iter().eq(quoted.iter().map(|entity| &**entity))
                    }
                    _ => false,
                },
            ),
        };
        // A preview carries only the start of the quoted text, so the texts
        // are compared on their first `PREVIEW_TEXT_UNITS` UTF-16 code units;
        // the preview's entities must equal the quoted message's exactly.
        if preview_text(preview.message_text.as_deref()) != preview_text(quoted_text)
            || !entities_match
        {
            return ReplyPreviewValidation::Invalid;
        }
        if let Some(claimed_attachments) = preview.attachments.as_ref() {
            let original_attachments: Vec<ThriftMessageAttachment> = original
                .attachments
                .iter()
                .flatten()
                .filter_map(|a| claim_comparable(a))
                .collect();
            for attachment in claimed_attachments
                .iter()
                .filter_map(|a| claim_comparable(a))
            {
                if !original_attachments.contains(&attachment) {
                    return ReplyPreviewValidation::Invalid;
                }
            }
        }
        // A reply to one attachment must name one the original carries.
        if let Some(claimed_id) = preview.replying_to_attachment_id.as_deref() {
            if !original
                .attachments
                .iter()
                .flatten()
                .any(|a| thrift_attachment_id(a) == Some(claimed_id))
            {
                return ReplyPreviewValidation::Invalid;
            }
        }
        ReplyPreviewValidation::Valid
    }
}

/// An attachment's `attachment_id`; the kinds without one return `None`.
fn thrift_attachment_id(attachment: &ThriftMessageAttachment) -> Option<&str> {
    match attachment {
        ThriftMessageAttachment::Media(a) => a.attachment_id.as_deref(),
        ThriftMessageAttachment::Post(a) => a.attachment_id.as_deref(),
        ThriftMessageAttachment::Url(a) => a.attachment_id.as_deref(),
        ThriftMessageAttachment::UnifiedCard(a) => a.attachment_id.as_deref(),
        ThriftMessageAttachment::Jetfuel(a) => a.attachment_id.as_deref(),
        ThriftMessageAttachment::Money(_)
        | ThriftMessageAttachment::PaymentReceipt(_)
        | ThriftMessageAttachment::BotMessage(_) => None,
    }
}

/// The attachment of `attachments` whose `attachment_id` is `id` (named by
/// `field`, looked up in `source`); the error lists the ids there are, so
/// the caller can pick one.
fn find_attachment<'a>(
    attachments: Option<&'a [Box<ThriftMessageAttachment>]>,
    id: &str,
    field: &str,
    source: &str,
) -> Result<&'a ThriftMessageAttachment, SdkError> {
    let attachments = attachments.unwrap_or_default();
    if let Some(found) = attachments
        .iter()
        .find(|a| thrift_attachment_id(a) == Some(id))
    {
        return Ok(found);
    }
    let known: Vec<&str> = attachments
        .iter()
        .filter_map(|a| thrift_attachment_id(a))
        .collect();
    Err(SdkError::InvalidInput(if known.is_empty() {
        format!("{field} '{id}' not found: {source} has no attachments with an attachment_id")
    } else {
        format!(
            "{field} '{id}' not found in {source}: pass one of {}",
            known.join(", ")
        )
    }))
}

/// The message id a reply or edit names: the one its `event_field` event
/// carries, or `explicit` (from `explicit_field`) when the event carries
/// none. An `explicit` id that differs from the event's fails: recipients
/// reject a reply preview whose id is not its embedded original's, and an
/// edit's event and id must name the same message.
fn same_message_id(
    explicit_field: &str,
    explicit: Option<String>,
    event_field: &str,
    carried: Option<String>,
) -> Result<Option<String>, SdkError> {
    match (explicit, carried) {
        (Some(explicit), Some(carried)) if explicit != carried => {
            Err(SdkError::InvalidInput(format!(
                "{explicit_field} '{explicit}' is not the message_id '{carried}' that \
                 {event_field} carries: pass that id or leave {explicit_field} unset"
            )))
        }
        (explicit, carried) => Ok(carried.or(explicit)),
    }
}

/// How much of the quoted text a reply preview's text is compared on: the
/// first 140 UTF-16 code units, so a surrogate pair that straddles the
/// limit is cut in half.
const PREVIEW_TEXT_UNITS: usize = 140;

/// The start of `text` a reply preview's text is compared on; an absent text
/// counts as empty.
fn preview_text(text: Option<&str>) -> Vec<u16> {
    text.unwrap_or_default()
        .encode_utf16()
        .take(PREVIEW_TEXT_UNITS)
        .collect()
}
