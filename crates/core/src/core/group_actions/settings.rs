//! Conversation settings: the message TTL, mute state, screen-capture
//! protection, and archiving.

use crate::core::ChatCore;
use crate::error::SdkError;
use crate::params::{
    ConversationArchiveParams, ConversationDeleteParams, ConversationMuteParams,
    MessageTtlChangeParams, MessageTtlRemoveParams, ScreenCaptureParams,
};
use crate::thrift::event::{
    ArchiveConversation, ConversationDeleteEvent, ConversationMetadataChange,
    ConversationMetadataChangeEvent, DisableScreenCaptureBlocking, DisableScreenCaptureDetection,
    EnableScreenCaptureBlocking, EnableScreenCaptureDetection, MessageDurationChange,
    MessageDurationRemove, MessageEventDetail, MuteConversation, UnarchiveConversation,
    UnmuteConversation,
};
use crate::types::PreparedAction;

use super::{action_signatures_only_body, one_action, sign_change, ActionCtx};

impl ChatCore {
    /// Sign a message-TTL change. The signature covers `ttl_msec` only.
    pub fn prepare_message_ttl_change(
        &self,
        params: &MessageTtlChangeParams,
    ) -> Result<PreparedAction, SdkError> {
        let ctx = self.conversation_action_ctx(
            &params.conversation_id,
            params.sender_id.as_deref(),
            params.signing_key_version.as_deref(),
        )?;
        if params.ttl_msec < 0 {
            return Err(SdkError::InvalidInput(
                "ttl_msec is negative: pass the message TTL in milliseconds".into(),
            ));
        }
        let signature = sign_change(
            &ctx,
            metadata_detail(ConversationMetadataChange::MessageDurationChange(
                MessageDurationChange {
                    ttl_msec: Some(params.ttl_msec),
                    apply_to_all_messages: None,
                },
            )),
        )?;
        let request_body = serde_json::json!({
            "message_ttl_ms": params.ttl_msec.to_string(),
            "action_signatures": [&signature],
        });
        Ok(one_action(&ctx.conversation_id, signature, request_body))
    }

    /// Sign clearing a conversation's message TTL.
    pub fn prepare_message_ttl_remove(
        &self,
        params: &MessageTtlRemoveParams,
    ) -> Result<PreparedAction, SdkError> {
        let ctx = self.conversation_action_ctx(
            &params.conversation_id,
            params.sender_id.as_deref(),
            params.signing_key_version.as_deref(),
        )?;
        let signature = sign_change(
            &ctx,
            metadata_detail(ConversationMetadataChange::MessageDurationRemove(
                MessageDurationRemove {
                    current_ttl_msec: None,
                },
            )),
        )?;
        let request_body = action_signatures_only_body(&signature);
        Ok(one_action(&ctx.conversation_id, signature, request_body))
    }

    /// Sign muting or unmuting a conversation, group or one-to-one, for the
    /// signer alone.
    ///
    /// Mute state is the signer's own, so in direct mode the event is sent in
    /// the signer's self conversation (`{sender_id}:{sender_id}`) and names the
    /// muted conversation as its one id, in canonical form. In connected-app
    /// mode, the call validates the non-self 1:1 target and connected user and
    /// returns an unsigned request (`action_signatures: []`, `request_body: {}`).
    pub fn prepare_conversation_mute(
        &self,
        params: &ConversationMuteParams,
    ) -> Result<PreparedAction, SdkError> {
        if params.conversation_id.is_empty() {
            return Err(SdkError::InvalidInput(
                "conversation_id is empty: pass the conversation this action belongs to".into(),
            ));
        }
        let (sender_id, connected_app) =
            self.resolve_message_sender(&params.conversation_id, params.sender_id.as_deref())?;
        let target =
            crate::pipeline::canonical_conversation_id(&params.conversation_id, &sender_id)
                .into_owned();
        if connected_app.is_some() {
            return Ok(PreparedAction {
                action_signatures: Vec::new(),
                rest_conversation_id: crate::core::conversation_key_store::rest_conversation_id(
                    &target,
                ),
                request_body: serde_json::json!({}),
            });
        }
        let signing_key_version =
            self.resolve_signing_key_version(params.signing_key_version.as_deref())?;
        let signing_key = self.get_signing_private_key()?;
        let send_version = self.send_version();
        let ctx = ActionCtx {
            conversation_id: format!("{sender_id}:{sender_id}"),
            sender_id,
            signing_key_version,
            signing_key,
            send_version,
            signature_version: crate::core::signing::action_signature_version(
                send_version,
                crate::signatures::CURRENT_SIGNATURE_VERSION,
            ),
            connected_app: None,
        };
        let change = if params.muted {
            ConversationMetadataChange::MuteConversation(MuteConversation {
                muted_conversation_ids: Some(vec![target.clone()]),
            })
        } else {
            ConversationMetadataChange::UnmuteConversation(UnmuteConversation {
                unmuted_conversation_ids: Some(vec![target.clone()]),
            })
        };
        let signature = sign_change(&ctx, metadata_detail(change))?;
        let request_body = action_signatures_only_body(&signature);
        Ok(one_action(&target, signature, request_body))
    }

    /// Sign one screen-capture setting change.
    ///
    /// Blocking and detection each have an enable and a disable event. The
    /// signed payload has no fields after the conversation id. Detection
    /// event names are the ones this SDK's verifier reconstructs.
    pub fn prepare_screen_capture(
        &self,
        params: &ScreenCaptureParams,
    ) -> Result<PreparedAction, SdkError> {
        let ctx = self.conversation_action_ctx(
            &params.conversation_id,
            params.sender_id.as_deref(),
            params.signing_key_version.as_deref(),
        )?;
        let signature = sign_change(&ctx, metadata_detail(screen_capture_detail(params.change)))?;
        let request_body = match params.change {
            crate::types::ScreenCaptureChange::BlockingEnabled => serde_json::json!({
                "blocking": true,
                "blocking_action_signatures": [&signature],
            }),
            crate::types::ScreenCaptureChange::BlockingDisabled => serde_json::json!({
                "blocking": false,
                "blocking_action_signatures": [&signature],
            }),
            crate::types::ScreenCaptureChange::DetectionEnabled => serde_json::json!({
                "detection": true,
                "detection_action_signatures": [&signature],
            }),
            crate::types::ScreenCaptureChange::DetectionDisabled => serde_json::json!({
                "detection": false,
                "detection_action_signatures": [&signature],
            }),
        };
        Ok(one_action(&ctx.conversation_id, signature, request_body))
    }

    /// Sign archiving or unarchiving a conversation, group or one-to-one.
    ///
    /// The event's id list stays unset, as X clients sign it, so the signed
    /// payload has no fields after the conversation id.
    pub fn prepare_conversation_archive(
        &self,
        params: &ConversationArchiveParams,
    ) -> Result<PreparedAction, SdkError> {
        let ctx = self.conversation_action_ctx(
            &params.conversation_id,
            params.sender_id.as_deref(),
            params.signing_key_version.as_deref(),
        )?;
        let change = if params.archived {
            ConversationMetadataChange::ArchiveConversation(ArchiveConversation {
                archived_conversation_ids: None,
            })
        } else {
            ConversationMetadataChange::UnarchiveConversation(UnarchiveConversation {
                unarchived_conversation_ids: None,
            })
        };
        let signature = sign_change(&ctx, metadata_detail(change))?;
        let request_body = action_signatures_only_body(&signature);
        Ok(one_action(&ctx.conversation_id, signature, request_body))
    }

    /// Sign deleting a conversation, group or one-to-one, for the signer alone.
    ///
    /// `clear_conversation_options` stays unset, so the signed payload has no
    /// fields after the conversation id.
    pub fn prepare_conversation_delete(
        &self,
        params: &ConversationDeleteParams,
    ) -> Result<PreparedAction, SdkError> {
        let ctx = self.conversation_action_ctx(
            &params.conversation_id,
            params.sender_id.as_deref(),
            params.signing_key_version.as_deref(),
        )?;
        let detail = MessageEventDetail::ConversationDeleteEvent(ConversationDeleteEvent {
            conversation_id: Some(ctx.conversation_id.clone()),
            clear_conversation_options: None,
        });
        let signature = sign_change(&ctx, detail)?;
        let request_body = action_signatures_only_body(&signature);
        Ok(one_action(&ctx.conversation_id, signature, request_body))
    }
}

fn metadata_detail(change: ConversationMetadataChange) -> MessageEventDetail {
    MessageEventDetail::ConversationMetadataChangeEvent(ConversationMetadataChangeEvent {
        conversation_metadata_change: Some(change),
    })
}

fn screen_capture_detail(change: crate::types::ScreenCaptureChange) -> ConversationMetadataChange {
    use crate::types::ScreenCaptureChange as Change;
    match change {
        Change::BlockingEnabled => {
            ConversationMetadataChange::EnableScreenCaptureBlocking(EnableScreenCaptureBlocking {
                placeholder: None,
            })
        }
        Change::BlockingDisabled => {
            ConversationMetadataChange::DisableScreenCaptureBlocking(DisableScreenCaptureBlocking {
                placeholder: None,
            })
        }
        Change::DetectionEnabled => {
            ConversationMetadataChange::EnableScreenCaptureDetection(EnableScreenCaptureDetection {
                placeholder: None,
            })
        }
        Change::DetectionDisabled => ConversationMetadataChange::DisableScreenCaptureDetection(
            DisableScreenCaptureDetection { placeholder: None },
        ),
    }
}
