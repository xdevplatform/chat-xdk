//! Removing members, which rotates the conversation key for the members
//! who stay; leaving; and adding and removing admins.

use crate::core::{ChatCore, KeyChangeCall};
use crate::error::SdkError;
use crate::params::{
    GroupAdminsAddParams, GroupAdminsRemoveParams, GroupLeaveParams, GroupMembersRemoveParams,
};
use crate::signatures::ActionSignature;
use crate::thrift::event::{
    ConversationDeleteEvent, GroupAdminAddChange, GroupAdminRemoveChange, GroupChange,
    GroupMemberRemoveChange, MessageEventDetail,
};
use crate::types::{PreparedAction, PreparedConversationChange};

use super::{group_detail, require_user_ids, sign_change, sign_metadata, ActionCtx, GroupMetadata};

impl ChatCore {
    /// Sign a group member removal and rotate the conversation key for the
    /// members who stay.
    ///
    /// `public_keys` are the identity keys of the members who stay; empty,
    /// they are the stored public keys of `remaining_member_ids`
    /// ([`Self::add_public_keys`]). The
    /// result is a [`PreparedConversationChange`]: the new conversation key,
    /// its participant keys, and `action_signatures` in request order — the
    /// removal, which names the new key version; a title and a description
    /// change for each of `title` and `description` that is set, encrypted
    /// under the new key and marked as key-rotation re-encryptions, which
    /// recipients' decrypt drops; then the conversation-key change.
    ///
    /// The removal and the title and description changes sign at the version
    /// the chat's other actions sign at: 7 while sends are v0 and 10 while
    /// they are v1. The key change signs at that version, or at the highest
    /// version of a key change the chat signed or verified in this
    /// conversation when that is higher. Neither 7 nor 10 covers the
    /// removal's key version, which signature version 11 first signs.
    ///
    /// The result does not include a ratchet tree (`base64_encoded_key_rotation`)
    /// or a rewrapped pin-key bundle (`rotated_pmk_bundle`).
    pub fn prepare_group_members_remove(
        &self,
        params: &GroupMembersRemoveParams,
    ) -> Result<PreparedConversationChange, SdkError> {
        self.prepare_group_members_remove_with_version(params, &crate::core::now_millis())
    }

    /// Like [`Self::prepare_group_members_remove`], using
    /// `conversation_key_version` as the new key version instead of the
    /// system clock.
    ///
    /// WASM calls this with a JavaScript timestamp so the core never reads
    /// the system clock.
    pub fn prepare_group_members_remove_with_version(
        &self,
        params: &GroupMembersRemoveParams,
        conversation_key_version: &str,
    ) -> Result<PreparedConversationChange, SdkError> {
        if params.conversation_id.is_empty() {
            return Err(SdkError::InvalidInput(
                "conversation_id is empty: pass the conversation this action belongs to".into(),
            ));
        }
        require_user_ids("user_ids", &params.user_ids)?;
        crate::pipeline::validate_key_version(
            "conversation_key_version",
            conversation_key_version,
        )?;
        let signing_key_version =
            self.resolve_signing_key_version(params.signing_key_version.as_deref())?;
        let signing_key = self.get_signing_private_key()?;
        let send_version = self.send_version();
        let (ctx, public_keys) = if let Some(client_app_id) = self.client_app_id() {
            let resolved = self.resolve_connected_app_group_key_change(
                &params.conversation_id,
                &params.public_keys,
                KeyChangeCall::GroupMembersRemove(params),
                params.sender_id.as_deref(),
                client_app_id,
            )?;
            let ctx = ActionCtx {
                sender_id: resolved.sender_id,
                signing_key_version,
                conversation_id: resolved.conversation_id,
                signing_key,
                send_version,
                signature_version: crate::core::signing::action_signature_version(
                    send_version,
                    crate::signatures::CURRENT_SIGNATURE_VERSION,
                ),
                connected_app: resolved.connected_app,
            };
            (ctx, resolved.public_keys)
        } else {
            let sender_id = self.resolve_sender_id(params.sender_id.as_deref())?;
            let conversation_id =
                crate::pipeline::canonical_conversation_id(&params.conversation_id, &sender_id)
                    .into_owned();
            let public_keys =
                self.key_change_public_keys(KeyChangeCall::GroupMembersRemove(params))?;
            let ctx = ActionCtx {
                sender_id,
                signing_key_version,
                conversation_id,
                signing_key,
                send_version,
                signature_version: crate::core::signing::action_signature_version(
                    send_version,
                    crate::signatures::CURRENT_SIGNATURE_VERSION,
                ),
                connected_app: None,
            };
            (ctx, public_keys)
        };
        if public_keys.is_empty() {
            return Err(SdkError::InvalidInput(
                "public_keys is empty: pass the public keys of the remaining members".into(),
            ));
        }
        if public_keys
            .iter()
            .any(|key| params.user_ids.iter().any(|id| id == &key.user_id))
        {
            return Err(SdkError::InvalidInput(
                "public_keys includes a user being removed: pass the public keys of the remaining members"
                    .into(),
            ));
        }
        let (ckey, participant_keys, connected_app_conversation_keys, skipped_connected_apps) =
            self.build_participant_keys(&public_keys, false)?;
        let mut action_signatures = vec![sign_member_remove(
            &ctx,
            &params.user_ids,
            Some(conversation_key_version),
        )?];
        let mut encrypted_title: Option<String> = None;
        let mut encrypted_description: Option<String> = None;
        if let Some(value) = params.title.as_deref().filter(|value| !value.is_empty()) {
            let (encrypted, signature) = sign_metadata(
                &ctx,
                GroupMetadata::Title,
                value,
                &ckey,
                conversation_key_version,
                true,
            )?;
            encrypted_title = Some(encrypted);
            action_signatures.push(signature);
        }
        if let Some(value) = params
            .description
            .as_deref()
            .filter(|value| !value.is_empty())
        {
            let (encrypted, signature) = sign_metadata(
                &ctx,
                GroupMetadata::Description,
                value,
                &ckey,
                conversation_key_version,
                true,
            )?;
            encrypted_description = Some(encrypted);
            action_signatures.push(signature);
        }
        action_signatures.push(self.sign_key_change_with_connected_app(
            &ctx.signing_key_version,
            &ctx.sender_id,
            &ctx.conversation_id,
            conversation_key_version,
            &ckey,
            &participant_keys,
            &connected_app_conversation_keys,
            ctx.send_version,
            ctx.connected_app.as_ref(),
        )?);

        self.cache_prepared_key(&ctx.conversation_id, conversation_key_version, &ckey);
        let rest_conversation_id =
            crate::core::conversation_key_store::rest_conversation_id(&ctx.conversation_id);
        let mut rotation_data = serde_json::Map::new();
        rotation_data.insert(
            "conversation_key_version".into(),
            serde_json::json!(conversation_key_version),
        );
        rotation_data.insert(
            "conversation_participant_keys".into(),
            serde_json::json!(&participant_keys),
        );
        if let Some(ref title) = encrypted_title {
            rotation_data.insert("encrypted_title".into(), serde_json::json!(title));
        }
        if let Some(ref description) = encrypted_description {
            rotation_data.insert(
                "encrypted_description".into(),
                serde_json::json!(description),
            );
        }
        let request_body = serde_json::json!({
            "user_ids": &params.user_ids,
            "action_signatures": &action_signatures,
            "group_key_rotation_data": serde_json::Value::Object(rotation_data),
        });
        Ok(PreparedConversationChange {
            conversation_id: ctx.conversation_id,
            conversation_key: Some(ckey),
            conversation_key_version: conversation_key_version.to_string(),
            conversation_participant_keys: participant_keys,
            connected_app_conversation_keys,
            action_signatures,
            encrypted_title,
            encrypted_description,
            rest_conversation_id,
            request_body,
            skipped_connected_apps,
        })
    }

    /// Sign leaving a group.
    ///
    /// Leave is a member removal of the sender and does not rotate the
    /// conversation key. The result's `action_signatures` are that removal,
    /// then a `GroupAdminAddChange` when `promote_admin_id` is set, then a
    /// `ConversationDeleteEvent` with no further fields.
    pub fn prepare_group_leave(
        &self,
        params: &GroupLeaveParams,
    ) -> Result<PreparedAction, SdkError> {
        let ctx = self.action_ctx(
            &params.conversation_id,
            params.sender_id.as_deref(),
            params.signing_key_version.as_deref(),
        )?;
        let bound = bound_key_version(&params.conversation_key_version)?;
        let promote = match params
            .promote_admin_id
            .as_deref()
            .filter(|id| !id.is_empty())
        {
            Some(id) => {
                crate::pipeline::validate_user_id("promote_admin_id", id)?;
                Some(id.to_string())
            }
            None => None,
        };

        let self_ids = vec![ctx.sender_id.clone()];
        let mut signatures = vec![sign_member_remove(&ctx, &self_ids, bound.as_deref())?];
        if let Some(admin_id) = promote {
            signatures.push(sign_change(
                &ctx,
                group_detail(GroupChange::GroupAdminAdd(GroupAdminAddChange {
                    admin_ids: Some(vec![admin_id]),
                })),
            )?);
        }
        signatures.push(sign_change(
            &ctx,
            MessageEventDetail::ConversationDeleteEvent(ConversationDeleteEvent {
                conversation_id: Some(ctx.conversation_id.clone()),
                clear_conversation_options: None,
            }),
        )?);
        let rest_conversation_id =
            crate::core::conversation_key_store::rest_conversation_id(&ctx.conversation_id);
        let request_body = serde_json::json!({
            "user_ids": &self_ids,
            "action_signatures": &signatures,
        });
        Ok(PreparedAction {
            action_signatures: signatures,
            rest_conversation_id,
            request_body,
        })
    }

    /// Sign adding group admins.
    pub fn prepare_group_admins_add(
        &self,
        params: &GroupAdminsAddParams,
    ) -> Result<PreparedAction, SdkError> {
        self.prepare_id_list(
            &params.conversation_id,
            params.sender_id.as_deref(),
            params.signing_key_version.as_deref(),
            "user_ids",
            &params.user_ids,
            |ids| {
                GroupChange::GroupAdminAdd(GroupAdminAddChange {
                    admin_ids: Some(ids.to_vec()),
                })
            },
        )
    }

    /// Sign removing group admins.
    pub fn prepare_group_admins_remove(
        &self,
        params: &GroupAdminsRemoveParams,
    ) -> Result<PreparedAction, SdkError> {
        self.prepare_id_list(
            &params.conversation_id,
            params.sender_id.as_deref(),
            params.signing_key_version.as_deref(),
            "user_ids",
            &params.user_ids,
            |ids| {
                GroupChange::GroupAdminRemove(GroupAdminRemoveChange {
                    admin_ids: Some(ids.to_vec()),
                })
            },
        )
    }
}

fn bound_key_version(version: &Option<String>) -> Result<Option<String>, SdkError> {
    match version.as_deref().filter(|value| !value.is_empty()) {
        Some(value) => {
            crate::pipeline::validate_key_version("conversation_key_version", value)?;
            Ok(Some(value.to_string()))
        }
        None => Ok(None),
    }
}

fn sign_member_remove(
    ctx: &ActionCtx,
    user_ids: &[String],
    key_version: Option<&str>,
) -> Result<ActionSignature, SdkError> {
    sign_change(
        ctx,
        group_detail(GroupChange::GroupMemberRemove(GroupMemberRemoveChange {
            member_ids: Some(user_ids.to_vec()),
            conversation_key_version: key_version.map(str::to_string),
        })),
    )
}
