//! Group invites and requests to join.

use crate::core::ChatCore;
use crate::error::SdkError;
use crate::params::{
    GroupInviteDisableParams, GroupInviteEnableParams, GroupJoinRejectParams,
    GroupJoinRequestParams,
};
use crate::thrift::event::{
    GroupChange, GroupInviteDisable, GroupInviteEnable, GroupJoinReject, GroupJoinRequest,
};
use crate::types::PreparedAction;

use super::{action_signatures_only_body, group_detail, one_action, require_text, sign_change};

impl ChatCore {
    /// Sign enabling a group invite.
    ///
    /// An empty `affiliate_id` and a negative `expires_at_msec` are unset and
    /// sign the literal `null`.
    pub fn prepare_group_invite_enable(
        &self,
        params: &GroupInviteEnableParams,
    ) -> Result<PreparedAction, SdkError> {
        let ctx = self.action_ctx(
            &params.conversation_id,
            params.sender_id.as_deref(),
            params.signing_key_version.as_deref(),
        )?;
        let invite_url = require_text("invite_url", &params.invite_url)?;
        let expires = params.expires_at_msec.filter(|msec| *msec >= 0);
        let affiliate = params.affiliate_id.as_deref().filter(|id| !id.is_empty());
        let signature = sign_change(
            &ctx,
            group_detail(GroupChange::GroupInviteEnable(GroupInviteEnable {
                expires_at_msec: expires,
                invite_url: Some(invite_url.to_string()),
                affiliate_id: affiliate.map(str::to_string),
            })),
        )?;
        let mut body = serde_json::Map::new();
        body.insert("invite_url".into(), serde_json::json!(invite_url));
        if let Some(msec) = expires {
            body.insert(
                "validity_expiry_timestamp_msec".into(),
                serde_json::json!(msec.to_string()),
            );
        }
        if let Some(aff) = affiliate {
            body.insert("affiliate_user_id".into(), serde_json::json!(aff));
        }
        body.insert("action_signatures".into(), serde_json::json!([&signature]));
        Ok(one_action(
            &ctx.conversation_id,
            signature,
            serde_json::Value::Object(body),
        ))
    }

    /// Sign disabling a group invite.
    ///
    /// `disabled_by` defaults to the sender.
    pub fn prepare_group_invite_disable(
        &self,
        params: &GroupInviteDisableParams,
    ) -> Result<PreparedAction, SdkError> {
        let ctx = self.action_ctx(
            &params.conversation_id,
            params.sender_id.as_deref(),
            params.signing_key_version.as_deref(),
        )?;
        let disabled_by = match params.disabled_by.as_deref().filter(|id| !id.is_empty()) {
            Some(id) => {
                crate::pipeline::validate_user_id("disabled_by", id)?;
                id.to_string()
            }
            None => ctx.sender_id.clone(),
        };
        let signature = sign_change(
            &ctx,
            group_detail(GroupChange::GroupInviteDisable(GroupInviteDisable {
                disabled_by_member_id: Some(disabled_by),
            })),
        )?;
        let request_body = action_signatures_only_body(&signature);
        Ok(one_action(&ctx.conversation_id, signature, request_body))
    }

    /// Sign a request to join a group.
    ///
    /// `requesting_user_id` defaults to the sender. An invite token is not
    /// part of the signature.
    pub fn prepare_group_join_request(
        &self,
        params: &GroupJoinRequestParams,
    ) -> Result<PreparedAction, SdkError> {
        let ctx = self.action_ctx(
            &params.conversation_id,
            params.sender_id.as_deref(),
            params.signing_key_version.as_deref(),
        )?;
        let requesting = match params
            .requesting_user_id
            .as_deref()
            .filter(|id| !id.is_empty())
        {
            Some(id) => {
                crate::pipeline::validate_user_id("requesting_user_id", id)?;
                id.to_string()
            }
            None => ctx.sender_id.clone(),
        };
        let signature = sign_change(
            &ctx,
            group_detail(GroupChange::GroupJoinRequest(GroupJoinRequest {
                requesting_user_id: Some(requesting),
            })),
        )?;
        let mut body = serde_json::Map::new();
        if let Some(token) = params.token.as_deref().filter(|t| !t.is_empty()) {
            body.insert("token".into(), serde_json::json!(token));
        }
        body.insert("action_signatures".into(), serde_json::json!([&signature]));
        Ok(one_action(
            &ctx.conversation_id,
            signature,
            serde_json::Value::Object(body),
        ))
    }

    /// Sign rejecting group join requests.
    pub fn prepare_group_join_reject(
        &self,
        params: &GroupJoinRejectParams,
    ) -> Result<PreparedAction, SdkError> {
        self.prepare_id_list(
            &params.conversation_id,
            params.sender_id.as_deref(),
            params.signing_key_version.as_deref(),
            "user_ids",
            &params.user_ids,
            |ids| {
                GroupChange::GroupJoinReject(GroupJoinReject {
                    rejected_user_ids: Some(ids.to_vec()),
                })
            },
        )
    }
}
