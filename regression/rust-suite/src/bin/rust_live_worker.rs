//! Line-delimited JSON-RPC live-worker driving the real Rust `chat-xdk-core`
//! crate against the live X API.
//!
//! Kept separate from `interop_tool.rs` so `cross_version_interop` can compile
//! `interop_tool` against historical release tags that predate newer methods
//! (such as `prepare_conversation_delete`).

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chat_xdk_core::crypto::keys::XChatConversationKey;
use chat_xdk_core::error::ErrorKind;
use chat_xdk_core::utils::encrypted_file_size;
use chat_xdk_core::{
    AttachmentDescriptor, ChatCore, ConversationArchiveParams, ConversationDeleteParams,
    ConversationKeyChangeParams, ConversationMuteParams, DecryptEventParams, DecryptEventsParams,
    DecryptFileParams, EncryptEditParams, EncryptFileParams, EncryptMessageParams,
    EncryptReactionParams, EncryptReplyParams, GroupAdminsAddParams, GroupAdminsRemoveParams,
    GroupCreateParams, GroupDescriptionChangeParams, GroupInviteDisableParams,
    GroupInviteEnableParams, GroupLeaveParams, GroupMembersChangeParams, GroupMembersRemoveParams,
    GroupTitleChangeParams, ImportKeysParams, MarkConversationReadParams, MessageDeleteParams,
    MessageTtlChangeParams, MessageTtlRemoveParams, PublicKeyRecord, ScreenCaptureChange,
    ScreenCaptureParams, SetIdentityParams,
};
use std::collections::HashMap;
use std::io::{self, BufRead, Write};

fn decode_b64_padded(s: &str) -> Result<Vec<u8>, String> {
    let rem = s.len() % 4;
    let padded = if rem == 0 {
        s.to_string()
    } else {
        format!("{s}{}", "=".repeat(4 - rem))
    };
    STANDARD.decode(padded).map_err(|e| e.to_string())
}

fn str_list(v: &serde_json::Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn opt_str(v: &serde_json::Value, key: &str) -> Option<String> {
    v.get(key).and_then(|x| x.as_str()).map(str::to_string)
}

fn main() {
    let mut chats: HashMap<String, ChatCore> = HashMap::new();
    let mut next_id: u64 = 1;
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l.trim().to_string(),
            Err(_) => break,
        };
        if line.is_empty() {
            continue;
        }
        let resp: serde_json::Value = match serde_json::from_str::<serde_json::Value>(&line) {
            Err(e) => serde_json::json!({"ok": false, "error": format!("JSON error: {e}")}),
            Ok(req) => {
                let op = req.get("op").and_then(|v| v.as_str()).unwrap_or("");
                let mut handle = || -> Result<serde_json::Value, String> {
                    match op {
                        "create_chat" => {
                            let cid = format!("c{next_id}");
                            next_id += 1;
                            let chat = ChatCore::new();
                            let reject = req
                                .get("reject_unverified")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(true);
                            chat.set_reject_unverified(reject);
                            chat.set_cache_keys(true);
                            let kv = req["key_version"].as_str().unwrap_or("").to_string();
                            let mut gen_pk = serde_json::Value::Null;
                            if let Some(priv_b64) = opt_str(&req, "private_keys_b64") {
                                let raw = decode_b64_padded(&priv_b64)?;
                                chat.import_keys(&ImportKeysParams::new(raw).with_signing_key_version(&kv))
                                    .map_err(|e| e.to_string())?;
                            } else {
                                let reg = chat.generate_keypairs().map_err(|e| e.to_string())?.public_key;
                                gen_pk = serde_json::json!({
                                    "public_key": reg.public_key,
                                    "signing_public_key": reg.signing_public_key,
                                    "identity_public_key_signature": reg.identity_public_key_signature,
                                });
                            }
                            let uid = req["user_id"].as_str().unwrap_or("").to_string();
                            let mut sid = SetIdentityParams::new(uid, kv);
                            if let Some(cap) = opt_str(&req, "client_app_id") {
                                sid = sid.with_client_app_id(cap);
                            }
                            chat.set_identity(&sid).map_err(|e| e.to_string())?;
                            if let Some(pks_val) = req.get("public_keys").filter(|v| v.is_object()) {
                                let roster: HashMap<String, Vec<PublicKeyRecord>> =
                                    serde_json::from_value(pks_val.clone()).map_err(|e| e.to_string())?;
                                chat.add_public_keys(&roster);
                            }
                            chats.insert(cid.clone(), chat);
                            Ok(serde_json::json!({"chat_id": cid, "generated_public_key": gen_pk}))
                        }
                        "close_chat" => {
                            if let Some(cid) = opt_str(&req, "chat_id") {
                                chats.remove(&cid);
                            }
                            Ok(serde_json::json!({}))
                        }
                        "add_public_keys" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let roster: HashMap<String, Vec<PublicKeyRecord>> =
                                serde_json::from_value(req["public_keys"].clone()).map_err(|e| e.to_string())?;
                            chats.get(cid).ok_or("unknown chat_id")?.add_public_keys(&roster);
                            Ok(serde_json::json!({}))
                        }
                        "encrypted_file_size" => {
                            let pt = req["plaintext_size"].as_u64().ok_or("missing plaintext_size")?;
                            let sz = encrypted_file_size(pt).ok_or("overflow")?;
                            Ok(serde_json::json!({"encrypted_size": sz}))
                        }
                        "prepare_conversation_key_change" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let mut params = ConversationKeyChangeParams::new(vec![]);
                            params.conversation_id = opt_str(&req, "conversation_id");
                            params.member_ids = str_list(&req, "member_ids");
                            params.sender_id = opt_str(&req, "sender_id");
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_conversation_key_change(&params)
                                .map_err(|e| e.to_string())?;
                            let key_b64 = STANDARD.encode(p.conversation_key.as_ref().ok_or("no key")?.encoded());
                            Ok(serde_json::json!({
                                "request_body": p.request_body,
                                "conversation_key_b64": key_b64,
                                "conversation_key_version": p.conversation_key_version,
                            }))
                        }
                        "encrypt_message" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let mut params = EncryptMessageParams::new(
                                req["conversation_id"].as_str().unwrap_or(""),
                                req["text"].as_str().unwrap_or(""),
                            );
                            params.sender_id = opt_str(&req, "sender_id");
                            if let Some(ckb64) = opt_str(&req, "conversation_key_b64") {
                                params.conversation_key = Some(decode_b64_padded(&ckb64)?);
                            }
                            params.conversation_key_version = opt_str(&req, "conversation_key_version");
                            if let Some(atts_val) = req.get("attachments").filter(|v| v.is_array()) {
                                let atts: Vec<AttachmentDescriptor> =
                                    serde_json::from_value(atts_val.clone()).map_err(|e| e.to_string())?;
                                params.attachments = Some(atts);
                            }
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .encrypt_message(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body, "event_b64": p.event_b64}))
                        }
                        "encrypt_file" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let pt = decode_b64_padded(req["plaintext_b64"].as_str().ok_or("missing plaintext_b64")?)?;
                            let params = EncryptFileParams::new(
                                pt,
                                req["event_b64"].as_str().unwrap_or(""),
                                req["media_hash_key"].as_str().unwrap_or(""),
                            );
                            let enc = chats.get(cid).ok_or("unknown chat_id")?
                                .encrypt_file(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"ciphertext_b64": STANDARD.encode(enc)}))
                        }
                        "decrypt_file" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let ct = decode_b64_padded(req["ciphertext_b64"].as_str().ok_or("missing ciphertext_b64")?)?;
                            let mut ckm: HashMap<String, XChatConversationKey> = HashMap::new();
                            if let Some(obj) = req.get("conversation_keys").and_then(|v| v.as_object()) {
                                for (k, v) in obj {
                                    let raw = decode_b64_padded(v.as_str().ok_or("bad key")?)?;
                                    ckm.insert(k.clone(), XChatConversationKey::from_bytes(raw).ok_or_else(|| "invalid key bytes".to_string())?);
                                }
                            }
                            let params = DecryptFileParams::new(
                                ct,
                                req["event_b64"].as_str().unwrap_or(""),
                                ckm,
                                req["media_hash_key"].as_str().unwrap_or(""),
                            );
                            let dec = chats.get(cid).ok_or("unknown chat_id")?
                                .decrypt_file(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"plaintext_b64": STANDARD.encode(dec)}))
                        }
                        "encrypt_reply" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let params = EncryptReplyParams::new(
                                req["conversation_id"].as_str().unwrap_or(""),
                                req["text"].as_str().unwrap_or(""),
                                req["reply_to_event"].as_str().unwrap_or(""),
                            );
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .encrypt_reply(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "encrypt_reaction" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let c = chats.get(cid).ok_or("unknown chat_id")?;
                            let params = EncryptReactionParams::new(
                                req["target_event"].as_str().unwrap_or(""),
                                req["emoji"].as_str().unwrap_or(""),
                            );
                            let p = if req["add"].as_bool().unwrap_or(true) {
                                c.encrypt_add_reaction(&params)
                            } else {
                                c.encrypt_remove_reaction(&params)
                            }
                            .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "encrypt_edit" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let params = EncryptEditParams::new(
                                req["target_event"].as_str().unwrap_or(""),
                                req["text"].as_str().unwrap_or(""),
                            );
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .encrypt_edit(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_message_delete" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let mut params = MessageDeleteParams::new(
                                req["conversation_id"].as_str().unwrap_or(""),
                                str_list(&req, "sequence_ids"),
                                req["delete_for_all"].as_bool().unwrap_or(false),
                            );
                            params.sender_id = opt_str(&req, "sender_id");
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_message_delete(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_conversation_archive" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let mut params = ConversationArchiveParams::new(
                                req["conversation_id"].as_str().unwrap_or(""),
                                req["archived"].as_bool().unwrap_or(true),
                            );
                            params.sender_id = opt_str(&req, "sender_id");
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_conversation_archive(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_message_ttl_change" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let mut params = MessageTtlChangeParams::new(
                                req["conversation_id"].as_str().unwrap_or(""),
                                req["ttl_msec"].as_i64().unwrap_or(0),
                            );
                            params.sender_id = opt_str(&req, "sender_id");
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_message_ttl_change(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_message_ttl_remove" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let mut params = MessageTtlRemoveParams::new(req["conversation_id"].as_str().unwrap_or(""));
                            params.sender_id = opt_str(&req, "sender_id");
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_message_ttl_remove(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_screen_capture" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let change = match req["change"].as_str().unwrap_or("") {
                                "DetectionEnabled" => ScreenCaptureChange::DetectionEnabled,
                                "DetectionDisabled" => ScreenCaptureChange::DetectionDisabled,
                                "BlockingEnabled" => ScreenCaptureChange::BlockingEnabled,
                                "BlockingDisabled" => ScreenCaptureChange::BlockingDisabled,
                                other => return Err(format!("unknown screen capture change: {other}")),
                            };
                            let mut params = ScreenCaptureParams::new(req["conversation_id"].as_str().unwrap_or(""), change);
                            params.sender_id = opt_str(&req, "sender_id");
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_screen_capture(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_conversation_mute" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let mut params = ConversationMuteParams::new(
                                req["conversation_id"].as_str().unwrap_or(""),
                                req["muted"].as_bool().unwrap_or(true),
                            );
                            params.sender_id = opt_str(&req, "sender_id");
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_conversation_mute(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_mark_conversation_read" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let mut params = MarkConversationReadParams::new(
                                req["conversation_id"].as_str().unwrap_or(""),
                                req["seen_until_sequence_id"].as_str().unwrap_or(""),
                            );
                            params.sender_id = opt_str(&req, "sender_id");
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_mark_conversation_read(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_conversation_delete" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let mut params = ConversationDeleteParams::new(req["conversation_id"].as_str().unwrap_or(""));
                            params.sender_id = opt_str(&req, "sender_id");
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_conversation_delete(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_group_create" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let mut params = GroupCreateParams::new(
                                vec![],
                                req["conversation_id"].as_str().unwrap_or(""),
                                str_list(&req, "member_ids"),
                                str_list(&req, "admin_ids"),
                            );
                            params.title = opt_str(&req, "title");
                            params.sender_id = opt_str(&req, "sender_id");
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_group_create(&params)
                                .map_err(|e| e.to_string())?;
                            let key_b64 = STANDARD.encode(p.conversation_key.as_ref().ok_or("no key")?.encoded());
                            Ok(serde_json::json!({
                                "request_body": p.request_body,
                                "conversation_key_b64": key_b64,
                                "conversation_key_version": p.conversation_key_version,
                            }))
                        }
                        "prepare_group_title_change" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let mut params = GroupTitleChangeParams::new(
                                req["conversation_id"].as_str().unwrap_or(""),
                                req["new_title"].as_str().unwrap_or(""),
                            );
                            params.sender_id = opt_str(&req, "sender_id");
                            params.conversation_key = opt_str(&req, "conversation_key_b64")
                                .map(|b| decode_b64_padded(&b))
                                .transpose()?;
                            params.conversation_key_version = opt_str(&req, "conversation_key_version");
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_group_title_change(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_group_description_change" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let mut params = GroupDescriptionChangeParams::new(
                                req["conversation_id"].as_str().unwrap_or(""),
                                req["new_description"].as_str().unwrap_or(""),
                            );
                            params.sender_id = opt_str(&req, "sender_id");
                            params.conversation_key = opt_str(&req, "conversation_key_b64")
                                .map(|b| decode_b64_padded(&b))
                                .transpose()?;
                            params.conversation_key_version = opt_str(&req, "conversation_key_version");
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_group_description_change(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_group_admins_add" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let mut params = GroupAdminsAddParams::new(
                                req["conversation_id"].as_str().unwrap_or(""),
                                str_list(&req, "user_ids"),
                            );
                            params.sender_id = opt_str(&req, "sender_id");
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_group_admins_add(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_group_admins_remove" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let mut params = GroupAdminsRemoveParams::new(
                                req["conversation_id"].as_str().unwrap_or(""),
                                str_list(&req, "user_ids"),
                            );
                            params.sender_id = opt_str(&req, "sender_id");
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_group_admins_remove(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_group_invite_enable" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let mut params = GroupInviteEnableParams::new(
                                req["conversation_id"].as_str().unwrap_or(""),
                                req["invite_url"].as_str().unwrap_or(""),
                            );
                            params.sender_id = opt_str(&req, "sender_id");
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_group_invite_enable(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_group_invite_disable" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let mut params = GroupInviteDisableParams::new(req["conversation_id"].as_str().unwrap_or(""));
                            params.sender_id = opt_str(&req, "sender_id");
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_group_invite_disable(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_group_members_remove" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let mut params = GroupMembersRemoveParams::new(
                                vec![],
                                req["conversation_id"].as_str().unwrap_or(""),
                                str_list(&req, "user_ids"),
                            );
                            params.remaining_member_ids = str_list(&req, "remaining_member_ids");
                            params.title = opt_str(&req, "title");
                            params.description = opt_str(&req, "description");
                            params.sender_id = opt_str(&req, "sender_id");
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_group_members_remove(&params)
                                .map_err(|e| e.to_string())?;
                            let key_b64 = STANDARD.encode(p.conversation_key.as_ref().ok_or("no key")?.encoded());
                            Ok(serde_json::json!({
                                "request_body": p.request_body,
                                "conversation_key_b64": key_b64,
                                "conversation_key_version": p.conversation_key_version,
                            }))
                        }
                        "prepare_group_members_change" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let mut params = GroupMembersChangeParams::new(
                                vec![],
                                req["conversation_id"].as_str().unwrap_or(""),
                                str_list(&req, "new_member_ids"),
                                str_list(&req, "current_member_ids"),
                                str_list(&req, "current_admin_ids"),
                                str_list(&req, "current_pending_member_ids"),
                            );
                            params.current_title = opt_str(&req, "current_title");
                            params.current_description = opt_str(&req, "current_description");
                            params.sender_id = opt_str(&req, "sender_id");
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_group_members_change(&params)
                                .map_err(|e| e.to_string())?;
                            let key_b64 = STANDARD.encode(p.conversation_key.as_ref().ok_or("no key")?.encoded());
                            Ok(serde_json::json!({
                                "request_body": p.request_body,
                                "conversation_key_b64": key_b64,
                                "conversation_key_version": p.conversation_key_version,
                            }))
                        }
                        "prepare_group_leave" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let mut params = GroupLeaveParams::new(req["conversation_id"].as_str().unwrap_or(""));
                            params.sender_id = opt_str(&req, "sender_id");
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_group_leave(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "decrypt_events" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let res = chats.get(cid).ok_or("unknown chat_id")?
                                .decrypt_events(&DecryptEventsParams::new(str_list(&req, "events")));
                            let keys_b64: HashMap<String, String> = res
                                .conversation_keys
                                .keys
                                .iter()
                                .map(|(k, v)| (k.clone(), STANDARD.encode(v.encoded())))
                                .collect();
                            let evs: Vec<serde_json::Value> = res
                                .events
                                .iter()
                                .map(|e| serde_json::json!({"event": e.event, "original_b64": e.original_b64}))
                                .collect();
                            Ok(serde_json::json!({
                                "events": evs,
                                "conversation_keys": {"keys": keys_b64},
                                "unverified_key_changes": res.unverified_key_changes,
                                "undecryptable_key_changes": res.undecryptable_key_changes,
                                "errors": res.errors,
                            }))
                        }
                        "decrypt_event_strict" => {
                            let fresh = ChatCore::new();
                            fresh.set_reject_unverified(true);
                            let mut ckm: HashMap<String, XChatConversationKey> = HashMap::new();
                            if let Some(obj) = req.get("conversation_keys").and_then(|v| v.as_object()) {
                                for (k, v) in obj {
                                    let raw = decode_b64_padded(v.as_str().ok_or("bad key")?)?;
                                    ckm.insert(k.clone(), XChatConversationKey::from_bytes(raw).ok_or_else(|| "invalid key bytes".to_string())?);
                                }
                            }
                            let mut rejected = false;
                            let mut err_msg: Option<String> = None;
                            match fresh.decrypt_event(&DecryptEventParams::new(
                                req["event_b64"].as_str().unwrap_or(""),
                                ckm,
                            )) {
                                Ok(_) => {}
                                Err(err) if err.kind() == ErrorKind::Verification => {
                                    rejected = true;
                                    err_msg = Some(err.to_string());
                                }
                                Err(other) => return Err(other.to_string()),
                            }
                            Ok(serde_json::json!({"rejected": rejected, "error": err_msg}))
                        }
                        _ => Err(format!("unknown op: {op}")),
                    }
                };
                match handle() {
                    Ok(v) => serde_json::json!({"ok": true, "result": v}),
                    Err(e) => serde_json::json!({"ok": false, "error": e}),
                }
            }
        };
        let _ = writeln!(out, "{resp}");
        let _ = out.flush();
    }
}
