//! Shared deterministic test helpers for the chat-xdk regression suite.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chat_xdk_core::crypto::key_factory::KeyFactory;
use chat_xdk_core::crypto::keys::KeypairPurpose;
use chat_xdk_core::signatures::ActionSignature;
use chat_xdk_core::{
    ChatCore, ConnectedApp, ImportKeysParams, PublicKeyInput, PublicKeyRecord, SetIdentityParams,
    SigningKeyEntry,
};
use std::collections::HashMap;

pub struct DeterministicActor {
    pub user_id: String,
    pub key_version: String,
    pub chat: ChatCore,
    pub public_key_b64: String,
    pub signing_public_key_b64: String,
    pub identity_public_key_signature_b64: String,
    pub raw_keys: Vec<u8>,
}

impl DeterministicActor {
    /// Construct a deterministic actor from fixed 32-byte identity & signing scalars.
    pub fn from_scalars(
        user_id: &str,
        key_version: &str,
        identity_priv_hex: &str,
        signing_priv_hex: &str,
    ) -> Self {
        let id_priv = hex::decode(identity_priv_hex).expect("valid identity priv hex");
        let sig_priv = hex::decode(signing_priv_hex).expect("valid signing priv hex");
        assert_eq!(id_priv.len(), 32);
        assert_eq!(sig_priv.len(), 32);

        let sig_kp = KeyFactory::get_keypair_from_private_key_bytes(&sig_priv, KeypairPurpose::Signing)
            .expect("signing keypair");

        let mut raw_keys = Vec::with_capacity(64);
        raw_keys.extend_from_slice(&id_priv);
        raw_keys.extend_from_slice(&sig_priv);

        let chat = ChatCore::new();
        chat.import_keys(&ImportKeysParams::new(raw_keys.clone()).with_signing_key_version(key_version))
            .expect("import_keys");
        chat.set_identity(&SetIdentityParams::new(user_id, key_version))
            .expect("set_identity");
        chat.set_cache_keys(true);

        let pks = chat.get_public_keys().expect("get_public_keys");
        let public_key_b64 = pks.identity;
        let signing_public_key_b64 = pks.signing;
        let id_spki = STANDARD.decode(&public_key_b64).expect("decode spki");
        let binding_sig = KeyFactory::sign(&sig_kp.private, &id_spki).expect("bind sig");
        let identity_public_key_signature_b64 = STANDARD.encode(&binding_sig);

        Self {
            user_id: user_id.to_string(),
            key_version: key_version.to_string(),
            chat,
            public_key_b64,
            signing_public_key_b64,
            identity_public_key_signature_b64,
            raw_keys,
        }
    }

    pub fn connected_app_entry(&self, client_app_id: &str) -> ConnectedApp {
        let json = serde_json::json!({
            "client_app_id": client_app_id,
            "owner_id": self.user_id,
            "public_key": self.public_key_b64,
            "public_key_version": self.key_version,
            "signing_public_key": self.signing_public_key_b64,
            "identity_public_key_signature": self.identity_public_key_signature_b64,
        });
        serde_json::from_value(json).expect("connected app entry")
    }

    pub fn public_key_input(&self, connected_apps: Vec<ConnectedApp>) -> PublicKeyInput {
        let input = PublicKeyInput::new(&self.user_id, &self.public_key_b64, &self.key_version);
        if connected_apps.is_empty() {
            input
        } else {
            input.with_connected_apps(connected_apps)
        }
    }

    pub fn public_key_record(&self, connected_apps: Vec<ConnectedApp>) -> PublicKeyRecord {
        let rec = PublicKeyRecord::new(
            &self.key_version,
            &self.public_key_b64,
            &self.signing_public_key_b64,
            &self.identity_public_key_signature_b64,
        );
        if connected_apps.is_empty() {
            rec
        } else {
            rec.with_connected_apps(connected_apps)
        }
    }

    pub fn signing_key_entry(&self, connected_apps: Vec<ConnectedApp>) -> SigningKeyEntry {
        let entry = SigningKeyEntry::new(
            &self.user_id,
            &self.key_version,
            &self.signing_public_key_b64,
            &self.public_key_b64,
            &self.identity_public_key_signature_b64,
        );
        if connected_apps.is_empty() {
            entry
        } else {
            entry.with_connected_apps(connected_apps)
        }
    }

    pub fn new_connected_app_chat(&self, client_app_id: &str) -> ChatCore {
        let chat = ChatCore::new();
        chat.import_keys(&ImportKeysParams::new(self.raw_keys.clone()).with_signing_key_version(&self.key_version))
            .expect("import app owner keys");
        chat.set_identity(
            &SetIdentityParams::new(&self.user_id, &self.key_version)
                .with_client_app_id(client_app_id),
        )
        .expect("set connected-app identity");
        chat.set_cache_keys(true);
        chat
    }
}

pub fn register_public_keys(chat: &ChatCore, actors: &[(&DeterministicActor, Vec<ConnectedApp>)]) {
    let mut map: HashMap<String, Vec<PublicKeyRecord>> = HashMap::new();
    for (actor, apps) in actors {
        map.insert(actor.user_id.clone(), vec![actor.public_key_record(apps.clone())]);
    }
    chat.add_public_keys(&map);
}

// ---------------------------------------------------------------------------
// Minimal Thrift TBinaryProtocol wire envelope builders for simulating backend
// event delivery (sequence_id + MessageEvent framing).
// ---------------------------------------------------------------------------

pub fn thrift_string_field(field_id: i16, value: &str) -> Vec<u8> {
    let raw = value.as_bytes();
    let mut out = Vec::with_capacity(7 + raw.len());
    out.push(0x0b);
    out.extend_from_slice(&field_id.to_be_bytes());
    out.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    out.extend_from_slice(raw);
    out
}

pub fn thrift_i32_field(field_id: i16, value: i32) -> Vec<u8> {
    let mut out = Vec::with_capacity(7);
    out.push(0x08);
    out.extend_from_slice(&field_id.to_be_bytes());
    out.extend_from_slice(&value.to_be_bytes());
    out
}

pub fn thrift_struct_field(field_id: i16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + body.len());
    out.push(0x0c);
    out.extend_from_slice(&field_id.to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Stamp a backend sequence_id onto an SDK-produced SendPayload `event_b64`.
pub fn deliver_send_event(event_b64: &str, sequence_id: &str) -> String {
    let mut bytes = thrift_string_field(1, sequence_id);
    let inner = STANDARD.decode(event_b64).expect("decode event_b64");
    bytes.extend_from_slice(&inner);
    STANDARD.encode(bytes)
}

/// Wrap an ActionSignature (direct or connected-app) into a delivered MessageEvent.
pub fn deliver_action_event(
    action: &ActionSignature,
    sender_id: &str,
    conversation_id: &str,
    sequence_id: &str,
) -> String {
    let sig_thrift = encode_message_event_signature(&action.message_event_signature);
    let detail_bytes = STANDARD
        .decode(&action.encoded_message_event_detail)
        .expect("decode detail");

    let mut delivered = Vec::new();
    delivered.extend_from_slice(&thrift_string_field(1, sequence_id));
    delivered.extend_from_slice(&thrift_string_field(2, &action.message_id));
    delivered.extend_from_slice(&thrift_string_field(3, sender_id));
    delivered.extend_from_slice(&thrift_string_field(4, conversation_id));
    delivered.extend_from_slice(&thrift_string_field(6, "1700000000000"));
    delivered.extend_from_slice(&thrift_struct_field(7, &detail_bytes));
    delivered.extend_from_slice(&thrift_struct_field(9, &sig_thrift));
    delivered.push(0x00);
    STANDARD.encode(delivered)
}

/// Wrap an arbitrary Thrift MessageEventDetail body with an optional signature.
pub fn deliver_raw_detail_event(
    message_id: &str,
    sender_id: &str,
    conversation_id: &str,
    sequence_id: &str,
    detail_bytes: &[u8],
    sig: Option<&chat_xdk_core::signatures::MessageEventSignature>,
) -> String {
    let mut delivered = Vec::new();
    delivered.extend_from_slice(&thrift_string_field(1, sequence_id));
    delivered.extend_from_slice(&thrift_string_field(2, message_id));
    delivered.extend_from_slice(&thrift_string_field(3, sender_id));
    delivered.extend_from_slice(&thrift_string_field(4, conversation_id));
    delivered.extend_from_slice(&thrift_string_field(6, "1700000000000"));
    delivered.extend_from_slice(&thrift_struct_field(7, detail_bytes));
    if let Some(s) = sig {
        let sig_bytes = encode_message_event_signature(s);
        delivered.extend_from_slice(&thrift_struct_field(9, &sig_bytes));
    }
    delivered.push(0x00);
    STANDARD.encode(delivered)
}

fn encode_message_event_signature(sig: &chat_xdk_core::signatures::MessageEventSignature) -> Vec<u8> {
    let mut out = Vec::new();
    if !sig.signature.is_empty() {
        out.extend_from_slice(&thrift_string_field(1, &sig.signature));
    }
    if !sig.public_key_version.is_empty() {
        out.extend_from_slice(&thrift_string_field(2, &sig.public_key_version));
    }
    if !sig.signature_version.is_empty() {
        out.extend_from_slice(&thrift_string_field(3, &sig.signature_version));
    }
    if let Some(app_sig) = &sig.third_party_app_signature {
        let mut inner = Vec::new();
        if let Some(cid) = &app_sig.client_application_id {
            inner.extend_from_slice(&thrift_string_field(1, cid));
        }
        if let Some(oid) = &app_sig.owner_user_id {
            inner.extend_from_slice(&thrift_string_field(2, oid));
        }
        inner.extend_from_slice(&thrift_string_field(3, &app_sig.signature));
        inner.extend_from_slice(&thrift_string_field(4, &app_sig.public_key_version));
        inner.extend_from_slice(&thrift_string_field(5, &app_sig.signature_version));
        inner.push(0x00);
        out.extend_from_slice(&thrift_struct_field(6, &inner));
    }
    out.push(0x00);
    out
}

/// Enable v1 sends on a ChatCore instance without network I/O.
pub fn enable_v1_send(chat: &ChatCore) {
    chat.set_feature_switches(200, br#"{"features":{"v1_send":true}}"#);
}

/// Force v0 sends on a ChatCore instance without network I/O.
pub fn enable_v0_send(chat: &ChatCore) {
    chat.set_feature_switches(200, br#"{"features":{"v1_send":false}}"#);
}
