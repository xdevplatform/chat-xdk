//! Security and design invariants:
//! - Verification is strict by default (`reject_unverified = true`).
//! - Forged signatures and downgrade attacks never yield plaintext.
//! - Monotonic conversation key floor never lowers.
//! - "All user input is error" connected-app guardrails.
//! - Private keys redact to `[REDACTED]` in Debug formatting.
//! - Crypto stays inside the SDK (zero network calls required).

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chat_xdk_core::crypto::key_factory::KeyFactory;
use chat_xdk_core::crypto::keys::{KeypairPurpose, XChatConversationKey};
use chat_xdk_core::error::ErrorKind;
use chat_xdk_core::{
    ChatCore, ConversationKeyChangeParams, DecryptEventParams, DecryptEventsParams,
    EncryptMessageParams, Event, MarkConversationReadParams, SetIdentityParams,
};
use chat_xdk_regression_suite::{
    deliver_action_event, deliver_send_event, register_public_keys, DeterministicActor,
};
use std::collections::HashMap;

const CLIENT_APP_ID: &str = "900001";

#[test]
fn security_invariants_verification_downgrade_and_redaction() {
    let alice = DeterministicActor::from_scalars(
        "1111",
        "1",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "0000000000000000000000000000000000000000000000000000000000000002",
    );
    let bob = DeterministicActor::from_scalars(
        "2222",
        "1",
        "0000000000000000000000000000000000000000000000000000000000000003",
        "0000000000000000000000000000000000000000000000000000000000000004",
    );
    let mallory = DeterministicActor::from_scalars(
        "6666",
        "1",
        "0000000000000000000000000000000000000000000000000000000000000066",
        "0000000000000000000000000000000000000000000000000000000000000067",
    );

    // 1. Private keys redact to [REDACTED] in Debug output.
    let kp = KeyFactory::generate_keypair(KeypairPurpose::Identity).unwrap();
    let dbg_str = format!("{:?}", kp.private);
    assert!(dbg_str.contains("REDACTED"), "private key Debug must redact: {dbg_str}");

    // 2. Forged signature (signed by Mallory while claiming Alice's sender_id) must fail under default reject_unverified=true.
    register_public_keys(&alice.chat, &[(&alice, vec![]), (&bob, vec![])]);
    register_public_keys(&bob.chat, &[(&alice, vec![]), (&bob, vec![])]);
    let ck = alice
        .chat
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![
                alice.public_key_input(vec![]),
                bob.public_key_input(vec![]),
            ]),
            "2000",
        )
        .unwrap();
    let ck_ev = deliver_action_event(&ck.action_signatures[0], "1111", "1111:2222", "10");
    let dec_ck = bob.chat.decrypt_events(&DecryptEventsParams::new(vec![ck_ev]));
    let ckey_obj = dec_ck.conversation_keys.keys["2000"].clone();

    let forged = mallory
        .chat
        .encrypt_message(
            &EncryptMessageParams::new("1111:2222", "forged payload")
                .with_sender_id("1111")
                .with_conversation_key(ckey_obj.encoded().to_vec(), "2000"),
        )
        .unwrap();
    let forged_ev = deliver_send_event(&forged.event_b64, "11");
    let err = bob
        .chat
        .decrypt_event(&DecryptEventParams::new(
            forged_ev,
            HashMap::from([("2000".to_string(), ckey_obj)]),
        ))
        .expect_err("forged signature must be rejected by default");
    assert_eq!(err.kind(), ErrorKind::Verification);

    // 3. Monotonic key floor: after seeing key version 2000, receiving an older key (1999)
    // must never downgrade the active send key high-water mark.
    let old_ck = alice
        .chat
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![
                alice.public_key_input(vec![]),
                bob.public_key_input(vec![]),
            ]),
            "1999",
        )
        .unwrap();
    let old_ck_ev = deliver_action_event(&old_ck.action_signatures[0], "1111", "1111:2222", "12");
    bob.chat.decrypt_events(&DecryptEventsParams::new(vec![old_ck_ev]));
    let send_after = bob
        .chat
        .encrypt_message(&EncryptMessageParams::new("1111:2222", "must stay at 2000"))
        .unwrap();
    assert_eq!(
        send_after.conversation_key_version, "2000",
        "active conversation key high-water mark must never downgrade to older version"
    );

    // 4. Unencrypted downgrade after encryption start point is rejected by default,
    // while pre-encryption unencrypted messages stay readable with verified=false.
    let sdk_vec_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests/fixtures/sdk_vectors.json");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(sdk_vec_path).unwrap()).unwrap();
    let mixed_chat = ChatCore::new();
    let priv_keys = STANDARD.decode(v["private_keys_concat_b64"].as_str().unwrap()).unwrap();
    mixed_chat
        .import_keys(&chat_xdk_core::ImportKeysParams::new(priv_keys).with_signing_key_version("1"))
        .unwrap();
    mixed_chat.set_signing_keys(&[chat_xdk_core::SigningKeyEntry::new(
        v["event_sender_id"].as_str().unwrap(),
        v["event_signing_key_version"].as_str().unwrap(),
        v["signing_public_b64"].as_str().unwrap(),
        v["identity_public_b64"].as_str().unwrap(),
        v["identity_public_key_signature_b64"].as_str().unwrap(),
    )]);
    let res_pre = mixed_chat.decrypt_events(&DecryptEventsParams::new(vec![
        v["event_key_change_b64"].as_str().unwrap().to_string(),
        v["event_unencrypted_before_encryption_b64"].as_str().unwrap().to_string(),
    ]));
    assert!(res_pre.errors.is_empty(), "pre-encryption history must remain readable");
    let plain_pre = res_pre
        .events
        .iter()
        .find_map(|d| match &d.event {
            Event::Message(m) if m.conversation_key_version.is_none() => Some(m),
            _ => None,
        })
        .expect("pre-encryption plaintext message");
    assert!(!plain_pre.verified);

    let res_downgrade = mixed_chat.decrypt_events(&DecryptEventsParams::new(vec![
        v["event_key_change_b64"].as_str().unwrap().to_string(),
        v["event_unencrypted_b64"].as_str().unwrap().to_string(),
    ]));
    assert!(
        !res_downgrade.errors.is_empty(),
        "unencrypted downgrade at/after encryption start must fail verification"
    );

    // Silence unused import warning when XChatConversationKey is exercised via type inference.
    let _ = XChatConversationKey::from_bytes(vec![1u8; 32]).unwrap();
}

#[test]
fn connected_app_all_user_input_is_error_guardrails() {
    let alice = DeterministicActor::from_scalars(
        "1111",
        "1",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "0000000000000000000000000000000000000000000000000000000000000002",
    );
    let bob = DeterministicActor::from_scalars(
        "2222",
        "1",
        "0000000000000000000000000000000000000000000000000000000000000003",
        "0000000000000000000000000000000000000000000000000000000000000004",
    );
    let app_owner = DeterministicActor::from_scalars(
        "9999",
        "1",
        "0000000000000000000000000000000000000000000000000000000000000007",
        "0000000000000000000000000000000000000000000000000000000000000008",
    );
    let app_entry = app_owner.connected_app_entry(CLIENT_APP_ID);
    let ckey = vec![0x55u8; 32];

    // 1. Missing participant public keys -> InvalidInput.
    let app_chat = app_owner.new_connected_app_chat(CLIENT_APP_ID);
    let err = app_chat
        .encrypt_message(
            &EncryptMessageParams::new("1111:2222", "hi").with_conversation_key(ckey.clone(), "1"),
        )
        .expect_err("missing public keys must fail");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    // 2. Neither participant lists the connected app -> InvalidInput.
    register_public_keys(&app_chat, &[(&alice, vec![]), (&bob, vec![])]);
    let err = app_chat
        .encrypt_message(
            &EncryptMessageParams::new("1111:2222", "hi").with_conversation_key(ckey.clone(), "1"),
        )
        .expect_err("neither participant authorizing must fail");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    // 3. Both participants list the connected app without explicit sender_id -> InvalidInput.
    register_public_keys(
        &app_chat,
        &[(&alice, vec![app_entry.clone()]), (&bob, vec![app_entry.clone()])],
    );
    let err = app_chat
        .encrypt_message(
            &EncryptMessageParams::new("1111:2222", "hi").with_conversation_key(ckey.clone(), "1"),
        )
        .expect_err("ambiguous authorization without sender_id must fail");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    // 4. Explicit sender_id disambiguates cleanly.
    app_chat
        .encrypt_message(
            &EncryptMessageParams::new("1111:2222", "hi")
                .with_sender_id("1111")
                .with_conversation_key(ckey.clone(), "1"),
        )
        .expect("explicit sender_id must disambiguate");

    // 5. sender_id == app owner in connected-app mode -> InvalidInput.
    let err = app_chat
        .encrypt_message(
            &EncryptMessageParams::new("1111:9999", "hi")
                .with_sender_id("9999")
                .with_conversation_key(ckey.clone(), "1"),
        )
        .expect_err("acting as app owner in connected-app mode must fail");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    // 6. Non-participant sender_id -> InvalidInput.
    let err = app_chat
        .encrypt_message(
            &EncryptMessageParams::new("1111:2222", "hi")
                .with_sender_id("3333")
                .with_conversation_key(ckey.clone(), "1"),
        )
        .expect_err("non-participant sender_id must fail");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    // 7. Self-DM in connected-app mode -> InvalidInput.
    let err = app_chat
        .prepare_mark_conversation_read(&MarkConversationReadParams::new("1111:1111", "42"))
        .expect_err("self-DM in connected-app mode must fail");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    // 8. Empty client_app_id stays in direct mode; invalid user_id is rejected on set_identity.
    let fresh = ChatCore::new();
    fresh
        .set_identity(&SetIdentityParams::new("9999", "1").with_client_app_id(""))
        .unwrap();
    assert!(fresh.client_app_id().is_none());
    let err = fresh
        .set_identity(&SetIdentityParams::new("not-numeric", "1"))
        .expect_err("non-numeric user_id must fail");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    // 9. UTF-16 entity bounds: surrogate-splitting entity fails with InvalidInput.
    let err = alice
        .chat
        .encrypt_message(
            &EncryptMessageParams::new("1111:2222", "👋 hi")
                .with_conversation_key(ckey, "1")
                .with_entities(vec![chat_xdk_core::EntityDescriptor::new(1, 3, "mention")]),
        )
        .expect_err("splitting UTF-16 surrogate pair must fail");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}
