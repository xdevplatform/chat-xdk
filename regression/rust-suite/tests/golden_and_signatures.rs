//! Frozen golden crypto vectors, canonical signature payload byte verification,
//! and v0.5.x backward-compatibility checks.

use base64::{engine::general_purpose::STANDARD, engine::general_purpose::STANDARD_NO_PAD, Engine as _};
use chat_xdk_core::crypto::encryption::{decrypt_message, encrypt_message};
use chat_xdk_core::crypto::hash::hkdf;
use chat_xdk_core::crypto::key_factory::KeyFactory;
use chat_xdk_core::crypto::keys::{KeypairPurpose, XChatConversationKey};
use chat_xdk_core::signatures::{
    build_ckey_change_signature, build_group_create_signature, build_group_member_add_signature,
    build_message_delete_signature,
};
use chat_xdk_core::{
    ChatCore, ConversationArchiveParams, ConversationKeyChangeParams, ConversationMuteParams,
    DecryptEventParams, DecryptEventsParams, DecryptFileParams, DecryptFileWithKeyParams,
    EncryptFileWithKeyParams, EncryptMessageParams, Event, GroupCreateParams,
    GroupMembersChangeParams, GroupMembersRemoveParams, ImportKeysParams,
    MarkConversationReadParams, MessageDeleteParams, MessageTtlChangeParams,
    MessageTtlRemoveParams, ScreenCaptureChange, ScreenCaptureParams, SigningKeyEntry,
};
use chat_xdk_regression_suite::{
    deliver_action_event, deliver_raw_detail_event, deliver_send_event, enable_v0_send,
    enable_v1_send, register_public_keys, thrift_i32_field, thrift_string_field,
    thrift_struct_field, DeterministicActor,
};
use std::collections::HashMap;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn load_golden() -> serde_json::Value {
    let path = repo_root().join("regression/fixtures/golden_vectors.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("read golden_vectors.json"))
        .expect("parse golden_vectors.json")
}

#[test]
fn golden_hkdf_and_message_key_derivation_via_sdk_vectors() {
    let g = load_golden();
    let hkdf_vec = &g["hkdf"];
    let ckey = hex::decode(hkdf_vec["conversation_key_hex"].as_str().unwrap()).unwrap();

    // Base HKDF primitive stays deterministic and unchanged.
    let derived_a = hkdf(&ckey, "xchat-regression-salt", 32).unwrap();
    let derived_b = hkdf(&ckey, "xchat-regression-salt", 32).unwrap();
    assert_eq!(derived_a, derived_b);
    assert_eq!(derived_a.len(), 32);

    // Message-key + multi-attachment key derivation verified against frozen sdk_vectors.json
    // (decrypting both message and attachment ciphertexts produced under the golden keys).
    let sdk_vec_path = repo_root().join("tests/fixtures/sdk_vectors.json");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(sdk_vec_path).unwrap()).unwrap();
    assert_eq!(
        v["message_key_hex"].as_str().unwrap(),
        hkdf_vec["expected_message_key_hex"].as_str().unwrap()
    );
    assert_eq!(
        v["message_key_first_attachment_key_hex"].as_str().unwrap(),
        hkdf_vec["expected_first_attachment_key_hex"].as_str().unwrap()
    );
    assert_eq!(
        v["message_key_second_attachment_key_hex"].as_str().unwrap(),
        hkdf_vec["expected_second_attachment_key_hex"].as_str().unwrap()
    );

    let chat = ChatCore::new();
    let conv_key = XChatConversationKey::from_bytes(ckey).unwrap();
    let mut keys_map = HashMap::new();
    keys_map.insert(
        v["message_key_conversation_key_version"].as_str().unwrap().to_string(),
        conv_key,
    );
    let m1_enc = STANDARD.decode(v["media_first_encrypted_b64"].as_str().unwrap()).unwrap();
    let m1_pt = STANDARD.decode(v["media_first_plaintext_b64"].as_str().unwrap()).unwrap();
    let dec1 = chat
        .decrypt_file(&DecryptFileParams::new(
            m1_enc,
            v["event_message_key_b64"].as_str().unwrap(),
            keys_map.clone(),
            v["media_first_hash_key"].as_str().unwrap(),
        ))
        .unwrap();
    assert_eq!(dec1, m1_pt);

    let m2_enc = STANDARD.decode(v["media_second_encrypted_b64"].as_str().unwrap()).unwrap();
    let m2_pt = STANDARD.decode(v["media_second_plaintext_b64"].as_str().unwrap()).unwrap();
    let dec2 = chat
        .decrypt_file(&DecryptFileParams::new(
            m2_enc,
            v["event_message_key_b64"].as_str().unwrap(),
            keys_map,
            v["media_second_hash_key"].as_str().unwrap(),
        ))
        .unwrap();
    assert_eq!(dec2, m2_pt);
}

#[test]
fn golden_ecies_secretbox_and_secretstream_wire_formats() {
    let g = load_golden();
    let alice_id_priv = hex::decode(g["keys"]["alice_identity_priv_hex"].as_str().unwrap()).unwrap();
    let kp = KeyFactory::get_keypair_from_private_key_bytes(&alice_id_priv, KeypairPurpose::Identity)
        .unwrap();
    let ckey_bytes = [0x42u8; 32];

    // ECIES: 65B ephemeral SEC1 || ciphertext (32B) || 16B AES-128-GCM tag = 113 bytes.
    let ecies_ct = KeyFactory::encrypt_with_public_key(&kp.public, &ckey_bytes).unwrap();
    assert_eq!(ecies_ct.len(), 65 + 32 + 16);
    assert_eq!(ecies_ct[0], 0x04);
    let ecies_pt = KeyFactory::decrypt_with_private_key(&kp.private, &ecies_ct).unwrap();
    assert_eq!(ecies_pt, ckey_bytes);

    // XSalsa20-Poly1305: 24B nonce || 16B Poly1305 tag || ciphertext.
    let conv_key = XChatConversationKey::from_bytes(ckey_bytes.to_vec()).unwrap();
    let pt = b"frozen-wire-format-check";
    let sb = encrypt_message(&conv_key, pt).unwrap();
    assert_eq!(sb.len(), 24 + 16 + pt.len());
    assert_eq!(decrypt_message(&conv_key, &sb).unwrap(), pt);

    // Secretstream whole-file roundtrip & truncation detection.
    let chat = ChatCore::new();
    let file_pt = vec![0xABu8; 2500];
    let enc = chat
        .encrypt_file_with_key(&EncryptFileWithKeyParams::new(file_pt.clone(), ckey_bytes.to_vec()))
        .unwrap();
    assert_eq!(
        enc.len() as u64,
        chat_xdk_core::utils::encrypted_file_size(file_pt.len() as u64).unwrap()
    );
    let dec = chat
        .decrypt_file_with_key(&DecryptFileWithKeyParams::new(enc.clone(), ckey_bytes.to_vec()))
        .unwrap();
    assert_eq!(dec, file_pt);

    // Truncated stream (missing TAG_FINAL chunk) must be rejected.
    let truncated = enc[..24 + 1041].to_vec();
    let err = chat
        .decrypt_file_with_key(&DecryptFileWithKeyParams::new(truncated, ckey_bytes.to_vec()))
        .expect_err("truncated file must fail");
    assert_eq!(err.kind(), chat_xdk_core::error::ErrorKind::Decryption);
}

#[test]
fn golden_canonical_signature_payloads_match_byte_for_byte() {
    let g = load_golden();
    let payloads = &g["canonical_signature_payloads"];
    let keys = &g["keys"];

    let alice = DeterministicActor::from_scalars(
        keys["alice_id"].as_str().unwrap(),
        "1",
        keys["alice_identity_priv_hex"].as_str().unwrap(),
        keys["alice_signing_priv_hex"].as_str().unwrap(),
    );
    let bob = DeterministicActor::from_scalars(
        keys["bob_id"].as_str().unwrap(),
        "1",
        keys["bob_identity_priv_hex"].as_str().unwrap(),
        keys["bob_signing_priv_hex"].as_str().unwrap(),
    );
    let charlie = DeterministicActor::from_scalars(
        keys["charlie_id"].as_str().unwrap(),
        "1",
        keys["charlie_identity_priv_hex"].as_str().unwrap(),
        keys["charlie_signing_priv_hex"].as_str().unwrap(),
    );

    let sig_priv_bytes = hex::decode(keys["alice_signing_priv_hex"].as_str().unwrap()).unwrap();
    let sig_kp =
        KeyFactory::get_keypair_from_private_key_bytes(&sig_priv_bytes, KeypairPurpose::Signing)
            .unwrap();
    let verify_sig = |sig_b64_no_pad: &str, expected_payload: &str| {
        let sig_bytes = STANDARD_NO_PAD
            .decode(sig_b64_no_pad)
            .expect("signature base64 no-pad");
        assert_eq!(sig_bytes.len(), 64, "ECDSA P-256 signature must be raw r||s 64B");
        assert!(
            KeyFactory::verify(&sig_kp.public, &sig_bytes, expected_payload.as_bytes()).unwrap(),
            "signature failed verification against canonical payload: {expected_payload}"
        );
    };

    // 1. Direct signature builders match frozen golden payload bytes exactly.
    let ckey_bytes = STANDARD.decode("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM=").unwrap();
    let ck_sig = build_ckey_change_signature(
        &sig_kp.private,
        "1",
        "22222222-2222-4333-8444-555555555555",
        "1111",
        "1111:2222",
        "1001",
        &ckey_bytes,
    )
    .unwrap();
    verify_sig(
        &ck_sig.message_event_signature.signature,
        payloads["ckey_change_v7"].as_str().unwrap(),
    );

    let del_self = build_message_delete_signature(
        &sig_kp.private,
        "1",
        "44444444-2222-4333-8444-555555555555",
        "1111",
        "1111:2222",
        &["90001".to_string(), "90002".to_string()],
        1,
    )
    .unwrap();
    verify_sig(
        &del_self.message_event_signature.signature,
        payloads["message_delete_self_v7"].as_str().unwrap(),
    );

    let del_all = build_message_delete_signature(
        &sig_kp.private,
        "1",
        "44444444-2222-4333-8444-555555555555",
        "1111",
        "1111:2222",
        &["90001".to_string()],
        2,
    )
    .unwrap();
    verify_sig(
        &del_all.message_event_signature.signature,
        payloads["message_delete_all_v7"].as_str().unwrap(),
    );

    let gc = build_group_create_signature(
        &sig_kp.private,
        "1",
        "99999999-2222-4333-8444-555555555555",
        "1111",
        &["1111".into(), "2222".into(), "3333".into()],
        Some("ZW5jX3RpdGxl"),
        None,
        "1001",
        Some(false),
    )
    .unwrap();
    verify_sig(
        &gc.message_event_signature.signature,
        payloads["group_create_v7"].as_str().unwrap(),
    );

    let gadd = build_group_member_add_signature(
        &sig_kp.private,
        "1",
        "aaaaaaaa-2222-4333-8444-555555555555",
        "1111",
        "g100",
        &["3333".into()],
        &["1111".into(), "2222".into()],
        &["1111".into()],
        Some("ZW5jX3RpdGxl"),
        None,
        None,
        Some(false),
        "1002",
    )
    .unwrap();
    verify_sig(
        &gadd.message_event_signature.signature,
        payloads["group_member_add_v7"].as_str().unwrap(),
    );

    // 2. End-to-end ChatCore prepares: verify each produced signature against the
    // exact reconstructed canonical payload string (v0/v7 and v1/v10) AND verify
    // colon normalization (passing hyphen form `1111-2222` signs `1111:2222`).
    enable_v0_send(&alice.chat);
    let read_act = alice
        .chat
        .prepare_mark_conversation_read(
            &MarkConversationReadParams::new("1111-2222", "90001").with_seen_at_msec(1700000000000),
        )
        .unwrap();
    assert_eq!(read_act.rest_conversation_id, "1111-2222");
    let read_sig = &read_act.action_signatures[0];
    verify_sig(
        &read_sig.message_event_signature.signature,
        &format!(
            "MarkConversationReadEvent,{},1111,1111:2222,90001,1700000000000",
            read_sig.message_id
        ),
    );

    let arch = alice
        .chat
        .prepare_conversation_archive(&ConversationArchiveParams::new("1111-2222", true))
        .unwrap();
    verify_sig(
        &arch.action_signatures[0].message_event_signature.signature,
        &format!(
            "ConversationMetadataChangeEvent.ArchiveConversation,{},1111,1111:2222",
            arch.action_signatures[0].message_id
        ),
    );

    let unarch = alice
        .chat
        .prepare_conversation_archive(&ConversationArchiveParams::new("1111-2222", false))
        .unwrap();
    verify_sig(
        &unarch.action_signatures[0].message_event_signature.signature,
        &format!(
            "ConversationMetadataChangeEvent.UnarchiveConversation,{},1111,1111:2222",
            unarch.action_signatures[0].message_id
        ),
    );

    let mute = alice
        .chat
        .prepare_conversation_mute(&ConversationMuteParams::new("1111-2222", true))
        .unwrap();
    verify_sig(
        &mute.action_signatures[0].message_event_signature.signature,
        &format!(
            "ConversationMetadataChangeEvent.MuteConversation,{},1111,1111:1111,1111:2222",
            mute.action_signatures[0].message_id
        ),
    );

    let unmute = alice
        .chat
        .prepare_conversation_mute(&ConversationMuteParams::new("1111-2222", false))
        .unwrap();
    verify_sig(
        &unmute.action_signatures[0].message_event_signature.signature,
        &format!(
            "ConversationMetadataChangeEvent.UnmuteConversation,{},1111,1111:1111,1111:2222",
            unmute.action_signatures[0].message_id
        ),
    );

    let ttl = alice
        .chat
        .prepare_message_ttl_change(&MessageTtlChangeParams::new("1111-2222", 3600000))
        .unwrap();
    verify_sig(
        &ttl.action_signatures[0].message_event_signature.signature,
        &format!(
            "ConversationMetadataChangeEvent.MessageDurationChange,{},1111,1111:2222,3600000",
            ttl.action_signatures[0].message_id
        ),
    );

    let ttl_rm = alice
        .chat
        .prepare_message_ttl_remove(&MessageTtlRemoveParams::new("1111-2222"))
        .unwrap();
    verify_sig(
        &ttl_rm.action_signatures[0].message_event_signature.signature,
        &format!(
            "ConversationMetadataChangeEvent.MessageDurationRemove,{},1111,1111:2222",
            ttl_rm.action_signatures[0].message_id
        ),
    );

    for (variant, expected_name) in [
        (ScreenCaptureChange::BlockingEnabled, "EnableScreenCaptureBlocking"),
        (ScreenCaptureChange::BlockingDisabled, "DisableScreenCaptureBlocking"),
        (ScreenCaptureChange::DetectionEnabled, "EnableScreenCaptureDetection"),
        (ScreenCaptureChange::DetectionDisabled, "DisableScreenCaptureDetection"),
    ] {
        let sc = alice
            .chat
            .prepare_screen_capture(&ScreenCaptureParams::new("1111-2222", variant))
            .unwrap();
        verify_sig(
            &sc.action_signatures[0].message_event_signature.signature,
            &format!(
                "ConversationMetadataChangeEvent.{expected_name},{},1111,1111:2222",
                sc.action_signatures[0].message_id
            ),
        );
    }

    let del = alice
        .chat
        .prepare_message_delete(&MessageDeleteParams::new("1111-2222", vec!["90001".into()], true))
        .unwrap();
    verify_sig(
        &del.action_signatures[0].message_event_signature.signature,
        &format!(
            "MessageDeleteEvent,{},1111,1111:2222,2,90001",
            del.action_signatures[0].message_id
        ),
    );

    // 3. v1 / signature_version=10 canonical payloads carry `,signature_version=10`.
    enable_v1_send(&alice.chat);
    let read_v10 = alice
        .chat
        .prepare_mark_conversation_read(
            &MarkConversationReadParams::new("1111-2222", "90001").with_seen_at_msec(1700000000000),
        )
        .unwrap();
    let rs10 = &read_v10.action_signatures[0];
    assert_eq!(rs10.message_event_signature.signature_version, "10");
    verify_sig(
        &rs10.message_event_signature.signature,
        &format!(
            "MarkConversationReadEvent,{},1111,1111:2222,90001,1700000000000,signature_version=10",
            rs10.message_id
        ),
    );

    // Group create + member add + member remove canonical verification round-trip.
    register_public_keys(&alice.chat, &[(&alice, vec![]), (&bob, vec![]), (&charlie, vec![])]);
    register_public_keys(&bob.chat, &[(&alice, vec![]), (&bob, vec![]), (&charlie, vec![])]);
    let gcreate = alice
        .chat
        .prepare_group_create_with_version(
            &GroupCreateParams::new(
                vec![alice.public_key_input(vec![]), bob.public_key_input(vec![])],
                "g100",
                vec![alice.user_id.clone(), bob.user_id.clone()],
                vec![alice.user_id.clone()],
            )
            .with_title("Regression Group"),
            "5001",
        )
        .unwrap();
    assert_eq!(gcreate.action_signatures.len(), 2);
    let ck_ev = deliver_action_event(&gcreate.action_signatures[0], "1111", "g100", "50010");
    let gc_ev = deliver_action_event(&gcreate.action_signatures[1], "1111", "g100", "50011");
    let dec = bob.chat.decrypt_events(&DecryptEventsParams::new(vec![ck_ev, gc_ev]));
    assert!(dec.errors.is_empty(), "errors: {:?}", dec.errors);
    assert_eq!(dec.events.len(), 2);

    // Group member add (v10) + member remove (key rotation).
    let gadd_prep = alice
        .chat
        .prepare_group_members_change_with_version(
            &GroupMembersChangeParams::new(
                vec![
                    alice.public_key_input(vec![]),
                    bob.public_key_input(vec![]),
                    charlie.public_key_input(vec![]),
                ],
                "g100",
                vec![charlie.user_id.clone()],
                vec![alice.user_id.clone(), bob.user_id.clone()],
                vec![alice.user_id.clone()],
                vec![],
            )
            .with_current_description("desc"),
            "5002",
        )
        .unwrap();
    let gadd_events: Vec<String> = gadd_prep
        .action_signatures
        .iter()
        .enumerate()
        .map(|(i, a)| deliver_action_event(a, "1111", "g100", &format!("{}", 50020 + i)))
        .collect();
    let dec_add = bob.chat.decrypt_events(&DecryptEventsParams::new(gadd_events));
    assert!(dec_add.errors.is_empty(), "add errors: {:?}", dec_add.errors);

    let grm_prep = alice
        .chat
        .prepare_group_members_remove_with_version(
            &GroupMembersRemoveParams::new(
                vec![alice.public_key_input(vec![]), bob.public_key_input(vec![])],
                "g100",
                vec![charlie.user_id.clone()],
            ),
            "5003",
        )
        .unwrap();
    let grm_events: Vec<String> = grm_prep
        .action_signatures
        .iter()
        .enumerate()
        .map(|(i, a)| deliver_action_event(a, "1111", "g100", &format!("{}", 50030 + i)))
        .collect();
    let dec_rm = bob.chat.decrypt_events(&DecryptEventsParams::new(grm_events));
    assert!(dec_rm.errors.is_empty(), "remove errors: {:?}", dec_rm.errors);

    // ConversationDeleteEvent verification against frozen canonical payload.
    let del_conv_payload = payloads["conversation_delete_v7"].as_str().unwrap();
    let del_conv_sig_bytes = KeyFactory::sign(&sig_kp.private, del_conv_payload.as_bytes()).unwrap();
    let del_conv_sig = serde_json::from_value::<chat_xdk_core::signatures::MessageEventSignature>(
        serde_json::json!({
            "signature": STANDARD_NO_PAD.encode(&del_conv_sig_bytes),
            "signature_version": "7",
            "public_key_version": "1",
            "signing_public_key": alice.signing_public_key_b64,
        }),
    )
    .unwrap();
    let mut inner_del = thrift_string_field(1, "1111:2222");
    inner_del.push(0x00);
    let mut detail_del = thrift_struct_field(8, &inner_del);
    detail_del.push(0x00);
    let del_conv_ev = deliver_raw_detail_event(
        "cccccccc-2222-4333-8444-555555555555",
        "1111",
        "1111:2222",
        "50040",
        &detail_del,
        Some(&del_conv_sig),
    );
    let ev = bob
        .chat
        .decrypt_event(&DecryptEventParams::new(del_conv_ev, HashMap::new()))
        .expect("ConversationDeleteEvent must verify");
    assert!(matches!(ev, Event::ConversationDeleted(_)));

    // Typing event (unsigned transient event).
    let mut inner_typing = thrift_string_field(1, "1111:2222");
    inner_typing.extend_from_slice(&thrift_i32_field(2, 1));
    inner_typing.push(0x00);
    let mut detail_typing = thrift_struct_field(6, &inner_typing);
    detail_typing.push(0x00);
    let typing_ev = deliver_raw_detail_event(
        "dddddddd-2222-4333-8444-555555555555",
        "1111",
        "1111:2222",
        "50041",
        &detail_typing,
        None,
    );
    let ev_t = bob
        .chat
        .decrypt_event(&DecryptEventParams::new(typing_ev, HashMap::new()))
        .expect("Typing event must decode");
    assert!(matches!(ev_t, Event::Typing(_)));

    // 1:1 CKCE + message round-trip.
    let ck_prep = alice
        .chat
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![
                alice.public_key_input(vec![]),
                bob.public_key_input(vec![]),
            ]),
            "6001",
        )
        .unwrap();
    let ck_ev_1on1 = deliver_action_event(&ck_prep.action_signatures[0], "1111", "1111:2222", "60010");
    let msg_payload = alice
        .chat
        .encrypt_message(&EncryptMessageParams::new("1111:2222", "hello golden"))
        .unwrap();
    let msg_ev = deliver_send_event(&msg_payload.event_b64, "60011");
    let res = bob
        .chat
        .decrypt_events(&DecryptEventsParams::new(vec![ck_ev_1on1, msg_ev]));
    assert!(res.errors.is_empty(), "1:1 errors: {:?}", res.errors);
    assert_eq!(res.events.len(), 2);
}

#[test]
fn frozen_sdk_vectors_and_v05_compat_remain_intact() {
    let sdk_vec_path = repo_root().join("tests/fixtures/sdk_vectors.json");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(sdk_vec_path).unwrap()).unwrap();

    let chat = ChatCore::new();
    let priv_keys = STANDARD.decode(v["private_keys_concat_b64"].as_str().unwrap()).unwrap();
    chat.import_keys(&ImportKeysParams::new(priv_keys).with_signing_key_version("1"))
        .unwrap();
    chat.set_signing_keys(&[SigningKeyEntry::new(
        v["event_sender_id"].as_str().unwrap(),
        v["event_signing_key_version"].as_str().unwrap(),
        v["signing_public_b64"].as_str().unwrap(),
        v["identity_public_b64"].as_str().unwrap(),
        v["identity_public_key_signature_b64"].as_str().unwrap(),
    )]);

    let res = chat.decrypt_events(&DecryptEventsParams::new(vec![
        v["event_key_change_b64"].as_str().unwrap().to_string(),
        v["event_message_b64"].as_str().unwrap().to_string(),
        v["event_conversation_key_media_b64"].as_str().unwrap().to_string(),
    ]));
    assert!(res.errors.is_empty(), "sdk_vectors errors: {:?}", res.errors);
    assert_eq!(res.events.len(), 3);

    let media_enc = STANDARD.decode(v["media_conversation_key_encrypted_b64"].as_str().unwrap()).unwrap();
    let media_pt = STANDARD.decode(v["media_conversation_key_plaintext_b64"].as_str().unwrap()).unwrap();
    let dec_media = chat
        .decrypt_file(&DecryptFileParams::new(
            media_enc,
            v["event_conversation_key_media_b64"].as_str().unwrap(),
            res.conversation_keys.keys.clone(),
            v["media_conversation_key_hash_key"].as_str().unwrap(),
        ))
        .unwrap();
    assert_eq!(dec_media, media_pt);

    // Backward compatibility with released 0.5.0 and 0.5.2 wire fixtures.
    for compat_file in ["tests/fixtures/compat_v0_5_0.json", "tests/fixtures/compat_v0_5_2.json"] {
        let p = repo_root().join(compat_file);
        let c: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        let peer = ChatCore::new();
        let priv_keys = STANDARD.decode(c["private_keys_b64"].as_str().unwrap()).unwrap();
        peer.import_keys(&ImportKeysParams::new(priv_keys).with_signing_key_version("1"))
            .unwrap();
        let sk = &c["signing_key"];
        peer.set_signing_keys(&[SigningKeyEntry::new(
            sk["user_id"].as_str().unwrap(),
            sk["public_key_version"].as_str().unwrap(),
            sk["public_key"].as_str().unwrap(),
            sk["identity_public_key"].as_str().unwrap(),
            sk["identity_public_key_signature"].as_str().unwrap(),
        )]);
        let ckey_raw = STANDARD.decode(c["conversation_key_b64"].as_str().unwrap()).unwrap();
        let mut keys_map = HashMap::new();
        keys_map.insert(
            c["conversation_key_version"].as_str().unwrap().to_string(),
            XChatConversationKey::from_bytes(ckey_raw.clone()).unwrap(),
        );
        let target_ev = peer
            .decrypt_event(&DecryptEventParams::new(
                c["target_event_b64"].as_str().unwrap(),
                keys_map,
            ))
            .unwrap();
        match target_ev {
            Event::Message(m) => assert!(m.verified, "v0.5 target_event must verify"),
            other => panic!("expected Message from {compat_file}, got {other:?}"),
        }
        // Verify file, avatar_file, and empty_file encrypted by released 0.5.x still decrypt cleanly.
        for file_key in ["file", "avatar_file", "empty_file"] {
            let enc = STANDARD.decode(c[file_key]["ciphertext_b64"].as_str().unwrap()).unwrap();
            let pt = STANDARD.decode(c[file_key]["plaintext_b64"].as_str().unwrap()).unwrap();
            let dec = peer
                .decrypt_file_with_key(&DecryptFileWithKeyParams::new(enc, ckey_raw.clone()))
                .unwrap();
            assert_eq!(dec, pt, "{compat_file} {file_key} mismatch");
        }
        // Wrap each v0.5.x send's encoded MessageCreateEvent + MessageEventSignature into a
        // delivered MessageEvent and verify full decryption + signature verification!
        let conv_id = c["conversation_id"].as_str().unwrap();
        let sender_id = c["sender_id"].as_str().unwrap();
        let mut keys_map = HashMap::new();
        keys_map.insert(
            c["conversation_key_version"].as_str().unwrap().to_string(),
            XChatConversationKey::from_bytes(ckey_raw.clone()).unwrap(),
        );
        for (idx, send) in c["sends"].as_array().unwrap().iter().enumerate() {
            let mce_bytes = STANDARD
                .decode(send["encrypted_content"].as_str().unwrap())
                .unwrap();
            let sig_bytes = STANDARD
                .decode(send["encoded_event_signature"].as_str().unwrap())
                .unwrap();
            // MessageEventDetail union field 1 = MessageCreateEvent
            let mut detail_bytes = thrift_struct_field(1, &mce_bytes);
            detail_bytes.push(0x00);
            let mut delivered = Vec::new();
            delivered.extend_from_slice(&thrift_string_field(1, &format!("{}", 9000 + idx)));
            delivered.extend_from_slice(&thrift_string_field(2, send["message_id"].as_str().unwrap()));
            delivered.extend_from_slice(&thrift_string_field(3, sender_id));
            delivered.extend_from_slice(&thrift_string_field(4, conv_id));
            delivered.extend_from_slice(&thrift_string_field(6, "1700000000000"));
            delivered.extend_from_slice(&thrift_struct_field(7, &detail_bytes));
            delivered.extend_from_slice(&thrift_struct_field(9, &sig_bytes));
            delivered.push(0x00);
            let ev_b64 = STANDARD.encode(delivered);
            let ev = peer
                .decrypt_event(&DecryptEventParams::new(ev_b64, keys_map.clone()))
                .unwrap_or_else(|e| {
                    panic!("{compat_file} send kind {:?} failed decrypt/verify: {e}", send["kind"])
                });
            match ev {
                Event::Message(m) => assert!(m.verified, "{compat_file} send must verify"),
                other => panic!("expected Message, got {other:?}"),
            }
        }
    }
}
