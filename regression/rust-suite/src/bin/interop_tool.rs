//! Deterministic interop bundle producer & verifier for cross-version,
//! cross-binding, and headless x-android KMP peer verification.
//!
//! Usage:
//!   interop_tool write <out.json> [--producer <name>] [--v1]
//!   interop_tool verify <in.json>

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chat_xdk_core::crypto::encryption::{decrypt_message, encrypt_message};
use chat_xdk_core::crypto::key_factory::KeyFactory;
use chat_xdk_core::crypto::keys::{KeypairPurpose, XChatConversationKey};
use chat_xdk_core::{
    AttachmentDescriptor, CallToAction, ChatCore, ConversationArchiveParams,
    ConversationDeleteParams, ConversationKeyChangeParams, ConversationMuteParams,
    DecryptEventParams, DecryptEventsParams, DecryptFileParams, DecryptFileWithKeyParams,
    EncryptEditParams, EncryptFileParams, EncryptFileWithKeyParams, EncryptForwardParams,
    EncryptMessageParams, EncryptReactionParams, EncryptReplyParams, Event,
    GroupAdminsAddParams, GroupAdminsRemoveParams, GroupCreateParams,
    GroupDescriptionChangeParams, GroupInviteDisableParams, GroupInviteEnableParams,
    GroupLeaveParams, GroupMembersChangeParams, GroupMembersRemoveParams, GroupTitleChangeParams,
    ImportKeysParams, MarkConversationReadParams, MessageDeleteParams, MessageTtlChangeParams,
    MessageTtlRemoveParams, PublicKeyRecord, QuickReply, QuickReplyOption,
    QuickReplyOptionsRequest, QuickReplyRequest, ScreenCaptureChange, ScreenCaptureParams,
    SdkError, SetIdentityParams,
};
use chat_xdk_regression_suite::{
    deliver_action_event, deliver_send_event, enable_v0_send, enable_v1_send,
    register_public_keys, DeterministicActor,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};

const CLIENT_APP_ID: &str = "900001";

#[derive(Debug, Serialize, Deserialize)]
struct InteropBundle {
    producer: String,
    v1_send: bool,
    alice_id: String,
    bob_id: String,
    app_owner_id: String,
    client_app_id: String,
    key_version: String,
    alice_private_keys_b64: String,
    bob_private_keys_b64: String,
    app_owner_private_keys_b64: String,
    alice_public_key_record: serde_json::Value,
    bob_public_key_record: serde_json::Value,
    app_owner_public_key_record: serde_json::Value,
    conversation_id: String,
    conversation_key_version: String,
    conversation_key_b64: String,
    ckce_event_b64: String,
    direct_events: Vec<String>,
    direct_expected_text: String,
    connected_app_events: Vec<String>,
    connected_app_expected_text: String,
    media_event_b64: String,
    media_hash_key: String,
    media_plaintext_b64: String,
    media_encrypted_b64: String,
    standalone_key_b64: String,
    standalone_encrypted_b64: String,
    group_id: String,
    group_events: Vec<String>,
    group_expected_text: String,
    ecies_plaintext_b64: String,
    ecies_ciphertext_for_bob_b64: String,
    secretbox_plaintext_b64: String,
    secretbox_ciphertext_b64: String,
    signed_payload_utf8: String,
    alice_signature_b64: String,
}

fn write_bundle(out_path: &str, producer: &str, use_v1: bool) {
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
    let app_chat = app_owner.new_connected_app_chat(CLIENT_APP_ID);

    if use_v1 {
        enable_v1_send(&alice.chat);
        enable_v1_send(&bob.chat);
        enable_v1_send(&app_chat);
    } else {
        enable_v0_send(&alice.chat);
        enable_v0_send(&bob.chat);
        enable_v0_send(&app_chat);
    }

    let roster = vec![
        (&alice, vec![app_entry.clone()]),
        (&bob, vec![]),
        (&app_owner, vec![]),
    ];
    register_public_keys(&alice.chat, &roster);
    register_public_keys(&bob.chat, &roster);
    register_public_keys(&app_chat, &roster);

    let ck = alice
        .chat
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![
                alice.public_key_input(vec![app_entry.clone()]),
                bob.public_key_input(vec![]),
            ]),
            "9001",
        )
        .unwrap();
    let ck_raw = ck.conversation_key.as_ref().expect("ckey").encoded().to_vec();
    let ck_ev = deliver_action_event(&ck.action_signatures[0], "1111", "1111:2222", "90010");
    app_chat.decrypt_events(&DecryptEventsParams::new(vec![ck_ev.clone()]));

    let direct_text = format!("Direct hello from {producer} (v1={use_v1}) café");
    let qr = QuickReply::Request {
        request: QuickReplyRequest::Options {
            options: QuickReplyOptionsRequest::new()
                .with_id("qr-interop")
                .with_options(vec![QuickReplyOption::new().with_id("1").with_label("OK")]),
        },
    };
    let m1 = alice
        .chat
        .encrypt_message(
            &EncryptMessageParams::new("1111:2222", &direct_text)
                .with_ctas(vec![CallToAction::new("Visit", "https://x.com")])
                .with_quick_reply(qr),
        )
        .unwrap();
    let m1_ev = deliver_send_event(&m1.event_b64, "90011");
    let r1 = alice
        .chat
        .encrypt_reply(&EncryptReplyParams::new("1111:2222", "Direct reply", &m1_ev))
        .unwrap();
    let r1_ev = deliver_send_event(&r1.event_b64, "90012");
    let rx1 = alice
        .chat
        .encrypt_add_reaction(&EncryptReactionParams::new(&m1_ev, "👍"))
        .unwrap();
    let rx1_ev = deliver_send_event(&rx1.event_b64, "90013");
    let ed1 = alice
        .chat
        .encrypt_edit(&EncryptEditParams::new(&m1_ev, "Edited direct"))
        .unwrap();
    let ed1_ev = deliver_send_event(&ed1.event_b64, "90014");
    let fw1 = alice
        .chat
        .encrypt_forward(&EncryptForwardParams::new("1111:2222", "Forwarded direct"))
        .unwrap();
    let fw1_ev = deliver_send_event(&fw1.event_b64, "90015");
    let rd1 = alice
        .chat
        .prepare_mark_conversation_read(
            &MarkConversationReadParams::new("1111:2222", "90011").with_seen_at_msec(1700000001000),
        )
        .unwrap();
    let rd1_ev = deliver_action_event(&rd1.action_signatures[0], "1111", "1111:2222", "90016");
    let ar1 = alice
        .chat
        .prepare_conversation_archive(&ConversationArchiveParams::new("1111:2222", true))
        .unwrap();
    let ar1_ev = deliver_action_event(&ar1.action_signatures[0], "1111", "1111:2222", "90017");
    let mu1 = alice
        .chat
        .prepare_conversation_mute(&ConversationMuteParams::new("1111:2222", true))
        .unwrap();
    let mu1_ev = deliver_action_event(&mu1.action_signatures[0], "1111", "1111:1111", "90018");
    let tt1 = alice
        .chat
        .prepare_message_ttl_change(&MessageTtlChangeParams::new("1111:2222", 60000))
        .unwrap();
    let tt1_ev = deliver_action_event(&tt1.action_signatures[0], "1111", "1111:2222", "90019");
    let sc1 = alice
        .chat
        .prepare_screen_capture(&ScreenCaptureParams::new(
            "1111:2222",
            ScreenCaptureChange::BlockingEnabled,
        ))
        .unwrap();
    let sc1_ev = deliver_action_event(&sc1.action_signatures[0], "1111", "1111:2222", "90020");
    let dl1 = alice
        .chat
        .prepare_message_delete(&MessageDeleteParams::new("1111:2222", vec!["90011".into()], false))
        .unwrap();
    let dl1_ev = deliver_action_event(&dl1.action_signatures[0], "1111", "1111:2222", "90021");

    let app_text = format!("Connected-app hello from {producer} (v1={use_v1})");
    let am1 = app_chat
        .encrypt_message(&EncryptMessageParams::new("1111:2222", &app_text))
        .unwrap();
    let am1_ev = deliver_send_event(&am1.event_b64, "90030");
    let ar_app = app_chat
        .encrypt_reply(&EncryptReplyParams::new("1111:2222", "Connected-app reply", &am1_ev))
        .unwrap();
    let ar_app_ev = deliver_send_event(&ar_app.event_b64, "90031");
    let ard = app_chat
        .prepare_mark_conversation_read(
            &MarkConversationReadParams::new("1111:2222", "90030").with_seen_at_msec(1700000002000),
        )
        .unwrap();
    let ard_ev = deliver_action_event(&ard.action_signatures[0], "1111", "1111:2222", "90032");

    let media_pt: Vec<u8> = (0..2048).map(|i| ((i * 31 + 5) & 0xff) as u8).collect();
    let media_sha = STANDARD.encode(Sha256::digest(&media_pt));
    let enc_size = chat_xdk_core::utils::encrypted_file_size(media_pt.len() as u64).unwrap() as i64;
    let mhk = "interop-media-1";
    let mm = alice
        .chat
        .encrypt_message(
            &EncryptMessageParams::new("1111:2222", "interop media").with_attachments(vec![
                AttachmentDescriptor::Media {
                    media_hash_key: mhk.to_string(),
                    width: 100,
                    height: 100,
                    filesize_bytes: enc_size,
                    filename: "interop.bin".to_string(),
                    media_type: Some(5),
                    duration_millis: None,
                    plaintext_sha256: Some(media_sha),
                },
            ]),
        )
        .unwrap();
    let mm_ev = deliver_send_event(&mm.event_b64, "90040");
    let media_enc = alice
        .chat
        .encrypt_file(&EncryptFileParams::new(media_pt.clone(), mm.event_b64.clone(), mhk))
        .unwrap();
    let standalone_key = vec![0x77u8; 32];
    let standalone_enc = alice
        .chat
        .encrypt_file_with_key(&EncryptFileWithKeyParams::new(media_pt.clone(), standalone_key.clone()))
        .unwrap();

    let gid = "g55555";
    let g_create = alice
        .chat
        .prepare_group_create_with_version(
            &GroupCreateParams::new(
                vec![alice.public_key_input(vec![]), bob.public_key_input(vec![])],
                gid,
                vec![alice.user_id.clone(), bob.user_id.clone()],
                vec![alice.user_id.clone()],
            )
            .with_title("Interop Group"),
            "9100",
        )
        .unwrap();
    let mut g_events: Vec<String> = g_create
        .action_signatures
        .iter()
        .enumerate()
        .map(|(i, a)| deliver_action_event(a, "1111", gid, &format!("{}", 91000 + i)))
        .collect();
    let g_text = format!("Group hello from {producer}");
    let g_msg = alice
        .chat
        .encrypt_message(&EncryptMessageParams::new(gid, &g_text))
        .unwrap();
    g_events.push(deliver_send_event(&g_msg.event_b64, "91010"));

    // Raw crypto vectors for headless x-android KMP peer verification.
    let bob_id_pub_bytes = STANDARD.decode(&bob.public_key_b64).unwrap();
    let bob_id_pub =
        KeyFactory::reconstruct_public_key(&bob_id_pub_bytes, KeypairPurpose::Identity).unwrap();
    let ecies_pt = vec![0x33u8; 32];
    let ecies_ct = KeyFactory::encrypt_with_public_key(&bob_id_pub, &ecies_pt).unwrap();
    let sb_key = XChatConversationKey::from_bytes(ck_raw.clone()).unwrap();
    let sb_pt = b"xchat-kmp-secretbox-interop".to_vec();
    let sb_ct = encrypt_message(&sb_key, &sb_pt).unwrap();
    let signed_payload = "chat-xdk-kmp-interop-application-payload-v1".to_string();
    let alice_sig = alice.chat.sign(signed_payload.as_bytes()).unwrap();

    let bundle = InteropBundle {
        producer: producer.to_string(),
        v1_send: use_v1,
        alice_id: alice.user_id.clone(),
        bob_id: bob.user_id.clone(),
        app_owner_id: app_owner.user_id.clone(),
        client_app_id: CLIENT_APP_ID.to_string(),
        key_version: "1".to_string(),
        alice_private_keys_b64: STANDARD.encode(&alice.raw_keys),
        bob_private_keys_b64: STANDARD.encode(&bob.raw_keys),
        app_owner_private_keys_b64: STANDARD.encode(&app_owner.raw_keys),
        alice_public_key_record: serde_json::to_value(alice.public_key_record(vec![app_entry])).unwrap(),
        bob_public_key_record: serde_json::to_value(bob.public_key_record(vec![])).unwrap(),
        app_owner_public_key_record: serde_json::to_value(app_owner.public_key_record(vec![])).unwrap(),
        conversation_id: "1111:2222".to_string(),
        conversation_key_version: "9001".to_string(),
        conversation_key_b64: STANDARD.encode(&ck_raw),
        ckce_event_b64: ck_ev,
        direct_events: vec![
            m1_ev, r1_ev, rx1_ev, ed1_ev, fw1_ev, rd1_ev, ar1_ev, mu1_ev, tt1_ev, sc1_ev, dl1_ev,
        ],
        direct_expected_text: direct_text,
        connected_app_events: vec![am1_ev, ar_app_ev, ard_ev],
        connected_app_expected_text: app_text,
        media_event_b64: mm_ev,
        media_hash_key: mhk.to_string(),
        media_plaintext_b64: STANDARD.encode(&media_pt),
        media_encrypted_b64: STANDARD.encode(&media_enc),
        standalone_key_b64: STANDARD.encode(&standalone_key),
        standalone_encrypted_b64: STANDARD.encode(&standalone_enc),
        group_id: gid.to_string(),
        group_events: g_events,
        group_expected_text: g_text,
        ecies_plaintext_b64: STANDARD.encode(&ecies_pt),
        ecies_ciphertext_for_bob_b64: STANDARD.encode(&ecies_ct),
        secretbox_plaintext_b64: STANDARD.encode(&sb_pt),
        secretbox_ciphertext_b64: STANDARD.encode(&sb_ct),
        signed_payload_utf8: signed_payload,
        alice_signature_b64: STANDARD.encode(&alice_sig),
    };

    fs::write(out_path, serde_json::to_string_pretty(&bundle).unwrap()).unwrap();
    println!("Wrote interop bundle from '{producer}' (v1={use_v1}) to {out_path}");
}

fn verify_bundle(in_path: &str) {
    let raw = fs::read_to_string(in_path).expect("read bundle");
    let b: InteropBundle = serde_json::from_str(&raw).expect("parse bundle");

    let alice_rec: chat_xdk_core::PublicKeyRecord =
        serde_json::from_value(b.alice_public_key_record.clone()).unwrap();
    let bob_rec: chat_xdk_core::PublicKeyRecord =
        serde_json::from_value(b.bob_public_key_record.clone()).unwrap();
    let app_rec: chat_xdk_core::PublicKeyRecord =
        serde_json::from_value(b.app_owner_public_key_record.clone()).unwrap();

    let mut pk_map = HashMap::new();
    pk_map.insert(b.alice_id.clone(), vec![alice_rec]);
    pk_map.insert(b.bob_id.clone(), vec![bob_rec]);
    pk_map.insert(b.app_owner_id.clone(), vec![app_rec]);

    let bob = ChatCore::new();
    bob.import_keys(
        &ImportKeysParams::new(STANDARD.decode(&b.bob_private_keys_b64).unwrap())
            .with_signing_key_version(&b.key_version),
    )
    .unwrap();
    bob.set_identity(&SetIdentityParams::new(&b.bob_id, &b.key_version)).unwrap();
    bob.set_cache_keys(true);
    bob.add_public_keys(&pk_map);

    let mut all_1on1 = vec![b.ckce_event_b64.clone()];
    all_1on1.extend(b.direct_events.clone());
    all_1on1.extend(b.connected_app_events.clone());
    all_1on1.push(b.media_event_b64.clone());

    let res = bob.decrypt_events(&DecryptEventsParams::new(all_1on1));
    assert!(
        res.errors.is_empty(),
        "Bob failed decrypting bundle from '{}': {:?}",
        b.producer,
        res.errors
    );
    let expected_ckey = STANDARD.decode(&b.conversation_key_b64).unwrap();
    assert_eq!(res.conversation_keys.keys[&b.conversation_key_version].encoded(), expected_ckey.as_slice());

    let texts: Vec<String> = res
        .events
        .iter()
        .filter_map(|e| match &e.event {
            Event::Message(m) => {
                assert!(m.verified, "every message must verify");
                m.text().map(ToString::to_string)
            }
            _ => None,
        })
        .collect();
    assert!(
        texts.contains(&b.direct_expected_text),
        "missing direct text '{}' in {:?}",
        b.direct_expected_text,
        texts
    );
    assert!(
        texts.contains(&b.connected_app_expected_text),
        "missing connected-app text '{}' in {:?}",
        b.connected_app_expected_text,
        texts
    );

    let media_pt = STANDARD.decode(&b.media_plaintext_b64).unwrap();
    let media_dec = bob
        .decrypt_file(&DecryptFileParams::new(
            STANDARD.decode(&b.media_encrypted_b64).unwrap(),
            b.media_event_b64.clone(),
            res.conversation_keys.keys.clone(),
            &b.media_hash_key,
        ))
        .unwrap();
    assert_eq!(media_dec, media_pt);

    let standalone_dec = bob
        .decrypt_file_with_key(&DecryptFileWithKeyParams::new(
            STANDARD.decode(&b.standalone_encrypted_b64).unwrap(),
            STANDARD.decode(&b.standalone_key_b64).unwrap(),
        ))
        .unwrap();
    assert_eq!(standalone_dec, media_pt);

    let gres = bob.decrypt_events(&DecryptEventsParams::new(b.group_events.clone()));
    assert!(
        gres.errors.is_empty(),
        "Bob failed group events from '{}': {:?}",
        b.producer,
        gres.errors
    );
    let has_group_text = gres.events.iter().any(|e| match &e.event {
        Event::Message(m) => m.verified && m.text() == Some(b.group_expected_text.as_str()),
        _ => false,
    });
    assert!(has_group_text, "missing group text '{}'", b.group_expected_text);

    // Connected app unwraps CKCE via third_party_integration_keys & decrypts direct message.
    let app = ChatCore::new();
    app.import_keys(
        &ImportKeysParams::new(STANDARD.decode(&b.app_owner_private_keys_b64).unwrap())
            .with_signing_key_version(&b.key_version),
    )
    .unwrap();
    app.set_identity(
        &SetIdentityParams::new(&b.app_owner_id, &b.key_version).with_client_app_id(&b.client_app_id),
    )
    .unwrap();
    app.set_cache_keys(true);
    app.add_public_keys(&pk_map);

    let app_res = app.decrypt_events(&DecryptEventsParams::new(vec![
        b.ckce_event_b64.clone(),
        b.direct_events[0].clone(),
    ]));
    assert!(
        app_res.errors.is_empty(),
        "Connected app failed decrypting bundle from '{}': {:?}",
        b.producer,
        app_res.errors
    );
    assert_eq!(
        app_res.conversation_keys.keys[&b.conversation_key_version].encoded(),
        expected_ckey.as_slice()
    );

    // Raw KMP crypto interop fields.
    let bob_keys_raw = STANDARD.decode(&b.bob_private_keys_b64).unwrap();
    let bob_id_kp =
        KeyFactory::get_keypair_from_private_key_bytes(&bob_keys_raw[..32], KeypairPurpose::Identity)
            .unwrap();
    let ecies_dec = KeyFactory::decrypt_with_private_key(
        &bob_id_kp.private,
        &STANDARD.decode(&b.ecies_ciphertext_for_bob_b64).unwrap(),
    )
    .unwrap();
    assert_eq!(ecies_dec, STANDARD.decode(&b.ecies_plaintext_b64).unwrap());

    if !b.secretbox_ciphertext_b64.is_empty() {
        let sb_key = XChatConversationKey::from_bytes(expected_ckey).unwrap();
        let sb_dec = decrypt_message(&sb_key, &STANDARD.decode(&b.secretbox_ciphertext_b64).unwrap()).unwrap();
        assert_eq!(sb_dec, STANDARD.decode(&b.secretbox_plaintext_b64).unwrap());
    }

    let alice_sig_pub = b.alice_public_key_record["signing_public_key"].as_str().unwrap();
    assert!(bob
        .verify(
            alice_sig_pub,
            &STANDARD.decode(&b.alice_signature_b64).unwrap(),
            b.signed_payload_utf8.as_bytes()
        )
        .unwrap());

    let single = bob
        .decrypt_event(&DecryptEventParams::new(
            b.connected_app_events[0].clone(),
            res.conversation_keys.keys,
        ))
        .unwrap();
    assert!(matches!(single, Event::Message(_)));

    println!("Verified interop bundle from '{}' (v1={}) cleanly", b.producer, b.v1_send);
}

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

fn run_live_worker() {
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
                let handle = || -> Result<serde_json::Value, String> {
                    match op {
                        "create_chat" => {
                            let cid = format!("c{next_id}");
                            next_id += 1;
                            let chat = ChatCore::new_without_config();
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
                                chat.add_public_keys(roster).map_err(|e| e.to_string())?;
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
                            chats.get(cid).ok_or("unknown chat_id")?
                                .add_public_keys(roster)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({}))
                        }
                        "encrypted_file_size" => {
                            let pt = req["plaintext_size"].as_u64().ok_or("missing plaintext_size")?;
                            let sz = chat_xdk_core::encrypted_file_size(pt).ok_or("overflow")?;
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
                                    ckm.insert(k.clone(), XChatConversationKey::from_bytes(raw).map_err(|e| e.to_string())?);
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
                            let params = MessageTtlRemoveParams {
                                conversation_id: req["conversation_id"].as_str().unwrap_or("").to_string(),
                                sender_id: opt_str(&req, "sender_id"),
                                signing_key_version: None,
                            };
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
                            let params = ConversationDeleteParams {
                                conversation_id: req["conversation_id"].as_str().unwrap_or("").to_string(),
                                sender_id: opt_str(&req, "sender_id"),
                                signing_key_version: None,
                            };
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
                            let params = GroupTitleChangeParams {
                                conversation_id: req["conversation_id"].as_str().unwrap_or("").to_string(),
                                new_title: req["new_title"].as_str().unwrap_or("").to_string(),
                                sender_id: opt_str(&req, "sender_id"),
                                signing_key_version: None,
                                conversation_key: opt_str(&req, "conversation_key_b64")
                                    .map(|b| decode_b64_padded(&b))
                                    .transpose()?,
                                conversation_key_version: opt_str(&req, "conversation_key_version"),
                            };
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_group_title_change(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_group_description_change" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let params = GroupDescriptionChangeParams {
                                conversation_id: req["conversation_id"].as_str().unwrap_or("").to_string(),
                                new_description: req["new_description"].as_str().unwrap_or("").to_string(),
                                sender_id: opt_str(&req, "sender_id"),
                                signing_key_version: None,
                                conversation_key: opt_str(&req, "conversation_key_b64")
                                    .map(|b| decode_b64_padded(&b))
                                    .transpose()?,
                                conversation_key_version: opt_str(&req, "conversation_key_version"),
                            };
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_group_description_change(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_group_admins_add" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let params = GroupAdminsAddParams {
                                conversation_id: req["conversation_id"].as_str().unwrap_or("").to_string(),
                                user_ids: str_list(&req, "user_ids"),
                                sender_id: opt_str(&req, "sender_id"),
                                signing_key_version: None,
                            };
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_group_admins_add(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_group_admins_remove" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let params = GroupAdminsRemoveParams {
                                conversation_id: req["conversation_id"].as_str().unwrap_or("").to_string(),
                                user_ids: str_list(&req, "user_ids"),
                                sender_id: opt_str(&req, "sender_id"),
                                signing_key_version: None,
                            };
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_group_admins_remove(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_group_invite_enable" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let params = GroupInviteEnableParams {
                                conversation_id: req["conversation_id"].as_str().unwrap_or("").to_string(),
                                invite_url: req["invite_url"].as_str().unwrap_or("").to_string(),
                                expires_at_msec: None,
                                affiliate_id: None,
                                sender_id: opt_str(&req, "sender_id"),
                                signing_key_version: None,
                            };
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_group_invite_enable(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_group_invite_disable" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let params = GroupInviteDisableParams {
                                conversation_id: req["conversation_id"].as_str().unwrap_or("").to_string(),
                                disabled_by: None,
                                sender_id: opt_str(&req, "sender_id"),
                                signing_key_version: None,
                            };
                            let p = chats.get(cid).ok_or("unknown chat_id")?
                                .prepare_group_invite_disable(&params)
                                .map_err(|e| e.to_string())?;
                            Ok(serde_json::json!({"request_body": p.request_body}))
                        }
                        "prepare_group_members_remove" => {
                            let cid = req["chat_id"].as_str().ok_or("missing chat_id")?;
                            let params = GroupMembersRemoveParams {
                                public_keys: vec![],
                                conversation_id: req["conversation_id"].as_str().unwrap_or("").to_string(),
                                user_ids: str_list(&req, "user_ids"),
                                remaining_member_ids: str_list(&req, "remaining_member_ids"),
                                title: opt_str(&req, "title"),
                                description: None,
                                sender_id: opt_str(&req, "sender_id"),
                                signing_key_version: None,
                            };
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
                            let params = GroupMembersChangeParams {
                                public_keys: vec![],
                                conversation_id: req["conversation_id"].as_str().unwrap_or("").to_string(),
                                new_member_ids: str_list(&req, "new_member_ids"),
                                current_member_ids: str_list(&req, "current_member_ids"),
                                current_admin_ids: str_list(&req, "current_admin_ids"),
                                current_pending_member_ids: str_list(&req, "current_pending_member_ids"),
                                sender_id: opt_str(&req, "sender_id"),
                                signing_key_version: None,
                                current_title: opt_str(&req, "current_title"),
                                current_avatar_url: None,
                                current_description: None,
                                current_ttl_msec: None,
                                current_screen_capture_blocking_enabled: None,
                            };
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
                            let params = GroupLeaveParams {
                                conversation_id: req["conversation_id"].as_str().unwrap_or("").to_string(),
                                promote_admin_id: None,
                                conversation_key_version: None,
                                sender_id: opt_str(&req, "sender_id"),
                                signing_key_version: None,
                            };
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
                            let fresh = ChatCore::new_without_config();
                            fresh.set_reject_unverified(true);
                            let mut ckm: HashMap<String, XChatConversationKey> = HashMap::new();
                            if let Some(obj) = req.get("conversation_keys").and_then(|v| v.as_object()) {
                                for (k, v) in obj {
                                    let raw = decode_b64_padded(v.as_str().ok_or("bad key")?)?;
                                    ckm.insert(k.clone(), XChatConversationKey::from_bytes(raw).map_err(|e| e.to_string())?);
                                }
                            }
                            let mut rejected = false;
                            let mut err_msg: Option<String> = None;
                            match fresh.decrypt_event(&DecryptEventParams::new(
                                req["event_b64"].as_str().unwrap_or(""),
                                ckm,
                            )) {
                                Ok(_) => {}
                                Err(SdkError::Verification(msg)) => {
                                    rejected = true;
                                    err_msg = Some(msg);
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

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() == 2 && args[1] == "live-worker" {
        run_live_worker();
        return;
    }
    if args.len() < 3 {
        eprintln!("Usage: interop_tool <write|verify> <path> [--producer <name>] [--v1] | live-worker");
        std::process::exit(2);
    }
    match args[1].as_str() {
        "write" => {
            let mut producer = "rust-core".to_string();
            let mut use_v1 = false;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--producer" if i + 1 < args.len() => {
                        producer = args[i + 1].clone();
                        i += 2;
                    }
                    "--v1" => {
                        use_v1 = true;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            write_bundle(&args[2], &producer, use_v1);
        }
        "verify" => verify_bundle(&args[2]),
        other => {
            eprintln!("Unknown subcommand: {other}");
            std::process::exit(2);
        }
    }
}
