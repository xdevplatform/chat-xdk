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
    ConversationKeyChangeParams, ConversationMuteParams, DecryptEventParams, DecryptEventsParams,
    DecryptFileParams, DecryptFileWithKeyParams, EncryptEditParams, EncryptFileParams,
    EncryptFileWithKeyParams, EncryptForwardParams, EncryptMessageParams, EncryptReactionParams,
    EncryptReplyParams, Event, GroupCreateParams, ImportKeysParams, MarkConversationReadParams,
    MessageDeleteParams, MessageTtlChangeParams, QuickReply, QuickReplyOption,
    QuickReplyOptionsRequest, QuickReplyRequest, ScreenCaptureChange, ScreenCaptureParams,
    SetIdentityParams,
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

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("Usage: interop_tool <write|verify> <path> [--producer <name>] [--v1]");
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
