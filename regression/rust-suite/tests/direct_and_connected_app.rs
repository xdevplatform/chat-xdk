//! End-to-end functional coverage across direct mode AND connected-app mode:
//! CKCE (start 1:1, rotation, recovery, third_party_integration_keys, groups),
//! all sends (text/entities/CTAs, media, reply, reactions, edit, forward, quick replies),
//! all 1:1 actions, groups, history/webhook decryption, and direct/connected-app symmetry.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chat_xdk_core::{
    AttachmentDescriptor, CallToAction, ConversationArchiveParams, ConversationDeleteParams,
    ConversationKeyChangeParams, ConversationKeyRecord, ConversationMuteParams, DecryptEventParams,
    DecryptEventsParams, DecryptFileParams, EncryptEditParams, EncryptFileParams,
    EncryptForwardParams, EncryptMessageParams, EncryptReactionParams, EncryptReplyParams,
    EntityDescriptor, Event, FileDecryptorParams, FileEncryptorParams, GroupAdminsAddParams,
    GroupAdminsRemoveParams, GroupAvatarChangeParams, GroupCreateParams,
    GroupDescriptionChangeParams, GroupInviteDisableParams, GroupInviteEnableParams,
    GroupJoinRejectParams, GroupJoinRequestParams, GroupLeaveParams, GroupTitleChangeParams,
    MarkConversationReadParams, MessageContent, MessageDeleteParams, MessageTtlChangeParams,
    MessageTtlRemoveParams, QuickReply, QuickReplyOption, QuickReplyOptionsRequest,
    QuickReplyOptionsResponse, QuickReplyRequest, QuickReplyResponse, RecoverSendParams,
    ScreenCaptureChange, ScreenCaptureParams, SendProblem, SendRecoveryAction, SettingsChange,
};
use chat_xdk_regression_suite::{
    deliver_action_event, deliver_send_event, enable_v0_send, enable_v1_send,
    register_public_keys, DeterministicActor,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const CLIENT_APP_ID: &str = "900001";

fn setup_cast() -> (
    DeterministicActor,
    DeterministicActor,
    DeterministicActor,
    DeterministicActor,
) {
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
    let charlie = DeterministicActor::from_scalars(
        "3333",
        "1",
        "0000000000000000000000000000000000000000000000000000000000000005",
        "0000000000000000000000000000000000000000000000000000000000000006",
    );
    let app_owner = DeterministicActor::from_scalars(
        "9999",
        "1",
        "0000000000000000000000000000000000000000000000000000000000000007",
        "0000000000000000000000000000000000000000000000000000000000000008",
    );
    (alice, bob, charlie, app_owner)
}

#[test]
fn full_1on1_matrix_direct_and_connected_app_v0_and_v1() {
    for use_v1 in [false, true] {
        let (alice, bob, _, app_owner) = setup_cast();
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

        // Alice authorizes the connected app; Bob is the remote 1:1 peer.
        let roster = vec![
            (&alice, vec![app_entry.clone()]),
            (&bob, vec![]),
            (&app_owner, vec![]),
        ];
        register_public_keys(&alice.chat, &roster);
        register_public_keys(&bob.chat, &roster);
        register_public_keys(&app_chat, &roster);

        // 1. Direct mode: Bob starts 1:1 conversation (CKCE includes third_party_integration_keys for Alice's app).
        let ck_start = bob
            .chat
            .prepare_conversation_key_change_with_version(
                &ConversationKeyChangeParams::new(vec![
                    bob.public_key_input(vec![]),
                    alice.public_key_input(vec![app_entry.clone()]),
                ]),
                "1001",
            )
            .unwrap();
        assert_eq!(ck_start.conversation_id, "1111:2222");
        assert_eq!(ck_start.rest_conversation_id, "1111-2222");
        assert!(
            ck_start
                .request_body
                .get("connected_app_conversation_keys")
                .and_then(|v| v.as_array())
                .map(|a| a.len() == 1)
                .unwrap_or(false),
            "1:1 CKCE must wrap conversation key for connected app"
        );
        assert!(
            ck_start.request_body.get("conversation_key").is_none(),
            "request_body must never contain plaintext conversation_key"
        );
        let ck_start_ev =
            deliver_action_event(&ck_start.action_signatures[0], &bob.user_id, "1111:2222", "100");

        // Both Alice (direct) AND the connected app (via third_party_integration_keys) unwrap the key.
        let alice_init = alice
            .chat
            .decrypt_events(&DecryptEventsParams::new(vec![ck_start_ev.clone()]));
        assert!(alice_init.errors.is_empty());
        assert!(alice_init.conversation_keys.keys.contains_key("1001"));

        let app_init = app_chat.decrypt_events(&DecryptEventsParams::new(vec![ck_start_ev.clone()]));
        assert!(app_init.errors.is_empty(), "connected-app CKCE errors: {:?}", app_init.errors);
        assert!(app_init.conversation_keys.keys.contains_key("1001"));
        assert_eq!(
            alice_init.conversation_keys.keys["1001"].encoded(),
            app_init.conversation_keys.keys["1001"].encoded(),
            "app owner must unwrap the exact same conversation key as the user"
        );

        // 2. Connected-app mode rotates the 1:1 conversation key on behalf of Alice.
        let ck_rot_app = app_chat
            .prepare_conversation_key_change_with_version(
                &ConversationKeyChangeParams::new(vec![
                    alice.public_key_input(vec![app_entry.clone()]),
                    bob.public_key_input(vec![]),
                ])
                .with_conversation_id("1111-2222"),
                "1002",
            )
            .unwrap();
        let app_ck_sig = &ck_rot_app.action_signatures[0].message_event_signature;
        assert!(app_ck_sig.signature.is_empty());
        assert!(app_ck_sig.third_party_app_signature.is_some());
        let ck_rot_ev = deliver_action_event(
            &ck_rot_app.action_signatures[0],
            &alice.user_id,
            "1111:2222",
            "101",
        );
        let bob_rot = bob
            .chat
            .decrypt_events(&DecryptEventsParams::new(vec![ck_rot_ev.clone()]));
        assert!(bob_rot.errors.is_empty(), "bob rot errors: {:?}", bob_rot.errors);
        assert!(bob_rot.conversation_keys.keys.contains_key("1002"));
        let alice_rot = alice
            .chat
            .decrypt_events(&DecryptEventsParams::new(vec![ck_rot_ev.clone()]));
        assert!(alice_rot.errors.is_empty());
        assert!(alice_rot.conversation_keys.keys.contains_key("1002"));

        // 3. All sends: run the exact same suite for direct (Alice) and connected-app (app acting for Alice).
        for (mode_label, sender_chat, seq_base) in [
            ("direct", &alice.chat, 200u64),
            ("connected_app", &app_chat, 300u64),
        ] {
            // 3a. Text + UTF-16 entity + CTA + QuickReply request.
            let text = "👋 Hello @bob #xchat";
            let mention_start = chat_xdk_core::utils::utf8_byte_offset_to_utf16(
                text,
                text.find("@bob").unwrap(),
            )
            .unwrap();
            let mention_end = mention_start + 4;
            let qr_req = QuickReply::Request {
                request: QuickReplyRequest::Options {
                    options: QuickReplyOptionsRequest::new()
                        .with_id("qr-1")
                        .with_options(vec![
                            QuickReplyOption::new().with_id("opt-a").with_label("Yes"),
                            QuickReplyOption::new().with_id("opt-b").with_label("No"),
                        ]),
                },
            };
            let text_payload = sender_chat
                .encrypt_message(
                    &EncryptMessageParams::new("1111:2222", text)
                        .with_entities(vec![EntityDescriptor::new(mention_start, mention_end, "mention")])
                        .with_ctas(vec![CallToAction::new("Open", "https://x.com")])
                        .with_quick_reply(qr_req),
                )
                .unwrap();
            let text_ev = deliver_send_event(&text_payload.event_b64, &format!("{seq_base}"));

            // 3b. Media message + whole-file & incremental secretstream encrypt/decrypt.
            let media_bytes: Vec<u8> = (0..3000).map(|i| ((i * 29 + 7) & 0xff) as u8).collect();
            let media_sha = STANDARD.encode(Sha256::digest(&media_bytes));
            let enc_size =
                chat_xdk_core::utils::encrypted_file_size(media_bytes.len() as u64).unwrap() as i64;
            let mhk = format!("mhk-{mode_label}-{use_v1}");
            let media_payload = sender_chat
                .encrypt_message(
                    &EncryptMessageParams::new("1111:2222", "See photo").with_attachments(vec![
                        AttachmentDescriptor::Media {
                            media_hash_key: mhk.clone(),
                            width: 320,
                            height: 240,
                            filesize_bytes: enc_size,
                            filename: "photo.bin".to_string(),
                            media_type: Some(5),
                            duration_millis: None,
                            plaintext_sha256: Some(media_sha),
                        },
                    ]),
                )
                .unwrap();
            let media_ev = deliver_send_event(&media_payload.event_b64, &format!("{}", seq_base + 1));
            let enc_file = sender_chat
                .encrypt_file(&EncryptFileParams::new(
                    media_bytes.clone(),
                    media_payload.event_b64.clone(),
                    &mhk,
                ))
                .unwrap();
            let mut inc_enc = sender_chat
                .file_encryptor(&FileEncryptorParams::new(media_payload.event_b64.clone(), &mhk))
                .unwrap();
            let mut inc_ct = inc_enc.push(&media_bytes[..1000]).unwrap();
            inc_ct.extend_from_slice(&inc_enc.push(&media_bytes[1000..]).unwrap());
            inc_ct.extend_from_slice(&inc_enc.finish().unwrap());
            assert_eq!(inc_ct.len(), enc_file.len());

            // 3c. Reply (with embedded preview & QuickReply response).
            let qr_resp = QuickReply::Response {
                response: QuickReplyResponse::Options {
                    options: QuickReplyOptionsResponse::new()
                        .with_request_id("qr-1")
                        .with_selected_option_id("opt-a"),
                },
            };
            let reply_payload = sender_chat
                .encrypt_reply(
                    &EncryptReplyParams::new("1111:2222", "Replying!", &text_ev)
                        .with_quick_reply(qr_resp),
                )
                .unwrap();
            let reply_ev = deliver_send_event(&reply_payload.event_b64, &format!("{}", seq_base + 2));

            // 3d. Reaction add & remove.
            let react_add = sender_chat
                .encrypt_add_reaction(&EncryptReactionParams::new(&text_ev, "🔥"))
                .unwrap();
            let react_add_ev = deliver_send_event(&react_add.event_b64, &format!("{}", seq_base + 3));
            let react_rm = sender_chat
                .encrypt_remove_reaction(&EncryptReactionParams::new(&text_ev, "🔥"))
                .unwrap();
            let react_rm_ev = deliver_send_event(&react_rm.event_b64, &format!("{}", seq_base + 4));

            // 3e. Edit.
            let edit_payload = sender_chat
                .encrypt_edit(&EncryptEditParams::new(&text_ev, "Edited text"))
                .unwrap();
            let edit_ev = deliver_send_event(&edit_payload.event_b64, &format!("{}", seq_base + 5));

            // 3f. Forward.
            let fwd_payload = sender_chat
                .encrypt_forward(&EncryptForwardParams::new("1111:2222", "Forwarded note"))
                .unwrap();
            let fwd_ev = deliver_send_event(&fwd_payload.event_b64, &format!("{}", seq_base + 6));

            // 3g. Mark conversation read.
            let read_act = sender_chat
                .prepare_mark_conversation_read(
                    &MarkConversationReadParams::new("1111-2222", format!("{seq_base}"))
                        .with_seen_at_msec(1700000001234),
                )
                .unwrap();
            if mode_label == "connected_app" {
                assert!(read_act.action_signatures[0].message_event_signature.signature.is_empty());
                assert!(read_act.action_signatures[0]
                    .message_event_signature
                    .third_party_app_signature
                    .is_some());
            } else {
                assert!(!read_act.action_signatures[0].message_event_signature.signature.is_empty());
                assert!(read_act.action_signatures[0]
                    .message_event_signature
                    .third_party_app_signature
                    .is_none());
            }
            let read_ev = deliver_action_event(
                &read_act.action_signatures[0],
                &alice.user_id,
                "1111:2222",
                &format!("{}", seq_base + 7),
            );

            // Bob decrypts and verifies EVERY event in one batch.
            let batch = vec![
                text_ev.clone(),
                media_ev.clone(),
                reply_ev,
                react_add_ev,
                react_rm_ev,
                edit_ev,
                fwd_ev,
                read_ev,
            ];
            let dec = bob.chat.decrypt_events(&DecryptEventsParams::new(batch));
            assert!(
                dec.errors.is_empty(),
                "mode={mode_label} v1={use_v1} decrypt_events errors: {:?}",
                dec.errors
            );
            assert_eq!(dec.events.len(), 8);

            match &dec.events[0].event {
                Event::Message(m) => {
                    assert!(m.verified);
                    assert_eq!(m.meta.sender_id.as_deref(), Some(alice.user_id.as_str()));
                    assert_eq!(m.text(), Some(text));
                    match &m.content {
                        MessageContent::Text { ctas, quick_reply, entities, .. } => {
                            assert_eq!(ctas.as_ref().map(Vec::len), Some(1));
                            let ents = entities.as_ref().expect("entities");
                            assert_eq!(ents.len(), 1);
                            assert_eq!(ents[0].start_index, Some(mention_start));
                            assert_eq!(ents[0].end_index, Some(mention_end));
                            assert!(quick_reply.is_some());
                        }
                        other => panic!("expected Text content, got {other:?}"),
                    }
                }
                other => panic!("expected Message, got {other:?}"),
            }

            let dec_whole = bob
                .chat
                .decrypt_file(&DecryptFileParams::new(
                    enc_file,
                    media_ev.clone(),
                    bob_rot.conversation_keys.keys.clone(),
                    &mhk,
                ))
                .unwrap();
            assert_eq!(dec_whole, media_bytes);

            let mut inc_dec = bob
                .chat
                .file_decryptor(&FileDecryptorParams::new(
                    media_ev,
                    bob_rot.conversation_keys.keys.clone(),
                    &mhk,
                ))
                .unwrap();
            let mut inc_pt = inc_dec.push(&inc_ct[..500]).unwrap();
            inc_pt.extend_from_slice(&inc_dec.push(&inc_ct[500..]).unwrap());
            inc_pt.extend_from_slice(&inc_dec.finish().unwrap());
            assert_eq!(inc_pt, media_bytes);

            match &dec.events[2].event {
                Event::Message(m) => {
                    assert!(m.verified);
                    assert_eq!(
                        m.reply_preview_validation,
                        Some(chat_xdk_core::ReplyPreviewValidation::Valid)
                    );
                }
                other => panic!("expected reply Message, got {other:?}"),
            }

            match &dec.events[7].event {
                Event::ReadReceipt(r) => {
                    assert!(r.verified);
                    assert_eq!(r.seen_until_sequence_id.as_deref(), Some(format!("{seq_base}").as_str()));
                }
                other => panic!("expected ReadReceipt, got {other:?}"),
            }

            // Single-event webhook path (`decrypt_event`).
            let single = bob
                .chat
                .decrypt_event(&DecryptEventParams::new(
                    text_ev,
                    bob_rot.conversation_keys.keys.clone(),
                ))
                .unwrap();
            assert!(matches!(single, Event::Message(_)));
        }

        // 4. All remaining 1:1 actions in direct mode.
        let direct_actions = vec![
            (
                "delete_self",
                alice.chat.prepare_message_delete(&MessageDeleteParams::new(
                    "1111:2222",
                    vec!["200".into()],
                    false,
                )),
                "1111:2222",
            ),
            (
                "delete_all",
                alice.chat.prepare_message_delete(&MessageDeleteParams::new(
                    "1111:2222",
                    vec!["201".into()],
                    true,
                )),
                "1111:2222",
            ),
            (
                "archive",
                alice.chat.prepare_conversation_archive(&ConversationArchiveParams::new("1111:2222", true)),
                "1111:2222",
            ),
            (
                "unarchive",
                alice.chat.prepare_conversation_archive(&ConversationArchiveParams::new("1111:2222", false)),
                "1111:2222",
            ),
            (
                "ttl_change",
                alice.chat.prepare_message_ttl_change(&MessageTtlChangeParams::new("1111:2222", 60000)),
                "1111:2222",
            ),
            (
                "ttl_remove",
                alice.chat.prepare_message_ttl_remove(&MessageTtlRemoveParams::new("1111:2222")),
                "1111:2222",
            ),
            (
                "screen_capture_block_on",
                alice.chat.prepare_screen_capture(&ScreenCaptureParams::new(
                    "1111:2222",
                    ScreenCaptureChange::BlockingEnabled,
                )),
                "1111:2222",
            ),
            (
                "screen_capture_detect_on",
                alice.chat.prepare_screen_capture(&ScreenCaptureParams::new(
                    "1111:2222",
                    ScreenCaptureChange::DetectionEnabled,
                )),
                "1111:2222",
            ),
            (
                "delete_conversation",
                alice
                    .chat
                    .prepare_conversation_delete(&ConversationDeleteParams::new("1111:2222")),
                "1111:2222",
            ),
            (
                "mute",
                alice.chat.prepare_conversation_mute(&ConversationMuteParams::new("1111:2222", true)),
                "1111:1111",
            ),
            (
                "unmute",
                alice.chat.prepare_conversation_mute(&ConversationMuteParams::new("1111:2222", false)),
                "1111:1111",
            ),
        ];

        for (idx, (label, res, conv_id)) in direct_actions.into_iter().enumerate() {
            let act = res.unwrap_or_else(|e| panic!("direct {label} failed: {e}"));
            let ev_b64 = deliver_action_event(
                &act.action_signatures[0],
                &alice.user_id,
                conv_id,
                &format!("{}", 400 + idx),
            );
            let dec = bob
                .chat
                .decrypt_event(&DecryptEventParams::new(ev_b64, HashMap::new()))
                .unwrap_or_else(|e| panic!("bob decrypt direct {label} failed: {e}"));
            if label == "archive" {
                assert!(matches!(
                    dec,
                    Event::SettingsChange(ref s) if matches!(s.change, SettingsChange::Archived)
                ));
            }
            if label == "delete_conversation" {
                assert!(matches!(dec, Event::ConversationDeleted(_)));
            }
        }

        // Strict connected-app symmetry: EVERY 1:1 action MUST succeed identically in connected-app mode,
        // omit outer signature fields, populate third_party_app_signature, and verify cleanly on Bob as Alice.
        let app_1on1_results = vec![
            (
                "delete_self",
                app_chat.prepare_message_delete(&MessageDeleteParams::new(
                    "1111:2222",
                    vec!["200".into()],
                    false,
                )),
                "1111:2222",
            ),
            (
                "delete_all",
                app_chat.prepare_message_delete(&MessageDeleteParams::new(
                    "1111:2222",
                    vec!["201".into()],
                    true,
                )),
                "1111:2222",
            ),
            (
                "archive",
                app_chat.prepare_conversation_archive(&ConversationArchiveParams::new("1111:2222", true)),
                "1111:2222",
            ),
            (
                "unarchive",
                app_chat.prepare_conversation_archive(&ConversationArchiveParams::new("1111:2222", false)),
                "1111:2222",
            ),
            (
                "delete_conversation",
                app_chat.prepare_conversation_delete(&ConversationDeleteParams::new("1111:2222")),
                "1111:2222",
            ),
            (
                "ttl_change",
                app_chat.prepare_message_ttl_change(&MessageTtlChangeParams::new("1111:2222", 60000)),
                "1111:2222",
            ),
            (
                "ttl_remove",
                app_chat.prepare_message_ttl_remove(&MessageTtlRemoveParams::new("1111:2222")),
                "1111:2222",
            ),
            (
                "screen_capture_block_on",
                app_chat.prepare_screen_capture(&ScreenCaptureParams::new(
                    "1111:2222",
                    ScreenCaptureChange::BlockingEnabled,
                )),
                "1111:2222",
            ),
            (
                "screen_capture_detect_on",
                app_chat.prepare_screen_capture(&ScreenCaptureParams::new(
                    "1111:2222",
                    ScreenCaptureChange::DetectionEnabled,
                )),
                "1111:2222",
            ),
            (
                "mute",
                app_chat.prepare_conversation_mute(&ConversationMuteParams::new("1111:2222", true)),
                "1111:1111",
            ),
            (
                "unmute",
                app_chat.prepare_conversation_mute(&ConversationMuteParams::new("1111:2222", false)),
                "1111:1111",
            ),
        ];
        for (idx, (label, res, conv_id)) in app_1on1_results.into_iter().enumerate() {
            let act = res.unwrap_or_else(|e| panic!("connected-app 1:1 {label} must succeed: {e}"));
            let sig = &act.action_signatures[0].message_event_signature;
            assert!(sig.signature.is_empty(), "connected-app {label} must omit outer sig");
            assert!(
                sig.third_party_app_signature.is_some(),
                "connected-app {label} must carry third_party_app_signature"
            );
            let ev_b64 = deliver_action_event(
                &act.action_signatures[0],
                &alice.user_id,
                conv_id,
                &format!("{}", 450 + idx),
            );
            bob.chat
                .decrypt_event(&DecryptEventParams::new(ev_b64, HashMap::new()))
                .unwrap_or_else(|e| panic!("bob verify connected-app {label} failed: {e}"));
        }
    }
}

#[test]
fn recover_send_out_of_date_and_recipient_key_changed_direct_and_connected_app() {
    let (alice, bob, _, app_owner) = setup_cast();
    let app_entry = app_owner.connected_app_entry(CLIENT_APP_ID);
    let app_chat = app_owner.new_connected_app_chat(CLIENT_APP_ID);

    let bob_v2 = DeterministicActor::from_scalars(
        "2222",
        "2",
        "0000000000000000000000000000000000000000000000000000000000000033",
        "0000000000000000000000000000000000000000000000000000000000000044",
    );

    let initial_roster = vec![(&alice, vec![app_entry.clone()]), (&bob, vec![]), (&app_owner, vec![])];
    register_public_keys(&alice.chat, &initial_roster);
    register_public_keys(&bob.chat, &initial_roster);
    register_public_keys(&app_chat, &initial_roster);

    let ck1 = alice
        .chat
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![
                alice.public_key_input(vec![app_entry.clone()]),
                bob.public_key_input(vec![]),
            ]),
            "1001",
        )
        .unwrap();
    let ck1_ev = deliver_action_event(&ck1.action_signatures[0], "1111", "1111:2222", "10");
    bob.chat.decrypt_events(&DecryptEventsParams::new(vec![ck1_ev.clone()]));
    app_chat.decrypt_events(&DecryptEventsParams::new(vec![ck1_ev]));

    // Case 1: ConversationKeyOutOfDate.
    let ck2 = bob
        .chat
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![
                bob.public_key_input(vec![]),
                alice.public_key_input(vec![app_entry.clone()]),
            ]),
            "1002",
        )
        .unwrap();
    let ck2_ev = deliver_action_event(&ck2.action_signatures[0], "2222", "1111:2222", "11");
    let ck2_ev_clone = ck2_ev.clone();
    alice.chat.set_resolve_conversation_keys(Some(Arc::new(move |conv_id, _versions| {
        assert_eq!(conv_id, "1111-2222", "hook must receive REST hyphenated conversation id");
        vec![ConversationKeyRecord::new("1002", conv_id, ck2_ev_clone.clone())]
    })));

    let rec = alice
        .chat
        .recover_send(&RecoverSendParams::new(
            "1111:2222",
            SendProblem::ConversationKeyOutOfDate,
        ))
        .unwrap();
    assert_eq!(rec.action, SendRecoveryAction::Reencrypt);
    assert_eq!(rec.conversation_key_version, "1002");

    // Case 2: RecipientKeyChanged — direct AND connected-app recovery.
    let updated_pk_map = Arc::new(Mutex::new({
        let mut m = HashMap::new();
        m.insert(alice.user_id.clone(), vec![alice.public_key_record(vec![app_entry.clone()])]);
        m.insert(bob_v2.user_id.clone(), vec![bob_v2.public_key_record(vec![])]);
        m
    }));

    let m1 = Arc::clone(&updated_pk_map);
    alice.chat.set_resolve_public_keys(Some(Arc::new(move |ids| {
        let guard = m1.lock().unwrap();
        ids.iter()
            .filter_map(|id| guard.get(id).map(|v| (id.clone(), v.clone())))
            .collect()
    })));
    let rec_direct = alice
        .chat
        .recover_send_with_version(
            &RecoverSendParams::new("1111:2222", SendProblem::RecipientKeyChanged),
            "1003",
        )
        .unwrap();
    assert_eq!(rec_direct.action, SendRecoveryAction::RotateKey);
    assert!(rec_direct.key_change.is_some());

    let m2 = Arc::clone(&updated_pk_map);
    app_chat.set_resolve_public_keys(Some(Arc::new(move |ids| {
        let guard = m2.lock().unwrap();
        ids.iter()
            .filter_map(|id| guard.get(id).map(|v| (id.clone(), v.clone())))
            .collect()
    })));
    let rec_app = app_chat
        .recover_send_with_version(
            &RecoverSendParams::new("1111:2222", SendProblem::RecipientKeyChanged),
            "1004",
        )
        .unwrap();
    assert_eq!(rec_app.action, SendRecoveryAction::RotateKey);
    let kc = rec_app.key_change.expect("rotated key change");
    assert!(kc.action_signatures[0]
        .message_event_signature
        .third_party_app_signature
        .is_some());
    register_public_keys(&bob_v2.chat, &[(&alice, vec![app_entry]), (&bob_v2, vec![])]);
    let rot_ev = deliver_action_event(&kc.action_signatures[0], "1111", "1111:2222", "12");
    let dec_v2 = bob_v2.chat.decrypt_events(&DecryptEventsParams::new(vec![rot_ev]));
    assert!(dec_v2.errors.is_empty(), "bob_v2 errors: {:?}", dec_v2.errors);
    assert!(dec_v2.conversation_keys.keys.contains_key("1004"));
}

#[test]
fn full_group_lifecycle_and_actions() {
    let (alice, bob, charlie, _) = setup_cast();
    let roster = vec![(&alice, vec![]), (&bob, vec![]), (&charlie, vec![])];
    register_public_keys(&alice.chat, &roster);
    register_public_keys(&bob.chat, &roster);
    register_public_keys(&charlie.chat, &roster);

    let g = "g90001";
    let created = alice
        .chat
        .prepare_group_create_with_version(
            &GroupCreateParams::new(
                vec![
                    alice.public_key_input(vec![]),
                    bob.public_key_input(vec![]),
                    charlie.public_key_input(vec![]),
                ],
                g,
                vec![alice.user_id.clone(), bob.user_id.clone(), charlie.user_id.clone()],
                vec![alice.user_id.clone()],
            )
            .with_title("Team Chat"),
            "7001",
        )
        .unwrap();
    let mut seq = 7000u64;
    let mut events: Vec<String> = created
        .action_signatures
        .iter()
        .map(|a| {
            seq += 1;
            deliver_action_event(a, "1111", g, &seq.to_string())
        })
        .collect();

    let title = alice
        .chat
        .prepare_group_title_change(&GroupTitleChangeParams::new(g, "Renamed Chat"))
        .unwrap();
    let desc = alice
        .chat
        .prepare_group_description_change(&GroupDescriptionChangeParams::new(g, "Regression group"))
        .unwrap();
    let avatar = alice
        .chat
        .prepare_group_avatar_change(&GroupAvatarChangeParams::new(
            g,
            "https://ton.x.com/xchat_media/g90001/avatar",
            "7001",
        ))
        .unwrap();
    let admin_add = alice
        .chat
        .prepare_group_admins_add(&GroupAdminsAddParams::new(g, vec!["2222".into()]))
        .unwrap();
    let admin_rm = alice
        .chat
        .prepare_group_admins_remove(&GroupAdminsRemoveParams::new(g, vec!["2222".into()]))
        .unwrap();
    let inv_en = alice
        .chat
        .prepare_group_invite_enable(&GroupInviteEnableParams::new(g, "https://x.com/i/invite/abc"))
        .unwrap();
    let inv_dis = alice
        .chat
        .prepare_group_invite_disable(&GroupInviteDisableParams::new(g))
        .unwrap();
    let join_req = bob
        .chat
        .prepare_group_join_request(&GroupJoinRequestParams::new(g).with_token("abc1234567"))
        .unwrap();
    assert_eq!(
        join_req.request_body.get("token").and_then(|v| v.as_str()),
        Some("abc1234567")
    );
    let join_rej = alice
        .chat
        .prepare_group_join_reject(&GroupJoinRejectParams::new(g, vec!["3333".into()]))
        .unwrap();
    let leave = charlie
        .chat
        .prepare_group_leave(&GroupLeaveParams::new(g))
        .unwrap();

    for (sender, sigs) in [
        ("1111", &title.action_signatures),
        ("1111", &desc.action_signatures),
        ("1111", &avatar.action_signatures),
        ("1111", &admin_add.action_signatures),
        ("1111", &admin_rm.action_signatures),
        ("1111", &inv_en.action_signatures),
        ("1111", &inv_dis.action_signatures),
        ("2222", &join_req.action_signatures),
        ("1111", &join_rej.action_signatures),
        ("3333", &leave.action_signatures),
    ] {
        for a in sigs {
            seq += 1;
            events.push(deliver_action_event(a, sender, g, &seq.to_string()));
        }
    }

    let gmsg = alice
        .chat
        .encrypt_message(&EncryptMessageParams::new(g, "Hello group!"))
        .unwrap();
    seq += 1;
    events.push(deliver_send_event(&gmsg.event_b64, &seq.to_string()));

    let dec = bob.chat.decrypt_events(&DecryptEventsParams::new(events));
    assert!(dec.errors.is_empty(), "group lifecycle errors: {:?}", dec.errors);
    assert!(dec.events.len() >= 12);

    // Connected-app group sends & group actions symmetry (signing on behalf of Alice in group g).
    let (_, _, _, app_owner) = setup_cast();
    let app_entry = app_owner.connected_app_entry(CLIENT_APP_ID);
    let app_chat = app_owner.new_connected_app_chat(CLIENT_APP_ID);
    let app_roster = vec![
        (&alice, vec![app_entry.clone()]),
        (&bob, vec![]),
        (&charlie, vec![]),
        (&app_owner, vec![]),
    ];
    register_public_keys(&bob.chat, &app_roster);
    register_public_keys(&app_chat, &app_roster);
    let ckey_raw = created.conversation_key.as_ref().unwrap().encoded().to_vec();

    let app_gmsg = app_chat
        .encrypt_message(
            &EncryptMessageParams::new(g, "Connected-app group hello")
                .with_sender_id("1111")
                .with_conversation_key(ckey_raw.clone(), "7001"),
        )
        .unwrap();
    let app_gmsg_ev = deliver_send_event(&app_gmsg.event_b64, "7900");
    let app_garch = app_chat
        .prepare_conversation_archive(
            &ConversationArchiveParams::new(g, true).with_sender_id("1111"),
        )
        .unwrap();
    assert!(app_garch.action_signatures[0]
        .message_event_signature
        .third_party_app_signature
        .is_some());
    let app_garch_ev = deliver_action_event(&app_garch.action_signatures[0], "1111", g, "7901");
    let dec_app_g = bob
        .chat
        .decrypt_events(&DecryptEventsParams::new(vec![app_gmsg_ev, app_garch_ev]));
    assert!(
        dec_app_g.errors.is_empty(),
        "Bob failed verifying connected-app group events: {:?}",
        dec_app_g.errors
    );
    assert_eq!(dec_app_g.events.len(), 2);
}
