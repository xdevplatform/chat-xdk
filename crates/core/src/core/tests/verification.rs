//! Verifying received events: `reject_unverified` and the signature-version
//! floor.

use super::*;

#[test]
fn reject_unverified_rejects_group_title_change_without_signing_keys() {
    // GroupTitleChange with no signing keys — reject_unverified=true
    // must reject it (not silently pass it through).
    let core = ChatCore::new();
    core.generate_keypairs().unwrap();
    core.set_reject_unverified(true);

    let key = XChatConversationKey::from_bytes(vec![0x42u8; 32]).unwrap();
    let gc = ThriftGCE::new(
        Some(crate::thrift::event::GroupChange::GroupTitleChange(
            GroupTitleChange::new(
                Some(encrypted_metadata(&key, "New Title")),
                Some("7".to_string()),
            ),
        )),
        None,
    );
    let event_b64 = build_test_event(ThriftDetail::GroupChangeEvent(gc));
    let keys = HashMap::from([("7".to_string(), key)]);

    let result = core.decrypt_event_with(&event_b64, &keys, &[]);
    assert!(result.is_err(), "Should reject unsigned GroupChange");

    // With reject_unverified=false it passes through with verified=false.
    core.set_reject_unverified(false);
    let event = core.decrypt_event_with(&event_b64, &keys, &[]).unwrap();
    match event {
        Event::GroupChange(gc) => {
            assert!(!gc.verified);
            assert!(
                matches!(gc.change, GroupChange::TitleChanged { ref new_title } if *new_title == text("New Title"))
            );
        }
        other => panic!("Expected Event::GroupChange, got {:?}", other),
    }
}

#[test]
fn reject_unverified_rejects_group_member_add_without_signing_keys() {
    let core = ChatCore::new();
    core.generate_keypairs().unwrap();
    core.set_reject_unverified(true);

    let gc = ThriftGCE::new(
        Some(crate::thrift::event::GroupChange::GroupMemberAdd(
            GroupMemberAddChange::new(
                Some(vec!["new-member".to_string()]),
                Some(vec!["member-1".to_string()]),
                Some(vec!["admin-1".to_string()]),
                None::<String>,
                None::<String>,
                None::<String>,
                None::<i64>,
                None::<Vec<String>>,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            ),
        )),
        None,
    );
    let event_b64 = build_test_event(ThriftDetail::GroupChangeEvent(gc));

    let result = core.decrypt_event_with(&event_b64, &Default::default(), &[]);
    assert!(result.is_err(), "Should reject unsigned GroupChange");
}

#[test]
fn reject_unverified_rejects_message_delete_without_signing_keys() {
    let core = ChatCore::new();
    core.generate_keypairs().unwrap();
    core.set_reject_unverified(true);

    let del = ThriftMDE::new(
        Some(vec!["seq-99".to_string()]),
        None::<DeleteMessageAction>,
        None,
    );
    let event_b64 = build_test_event(ThriftDetail::MessageDeleteEvent(del));

    let result = core.decrypt_event_with(&event_b64, &Default::default(), &[]);
    assert!(result.is_err(), "Should reject unsigned MessageDelete");
}

#[test]
fn reject_unverified_rejects_group_change_with_no_inner_change() {
    let core = ChatCore::new();
    core.generate_keypairs().unwrap();
    core.set_reject_unverified(true);

    let gc = ThriftGCE::new(None::<crate::thrift::event::GroupChange>, None);
    let event_b64 = build_test_event(ThriftDetail::GroupChangeEvent(gc));

    let result = core.decrypt_event_with(&event_b64, &Default::default(), &[]);
    assert!(result.is_err(), "Should reject unsigned GroupChange");
}

// Signature versions below the floor are rejected

/// Build a signed message event but overwrite the embedded
/// signature_version with `version`.
fn build_message_event_with_sig_version(core: &ChatCore, version: &str) -> (String, String) {
    let ckey = core.generate_conversation_key().unwrap();
    let payload = core
        .encrypt_message(
            &crate::EncryptMessageParams::new("conv-1", "downgrade probe")
                .with_identity("4001", "61")
                .with_conversation_key(ckey.to_bytes(), "9001"),
        )
        .unwrap();
    let mut event_b64 = wrap_signed_payload(&payload, &payload.message_id, "4001", "conv-1");

    // Re-parse and rewrite the signature_version field.
    let bytes = base64_decode(&event_b64).unwrap();
    let mut event = parse_message_event(&bytes).unwrap();
    if let Some(sig) = event.message_event_signature.as_mut() {
        sig.signature_version = Some(version.to_string());
    }
    event_b64 = base64_encode(&serialize_thrift(&event).unwrap());

    let ckey_b64 = STANDARD_NO_PAD.encode(ckey.encoded());
    (event_b64, ckey_b64)
}

#[test]
fn signature_version_below_floor_is_rejected() {
    let core = ChatCore::new(); // default reject_unverified = true
    let reg = core.generate_keypairs().unwrap();
    let (event_b64, ckey_b64) = build_message_event_with_sig_version(&core, "1");

    let ckey =
        XChatConversationKey::from_bytes(STANDARD_NO_PAD.decode(&ckey_b64).unwrap()).unwrap();
    let conv_keys = [("9001".to_string(), ckey)].into_iter().collect();
    let signing_keys = [signing_key_entry_for(&reg, "910003")];

    let result = core.decrypt_event_with(&event_b64, &conv_keys, &signing_keys);
    let err = result.expect_err("v1 signature must be rejected");
    assert!(
        err.to_string().contains("no longer accepted"),
        "unexpected error: {}",
        err
    );
}

#[test]
fn signature_version_below_floor_never_verifies_in_permissive_mode() {
    let core = ChatCore::new();
    core.set_reject_unverified(false);
    let reg = core.generate_keypairs().unwrap();
    let (event_b64, ckey_b64) = build_message_event_with_sig_version(&core, "0");

    let ckey =
        XChatConversationKey::from_bytes(STANDARD_NO_PAD.decode(&ckey_b64).unwrap()).unwrap();
    let conv_keys = [("9001".to_string(), ckey)].into_iter().collect();
    let signing_keys = [signing_key_entry_for(&reg, "910003")];

    match core.decrypt_event_with(&event_b64, &conv_keys, &signing_keys) {
        Ok(Event::Message(msg)) => {
            assert!(!msg.verified, "below-floor version must never verify")
        }
        Ok(other) => panic!("expected Message, got {:?}", other),
        Err(e) => panic!("permissive mode should pass through unverified: {}", e),
    }
}

#[test]
fn signature_version_at_floor_is_processed() {
    let author = super::test_support::Party::new("4001");
    let ckey = author.core.generate_conversation_key().unwrap();
    let event = super::test_support::message_event(
        &author,
        "m-1",
        "100",
        "9001",
        None,
        crate::signatures::MIN_SIGNATURE_VERSION,
        &ckey,
        &crate::pipeline::build_message_content("at the floor", None, None, None, None).unwrap(),
    );
    let message = super::test_support::decrypt_message(
        &ChatCore::new(),
        &event,
        &[("9001".to_string(), ckey)].into_iter().collect(),
        std::slice::from_ref(&author.entry),
    )
    .unwrap();
    assert!(message.verified);
}

// Default reject_unverified=true rejects unverifiable events

#[test]
fn reject_unverified_rejects_keychange_without_matching_signing_key() {
    // Default reject_unverified=true. A signed KeyChange with no
    // matching signing key cannot be verified and must be rejected.
    let core = ChatCore::new();
    core.generate_keypairs().unwrap();

    let kce = ThriftCKCE::new(
        Some("ckv-1".to_string()),
        None::<Vec<ConversationParticipantKey>>,
        None,
        None,
        None,
    );
    let sig_struct = crate::thrift::event::MessageEventSignature::new(
        Some("AAAA".to_string()),
        Some("61".to_string()),
        Some("7".to_string()),
        None,
        None,
        None,
    );
    let event = ThriftMessageEvent::new(
        Some("seq-1".to_string()),
        Some("msg-1".to_string()),
        Some("910003".to_string()),
        Some("conv-1".to_string()),
        None::<String>,
        None::<String>,
        Some(ThriftDetail::ConversationKeyChangeEvent(kce)),
        None::<crate::thrift::event::MessageEventRelaySource>,
        Some(sig_struct),
        None::<String>,
        None::<bool>,
        None,
    );
    let event_b64 = base64_encode(&serialize_thrift(&event).unwrap());

    // No matching signing key supplied → rejected.
    let result = core.decrypt_event_with(&event_b64, &Default::default(), &[]);
    assert!(
        result.is_err(),
        "KeyChange with no matching signing key must be rejected"
    );
}

fn build_unencrypted_message_in(conversation_id: Option<&str>, text: &str) -> String {
    build_unencrypted_message_at(conversation_id, Some("seq-1"), Some("1700000000000"), text)
}

fn build_unencrypted_message_at(
    conversation_id: Option<&str>,
    sequence_id: Option<&str>,
    created_at_msec: Option<&str>,
    text: &str,
) -> String {
    let mce = ThriftMCE::new(
        Some(build_plaintext_content(text)),
        None::<String>,
        Some(true),
        None::<i64>,
        None::<i64>,
        None::<bool>,
        None::<crate::thrift::event::EventQueuePriority>,
        None::<Vec<crate::thrift::event::AdditionalAction>>,
        None,
        None,
        None,
        None,
    );
    let event = ThriftMessageEvent::new(
        sequence_id.map(str::to_string),
        Some("msg-plain-1".to_string()),
        Some("910003".to_string()),
        conversation_id.map(str::to_string),
        None::<String>,
        created_at_msec.map(str::to_string),
        Some(ThriftDetail::MessageCreateEvent(mce)),
        None::<crate::thrift::event::MessageEventRelaySource>,
        None::<crate::thrift::event::MessageEventSignature>,
        None::<String>,
        None::<bool>,
        None,
    );
    base64_encode(&serialize_thrift(&event).expect("serialize MessageEvent"))
}

#[test]
fn reject_unverified_allows_unencrypted_message_only_when_conversation_not_known_encrypted() {
    // Fresh chat: no high-water mark, no cached key, no supplied key → returned
    // with plaintext, verified = false, conversation_key_version = None.
    let core = ChatCore::new();
    let reg = core.generate_keypairs().unwrap();
    let signing_keys = [signing_key_entry_for(&reg, "910003")];

    let plain_a = build_unencrypted_message_in(Some("100:200"), "hello plain");
    let plain_a_reversed = build_unencrypted_message_in(Some("200-100"), "hello reversed");
    let plain_b = build_unencrypted_message_in(Some("100:300"), "hello other conv");
    let plain_no_conv = build_unencrypted_message_in(None, "hello missing conv");

    match core
        .decrypt_event_with(&plain_a, &Default::default(), &[])
        .unwrap()
    {
        Event::Message(msg) => {
            assert_eq!(msg.text(), Some("hello plain"));
            assert!(msg.conversation_key_version.is_none());
            assert!(!msg.verified);
        }
        other => panic!("Expected Event::Message, got {:?}", other),
    }

    // Missing conversation_id cannot be checked against downgrade state → rejected.
    let err = core
        .decrypt_event_with(&plain_no_conv, &Default::default(), &[])
        .expect_err("unencrypted message without conversation_id must be rejected");
    assert_eq!(err.kind(), crate::error::ErrorKind::Verification);
    assert!(
        err.to_string().contains("no conversation_id"),
        "unexpected error: {err}"
    );

    // 1) Supplied conversation key rejects unencrypted message in this call.
    let ckey = core.generate_conversation_key().unwrap();
    let conv_keys = HashMap::from([("1".to_string(), ckey)]);
    let err = core
        .decrypt_event_with(&plain_a, &conv_keys, &[])
        .expect_err("supplied conversation key must reject unencrypted message");
    assert_eq!(err.kind(), crate::error::ErrorKind::Verification);
    assert!(
        err.to_string().contains("100:200") && err.to_string().contains("known to be encrypted"),
        "unexpected error: {err}"
    );

    // 2) Verified high-water mark rejects unencrypted message even with
    //    cache_keys = false and empty conversation_keys, including alternate
    //    spellings of the same 1:1 conversation id.
    let kc_a = super::decrypt_events::build_freshness_keychange(&core, "100:200", "500", false);
    let kc_event = core
        .decrypt_event_with(&kc_a, &Default::default(), &signing_keys)
        .unwrap();
    assert!(matches!(kc_event, Event::KeyChange(kc) if kc.verified));

    for ev in [&plain_a, &plain_a_reversed] {
        let err = core
            .decrypt_event_with(ev, &Default::default(), &[])
            .expect_err("high-water mark must reject unencrypted message");
        assert_eq!(err.kind(), crate::error::ErrorKind::Verification);
        assert!(
            err.to_string().contains("100:200")
                && err.to_string().contains("known to be encrypted"),
            "unexpected error: {err}"
        );
    }

    // A different conversation (100:300) is still unaffected.
    match core
        .decrypt_event_with(&plain_b, &Default::default(), &[])
        .unwrap()
    {
        Event::Message(msg) => {
            assert_eq!(msg.text(), Some("hello other conv"));
            assert!(msg.conversation_key_version.is_none());
            assert!(!msg.verified);
        }
        other => panic!("Expected Event::Message for other conv, got {:?}", other),
    }

    // 3) Cached key (without a verified high-water mark, e.g. from prepare_*
    //    with cache_keys = true) also rejects unencrypted messages for that
    //    conversation, while other conversations remain unaffected.
    let prepared_core = ChatCore::new();
    let preg = prepared_core.generate_keypairs().unwrap();
    prepared_core
        .set_identity(&crate::SetIdentityParams::new("100", "1"))
        .unwrap();
    prepared_core.set_cache_keys(true);
    let _ = prepared_core
        .prepare_conversation_key_change_with_version(
            &crate::ConversationKeyChangeParams::new(vec![
                PublicKeyInput::new("100", &preg.public_key.public_key, "1"),
                PublicKeyInput::new("200", &preg.public_key.public_key, "1"),
            ]),
            "1000",
        )
        .unwrap();

    let err = prepared_core
        .decrypt_event_with(&plain_a, &Default::default(), &[])
        .expect_err("cached prepared key must reject unencrypted message");
    assert_eq!(err.kind(), crate::error::ErrorKind::Verification);
    assert!(
        err.to_string().contains("100:200") && err.to_string().contains("known to be encrypted"),
        "unexpected error: {err}"
    );
    assert!(prepared_core
        .decrypt_event_with(&plain_b, &Default::default(), &[])
        .is_ok());

    // 4) Key-only ms-timestamp version (supplied or prepared/cached) allows
    //    pre-encryption messages strictly before that timestamp and rejects
    //    messages at or after it (or without created_at_msec).
    let ts_core = ChatCore::new();
    let ts_reg = ts_core.generate_keypairs().unwrap();
    let ts_key = ts_core.generate_conversation_key().unwrap();
    let plain_before_ts =
        build_unencrypted_message_at(Some("100:200"), Some("100"), Some("1760000001000"), "old");
    let plain_at_ts =
        build_unencrypted_message_at(Some("100:200"), Some("300"), Some("1760000003000"), "at");
    let plain_after_ts =
        build_unencrypted_message_at(Some("100:200"), Some("500"), Some("1760000005000"), "new");
    let plain_no_ts =
        build_unencrypted_message_at(Some("100:200"), Some("100"), None, "missing ts");

    let ts_keys = HashMap::from([
        ("1760000003000".to_string(), ts_key.clone()),
        ("1760000006000".to_string(), ts_key.clone()),
    ]);
    match ts_core
        .decrypt_event_with(&plain_before_ts, &ts_keys, &[])
        .unwrap()
    {
        Event::Message(msg) => {
            assert_eq!(msg.text(), Some("old"));
            assert!(msg.conversation_key_version.is_none());
            assert!(!msg.verified);
        }
        other => panic!("Expected pre-encryption Event::Message, got {:?}", other),
    }
    for rejected in [&plain_at_ts, &plain_after_ts, &plain_no_ts] {
        let err = ts_core
            .decrypt_event_with(rejected, &ts_keys, &[])
            .expect_err("at/after/missing timestamp must be rejected");
        assert_eq!(err.kind(), crate::error::ErrorKind::Verification);
        assert!(
            err.to_string().contains("known to be encrypted"),
            "unexpected error: {err}"
        );
    }

    // Prepared key with ms-timestamp version in cache uses that timestamp.
    ts_core
        .set_identity(&crate::SetIdentityParams::new("100", "1"))
        .unwrap();
    ts_core.set_cache_keys(true);
    let _ = ts_core
        .prepare_conversation_key_change_with_version(
            &crate::ConversationKeyChangeParams::new(vec![
                PublicKeyInput::new("100", &ts_reg.public_key.public_key, "1"),
                PublicKeyInput::new("200", &ts_reg.public_key.public_key, "1"),
            ]),
            "1760000003000",
        )
        .unwrap();
    assert!(ts_core
        .decrypt_event_with(&plain_before_ts, &Default::default(), &[])
        .is_ok());
    assert_eq!(
        ts_core
            .decrypt_event_with(&plain_after_ts, &Default::default(), &[])
            .unwrap_err()
            .kind(),
        crate::error::ErrorKind::Verification
    );

    // Non-timestamp supplied key version fails closed even for low timestamps.
    let low_ts_plain = build_unencrypted_message_at(Some("100:200"), Some("1"), Some("500"), "low");
    let synth_keys = HashMap::from([("1001".to_string(), ts_key)]);
    assert_eq!(
        ChatCore::new()
            .decrypt_event_with(&low_ts_plain, &synth_keys, &[])
            .unwrap_err()
            .kind(),
        crate::error::ErrorKind::Verification
    );

    // 5) reject_unverified = false remains permissive for every case.
    core.set_reject_unverified(false);
    for ev in [&plain_a, &plain_a_reversed, &plain_no_conv] {
        match core.decrypt_event_with(ev, &conv_keys, &[]).unwrap() {
            Event::Message(msg) => {
                assert!(msg.conversation_key_version.is_none());
                assert!(!msg.verified);
            }
            other => panic!(
                "Expected Event::Message in permissive mode, got {:?}",
                other
            ),
        }
    }
}

#[test]
fn reject_unverified_still_rejects_unsigned_non_message_signed_events() {
    // Nothing outside unencrypted messages loosens: unsigned read receipts,
    // marked-unread, deletes, group changes, and settings changes still fail.
    let core = ChatCore::new();
    core.generate_keypairs().unwrap();

    let cases: [(&str, ThriftDetail); 6] = [
        (
            "ReadReceipt",
            ThriftDetail::MarkConversationReadEvent(ThriftMCRE::new(
                Some("seq-1".to_string()),
                Some(1700000000000),
                None,
            )),
        ),
        (
            "MarkedUnread",
            ThriftDetail::MarkConversationUnreadEvent(ThriftMCUE::new(Some("seq-1".to_string()))),
        ),
        (
            "MessageDelete",
            ThriftDetail::MessageDeleteEvent(ThriftMDE::new(
                Some(vec!["seq-1".to_string()]),
                Some(DeleteMessageAction::DELETE_FOR_ALL),
                None,
            )),
        ),
        (
            "ConversationDelete",
            ThriftDetail::ConversationDeleteEvent(ThriftConvDel::new(
                Some("conv-1".to_string()),
                None::<ClearConversationOptions>,
            )),
        ),
        (
            "GroupChange",
            ThriftDetail::GroupChangeEvent(ThriftGCE::new(
                Some(crate::thrift::event::GroupChange::GroupMemberRemove(
                    GroupMemberRemoveChange::new(Some(vec!["u2".to_string()]), None),
                )),
                None,
            )),
        ),
        (
            "SettingsChange",
            ThriftDetail::ConversationMetadataChangeEvent(ThriftCMCE::new(Some(
                ConversationMetadataChange::MuteConversation(MuteConversation::new(Some(vec![
                    "conv-1".to_string(),
                ]))),
            ))),
        ),
    ];

    for (label, detail) in cases {
        let event_b64 = build_test_event(detail);
        let Err(err) = core.decrypt_event_with(&event_b64, &Default::default(), &[]) else {
            panic!("unsigned {label} must be rejected by default");
        };
        assert_eq!(err.kind(), crate::error::ErrorKind::Verification, "{label}");
        assert!(
            err.to_string().contains("carries no signature"),
            "{label}: unexpected error: {err}"
        );
    }
}
