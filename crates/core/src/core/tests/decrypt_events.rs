//! `decrypt_events`: batches, and the conversation keys it adopts from
//! verified key changes (signing-key bindings, signatures, freshness).

use super::*;

#[test]
fn decrypt_events_mixed_event_types() {
    let core = ChatCore::new();
    core.set_reject_unverified(false);
    core.generate_keypairs().unwrap();

    let typing = ThriftMTE::new(None::<String>, None, None, None, None);
    let typing_b64 = build_test_event(ThriftDetail::MessageTypingEvent(typing));

    let failure = ThriftMFE::new(
        Some(ThriftFailureType::INTERNAL_ERROR),
        None::<ThriftRateLimitTier>,
    );
    let failure_b64 = build_test_event(ThriftDetail::MessageFailureEvent(failure));

    let member_del = ThriftMADE::new(Some("user-99".to_string()), None);
    let member_del_b64 = build_test_event(ThriftDetail::MemberAccountDeleteEvent(member_del));

    let events: Vec<&str> = vec![&typing_b64, &failure_b64, &member_del_b64];
    let result = core.decrypt_events_with(&events, &[]);

    assert_eq!(result.events.len(), 3);
    assert!(result.errors.is_empty());

    assert!(matches!(result.events[0].event, Event::Typing(_)));
    assert!(matches!(result.events[1].event, Event::Failure(_)));
    assert!(matches!(result.events[2].event, Event::MemberDeleted(_)));
}

#[test]
fn decrypt_events_with_errors_for_invalid_b64() {
    let core = ChatCore::new();
    core.set_reject_unverified(false);

    let typing = ThriftMTE::new(None::<String>, None, None, None, None);
    let typing_b64 = build_test_event(ThriftDetail::MessageTypingEvent(typing));

    let events: Vec<&str> = vec![&typing_b64, "!!!invalid-base64!!!"];
    let result = core.decrypt_events_with(&events, &[]);

    assert_eq!(result.events.len(), 1);
    assert!(result.errors.contains_key(&1));
}

#[test]
fn decrypt_events_preserves_original_b64() {
    let core = ChatCore::new();
    core.set_reject_unverified(false);

    let typing = ThriftMTE::new(None::<String>, None, None, None, None);
    let typing_b64 = build_test_event(ThriftDetail::MessageTypingEvent(typing));

    let events: Vec<&str> = vec![&typing_b64];
    let result = core.decrypt_events_with(&events, &[]);

    assert_eq!(result.events.len(), 1);
    assert_eq!(
        result.events[0].original_b64.as_deref(),
        Some(typing_b64.as_str()),
    );
}

// decrypt_events drops signing keys whose identity binding is invalid

#[test]
fn decrypt_events_drops_key_with_invalid_binding() {
    let core = ChatCore::new();
    // We supply unsigned KeyChange events; allow unverified through so
    // the conversation key is still extracted and the message decodes.
    core.set_reject_unverified(false);
    let reg = core.generate_keypairs().unwrap();

    let ckey = core.generate_conversation_key().unwrap();
    let ckey_version = "1";

    // KeyChange event seeds the conversation key for the batch.
    let kc_b64 =
        build_self_keychange_event(&core, &ckey, ckey_version, "4001", Some("61".to_string()));

    // A signed message encrypted with that conversation key.
    let payload = core
        .encrypt_message(
            &crate::EncryptMessageParams::new("conv-1", "binding check")
                .with_identity("4001", "61")
                .with_conversation_key(ckey.to_bytes(), ckey_version),
        )
        .unwrap();
    let msg_b64 = wrap_signed_payload(&payload, &payload.message_id, "4001", "conv-1");

    let good_key = SigningKeyEntry::new(
        "4001",
        "61",
        &reg.public_key.signing_public_key,
        &reg.public_key.public_key,
        &reg.public_key.identity_public_key_signature,
    );

    // A bad-binding variant: corrupt the identity binding signature.
    let mut bad_sig_bytes = base64_decode(&reg.public_key.identity_public_key_signature).unwrap();
    bad_sig_bytes[0] ^= 0xFF;
    let mut bad_key = good_key.clone();
    bad_key.identity_public_key_signature = base64_encode(&bad_sig_bytes);

    let events: Vec<&str> = vec![&kc_b64, &msg_b64];

    // With only the bad-binding key, it is dropped → message unverified.
    let result_bad = core.decrypt_events_with(&events, std::slice::from_ref(&bad_key));
    let msg_bad = result_bad
        .events
        .iter()
        .find_map(|m| match &m.event {
            Event::Message(b) => Some(b),
            _ => None,
        })
        .expect("expected a decrypted Message");
    assert_eq!(msg_bad.text(), Some("binding check"));
    assert!(
        !msg_bad.verified,
        "key with invalid binding must be dropped → unverified"
    );

    // With the correct key, the same message verifies.
    let result_good = core.decrypt_events_with(&events, std::slice::from_ref(&good_key));
    let msg_good = result_good
        .events
        .iter()
        .find_map(|m| match &m.event {
            Event::Message(b) => Some(b),
            _ => None,
        })
        .expect("expected a decrypted Message");
    assert!(msg_good.verified, "valid binding → verified");
}

// decrypt_events only adopts keys from verified KeyChange events

#[test]
fn decrypt_events_adopts_key_from_keychange_the_sdk_cannot_verify() {
    // Some KeyChange events are signed with a payload the SDK does not
    // reproduce, so the signature does not verify here. The key is still
    // adopted so messages decrypt (the KeyChange event is reported as an
    // error under the default reject_unverified policy).
    let core = ChatCore::new(); // default reject_unverified = true
    let reg = core.generate_keypairs().unwrap();

    let ckey = core.generate_conversation_key().unwrap();
    let ckey_version = "1001";

    let kc_b64 =
        build_self_keychange_event(&core, &ckey, ckey_version, "4001", Some("61".to_string()));

    let payload = core
        .encrypt_message(
            &crate::EncryptMessageParams::new("conv-1", "hello")
                .with_identity("4001", "61")
                .with_conversation_key(ckey.to_bytes(), ckey_version),
        )
        .unwrap();
    let msg_b64 = wrap_signed_payload(&payload, &payload.message_id, "4001", "conv-1");

    let signing_keys = [signing_key_entry_for(&reg, "4001")];
    let events: Vec<&str> = vec![&kc_b64, &msg_b64];
    let result = core.decrypt_events_with(&events, &signing_keys);

    // Key adopted despite the unverifiable KeyChange signature, but an
    // unverified key change never becomes the latest version.
    assert!(result.conversation_keys.keys.contains_key(ckey_version));
    assert_eq!(result.conversation_keys.latest_version, None);
    // The message under it decrypts (its own signature verifies).
    let msg = result
        .events
        .iter()
        .find_map(|m| match &m.event {
            Event::Message(b) => Some(b),
            _ => None,
        })
        .expect("message under adopted key must decrypt");
    assert_eq!(msg.text(), Some("hello"));
    // The KeyChange event itself is still reported unverified.
    assert!(result.errors.contains_key(&0));
}

#[test]
fn decrypt_events_adopts_key_from_signed_keychange() {
    // The legitimate path: a v7-signed KeyChange is adopted and the
    // message encrypted under it decrypts and verifies.
    let core = ChatCore::new(); // default reject_unverified = true
    let reg = core.generate_keypairs().unwrap();

    let ckey = core.generate_conversation_key().unwrap();
    let ckey_version = "1001";

    let kc_b64 = build_signed_self_keychange_event(
        &core,
        &ckey,
        ckey_version,
        "4001",
        "61",
        Some("61".to_string()),
    );

    let payload = core
        .encrypt_message(
            &crate::EncryptMessageParams::new("conv-1", "hello verified")
                .with_identity("4001", "61")
                .with_conversation_key(ckey.to_bytes(), ckey_version),
        )
        .unwrap();
    let msg_b64 = wrap_signed_payload(&payload, &payload.message_id, "4001", "conv-1");

    let signing_keys = [signing_key_entry_for(&reg, "4001")];
    let events: Vec<&str> = vec![&kc_b64, &msg_b64];
    let result = core.decrypt_events_with(&events, &signing_keys);

    assert!(
        result.conversation_keys.keys.contains_key(ckey_version),
        "key from signed KeyChange must be adopted; errors: {:?}",
        result.errors
    );
    assert_eq!(
        result.conversation_keys.latest_version,
        Some(ckey_version.to_string())
    );
    let msg = result
        .events
        .iter()
        .find_map(|m| match &m.event {
            Event::Message(b) => Some(b),
            _ => None,
        })
        .expect("message under adopted key must decrypt");
    assert_eq!(msg.text(), Some("hello verified"));
    assert!(msg.verified);
}

#[test]
fn ckey_sig_v6_enforcement_gates_adoption_by_sequence_number() {
    // Build a v7-signed CKCE at a numeric sequence number, optionally
    // corrupting its signature, and confirm the sequence-number threshold
    // gates key adoption.
    let build = |core: &ChatCore, seq: &str, corrupt: bool| -> String {
        let ckey = core.generate_conversation_key().unwrap();
        let pubkeys = core.get_public_keys().unwrap();
        let recipients = [RecipientInput {
            user_id: "910003".to_string(),
            public_key: pubkeys.identity.clone(),
            key_version: "pkv-self".to_string(),
        }];
        let encrypted = core
            .encrypt_conversation_key_for_recipients(&ckey, &recipients)
            .unwrap();
        let action_sig = crate::core::test_support::key_change_signature(
            core,
            "61",
            "msg-kc",
            "910003",
            "conv-1",
            "1001",
            ckey.encoded(),
        )
        .unwrap();
        let signature = if corrupt {
            let mut raw = base64_decode(&action_sig.message_event_signature.signature).unwrap();
            raw[5] ^= 0xff;
            STANDARD_NO_PAD.encode(raw)
        } else {
            action_sig.message_event_signature.signature.clone()
        };
        let kce = ThriftCKCE::new(
            Some("1001".to_string()),
            Some(vec![ConversationParticipantKey::new(
                Some("910003".to_string()),
                Some(encrypted[0].encrypted_conversation_key.clone()),
                None,
            )]),
            None,
            None,
            None,
        );
        let sig_struct = crate::thrift::event::MessageEventSignature::new(
            Some(signature),
            Some(
                action_sig
                    .message_event_signature
                    .public_key_version
                    .clone(),
            ),
            Some(action_sig.message_event_signature.signature_version.clone()),
            None,
            None,
            None,
        );
        let event = ThriftMessageEvent::new(
            Some(seq.to_string()),
            Some("msg-kc".to_string()),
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
        base64_encode(&serialize_thrift(&event).unwrap())
    };

    let core = ChatCore::new();
    let reg = core.generate_keypairs().unwrap();
    let signing_keys = [signing_key_entry_for(&reg, "910003")];

    // The decrypt path enforces from the cut-over sequence, which 100 is
    // below, so a bad signature is still adopted (and surfaced as an error
    // and an unverified key change), but it is not reported as the latest
    // version.
    let bad = build(&core, "100", true);
    let result = core.decrypt_events_with(&[&bad], &signing_keys);
    assert!(result.conversation_keys.keys.contains_key("1001"));
    assert!(result.errors.contains_key(&0));
    assert_eq!(result.conversation_keys.latest_version, None);
    assert_eq!(result.unverified_key_changes.len(), 1);
    assert_eq!(
        result.unverified_key_changes[&0].reason,
        UnverifiedKeyChangeReason::InvalidSignature
    );
    assert!(!result.unverified_key_changes[&0].key_dropped);

    // Enforce from sequence 0: a valid signature is kept.
    let good = build(&core, "100", false);
    let mut keys = core.extract_batch_keys(&[&good]).keys;
    core.enforce_ckey_signatures(&[&good], &signing_keys, &mut keys, 0);
    assert!(keys.key_of(Some("conv-1"), "1001", 0).is_some());

    // Enforce from sequence 0: a bad signature is dropped, not adopted.
    let bad = build(&core, "100", true);
    let mut keys = core.extract_batch_keys(&[&bad]).keys;
    core.enforce_ckey_signatures(&[&bad], &signing_keys, &mut keys, 0);
    assert!(keys.key_of(Some("conv-1"), "1001", 0).is_none());

    // Threshold above the event sequence: the bad signature is kept.
    let bad = build(&core, "100", true);
    let mut keys = core.extract_batch_keys(&[&bad]).keys;
    core.enforce_ckey_signatures(&[&bad], &signing_keys, &mut keys, 200);
    assert!(keys.key_of(Some("conv-1"), "1001", 0).is_some());
}

#[test]
fn decrypt_events_opt_out_preserves_unsigned_keychange_adoption() {
    // With reject_unverified disabled, any decryptable key is adopted.
    let core = ChatCore::new();
    core.set_reject_unverified(false);
    let reg = core.generate_keypairs().unwrap();

    let ckey = core.generate_conversation_key().unwrap();
    let ckey_version = "1001";

    let kc_b64 =
        build_self_keychange_event(&core, &ckey, ckey_version, "910003", Some("61".to_string()));

    let signing_keys = [signing_key_entry_for(&reg, "910003")];
    let result = core.decrypt_events_with(&[&kc_b64], &signing_keys);

    assert!(
        result.conversation_keys.keys.contains_key(ckey_version),
        "opt-out mode must still adopt any decryptable key"
    );
}

// Conversation-key freshness (monotonic latest version)

/// Build a v7-signed CKCE for `conv_id` at `version` with explicit
/// `sequence_id` and `created_at_msec`.
pub(super) fn build_ordered_keychange(
    core: &ChatCore,
    conv_id: &str,
    version: &str,
    sequence_id: Option<&str>,
    created_at_msec: Option<&str>,
    corrupt: bool,
) -> (String, XChatConversationKey) {
    let ckey = core.generate_conversation_key().unwrap();
    let pubkeys = core.get_public_keys().unwrap();
    let recipients = [RecipientInput {
        user_id: "910003".to_string(),
        public_key: pubkeys.identity.clone(),
        key_version: "pkv-self".to_string(),
    }];
    let encrypted = core
        .encrypt_conversation_key_for_recipients(&ckey, &recipients)
        .unwrap();
    let action_sig = crate::core::test_support::key_change_signature(
        core,
        "61",
        "msg-kc",
        "910003",
        conv_id,
        version,
        ckey.encoded(),
    )
    .unwrap();
    let signature = if corrupt {
        let mut raw = base64_decode(&action_sig.message_event_signature.signature).unwrap();
        raw[5] ^= 0xff;
        STANDARD_NO_PAD.encode(raw)
    } else {
        action_sig.message_event_signature.signature.clone()
    };
    let kce = ThriftCKCE::new(
        Some(version.to_string()),
        Some(vec![ConversationParticipantKey::new(
            Some("910003".to_string()),
            Some(encrypted[0].encrypted_conversation_key.clone()),
            None,
        )]),
        None,
        None,
        None,
    );
    let sig_struct = crate::thrift::event::MessageEventSignature::new(
        Some(signature),
        Some(
            action_sig
                .message_event_signature
                .public_key_version
                .clone(),
        ),
        Some(action_sig.message_event_signature.signature_version.clone()),
        None,
        None,
        None,
    );
    let event = ThriftMessageEvent::new(
        sequence_id.map(str::to_string),
        Some("msg-kc".to_string()),
        Some("910003".to_string()),
        Some(conv_id.to_string()),
        None::<String>,
        created_at_msec.map(str::to_string),
        Some(ThriftDetail::ConversationKeyChangeEvent(kce)),
        None::<crate::thrift::event::MessageEventRelaySource>,
        Some(sig_struct),
        None::<String>,
        None::<bool>,
        None,
    );
    (base64_encode(&serialize_thrift(&event).unwrap()), ckey)
}

/// Build a v7-signed CKCE for `conv_id` at `version`, optionally corrupting
/// the signature so it fails verification.
pub(super) fn build_freshness_keychange(
    core: &ChatCore,
    conv_id: &str,
    version: &str,
    corrupt: bool,
) -> String {
    build_ordered_keychange(core, conv_id, version, Some("seq-kc"), None, corrupt).0
}

#[test]
fn latest_version_holds_at_newest_verified_keychange() {
    let core = ChatCore::new();
    let reg = core.generate_keypairs().unwrap();
    let signing_keys = [signing_key_entry_for(&reg, "910003")];

    // A verified key change at version 200 is reported as latest.
    let kc200 = build_freshness_keychange(&core, "conv-1", "200", false);
    let result = core.decrypt_events_with(&[&kc200], &signing_keys);
    assert_eq!(
        result.conversation_keys.latest_version.as_deref(),
        Some("200")
    );

    // A later replay of an OLDER verified key change does not downgrade the
    // reported latest, but its key is still adopted for decryption.
    let kc100 = build_freshness_keychange(&core, "conv-1", "100", false);
    let result = core.decrypt_events_with(&[&kc100], &signing_keys);
    assert_eq!(
        result.conversation_keys.latest_version.as_deref(),
        Some("200")
    );
    assert!(result.conversation_keys.keys.contains_key("100"));
}

#[test]
fn latest_version_is_none_until_a_keychange_verifies() {
    let core = ChatCore::new();
    let reg = core.generate_keypairs().unwrap();
    let signing_keys = [signing_key_entry_for(&reg, "910003")];

    // A key change whose signature is rejected sets no latest version,
    // though its key still decrypts.
    let kc200_bad = build_freshness_keychange(&core, "conv-1", "200", true);
    let result = core.decrypt_events_with(&[&kc200_bad], &signing_keys);
    assert!(result.errors.contains_key(&0));
    assert!(result.conversation_keys.keys.contains_key("200"));
    assert_eq!(result.conversation_keys.latest_version, None);

    // Without the sender's signing key nothing verifies either.
    let kc300 = build_freshness_keychange(&core, "conv-1", "300", false);
    let result = core.decrypt_events_with(&[&kc300], &[]);
    assert_eq!(result.conversation_keys.latest_version, None);

    // Once a key change verifies, it is the latest version, and the
    // rejected higher one still is not.
    let kc100 = build_freshness_keychange(&core, "conv-1", "100", false);
    let result = core.decrypt_events_with(&[&kc200_bad, &kc100], &signing_keys);
    assert_eq!(
        result.conversation_keys.latest_version.as_deref(),
        Some("100")
    );
}

#[test]
fn latest_version_ignores_unverified_higher_keychange() {
    let core = ChatCore::new();
    let reg = core.generate_keypairs().unwrap();
    let signing_keys = [signing_key_entry_for(&reg, "910003")];

    // Establish a verified high-water at 100.
    let kc100 = build_freshness_keychange(&core, "conv-1", "100", false);
    let result = core.decrypt_events_with(&[&kc100], &signing_keys);
    assert_eq!(
        result.conversation_keys.latest_version.as_deref(),
        Some("100")
    );

    // A higher version 200 with a bad signature must not become latest.
    let kc200_bad = build_freshness_keychange(&core, "conv-1", "200", true);
    let result = core.decrypt_events_with(&[&kc200_bad], &signing_keys);
    assert_eq!(
        result.conversation_keys.latest_version.as_deref(),
        Some("100")
    );
}

#[test]
fn freshness_high_water_is_per_conversation() {
    let core = ChatCore::new();
    let reg = core.generate_keypairs().unwrap();
    let signing_keys = [signing_key_entry_for(&reg, "910003")];

    // High-water for conv-1 at 500.
    let kc_a = build_freshness_keychange(&core, "conv-1", "500", false);
    let _ = core.decrypt_events_with(&[&kc_a], &signing_keys);

    // conv-2 is independent: its own verified version 100 is latest.
    let kc_b = build_freshness_keychange(&core, "conv-2", "100", false);
    let result = core.decrypt_events_with(&[&kc_b], &signing_keys);
    assert_eq!(
        result.conversation_keys.latest_version.as_deref(),
        Some("100")
    );
}

#[test]
fn decrypt_events_unencrypted_messages_and_downgrade_protection() {
    let build_plain =
        |conv_id: &str, seq: Option<&str>, created_at: Option<&str>, text: &str| -> String {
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
                seq.map(str::to_string),
                Some(format!("msg-{text}")),
                Some("910003".to_string()),
                Some(conv_id.to_string()),
                None::<String>,
                created_at.map(str::to_string),
                Some(ThriftDetail::MessageCreateEvent(mce)),
                None::<crate::thrift::event::MessageEventRelaySource>,
                None::<crate::thrift::event::MessageEventSignature>,
                None::<String>,
                None::<bool>,
                None,
            );
            base64_encode(&serialize_thrift(&event).unwrap())
        };

    let build_encrypted = |core: &ChatCore,
                           ckey: &XChatConversationKey,
                           conv_id: &str,
                           version: &str,
                           seq: &str,
                           created_at: &str|
     -> String {
        let payload = core
            .encrypt_message(
                &crate::EncryptMessageParams::new(conv_id, "encrypted body")
                    .with_identity("910003", "61")
                    .with_conversation_key(ckey.to_bytes(), version),
            )
            .unwrap();
        let raw = wrap_signed_payload(&payload, &payload.message_id, "910003", conv_id);
        let mut parsed = parse_message_event(&base64_decode(&raw).unwrap()).unwrap();
        parsed.sequence_id = Some(seq.to_string());
        parsed.created_at_msec = Some(created_at.to_string());
        base64_encode(&serialize_thrift(&parsed).unwrap())
    };

    // Snowflake-scale sequence IDs and ms timestamps modelling mixed history:
    //   100, 200: pre-encryption unencrypted messages
    //   300:      first KeyChange (encryption starts here)
    //   400:      encrypted message under key 1
    //   500:      unencrypted message AFTER encryption started (downgrade!)
    //   600:      rotated KeyChange (key 2)
    //   900:      unencrypted message in a separate unencrypted conversation
    let old_a1 = build_plain(
        "200:910003",
        Some("2000000000000000100"),
        Some("1760000001000"),
        "old plain 1",
    );
    let old_a2 = build_plain(
        "200:910003",
        Some("2000000000000000200"),
        Some("1760000002000"),
        "old plain 2",
    );
    let at_a = build_plain(
        "200:910003",
        Some("2000000000000000300"),
        Some("1760000003000"),
        "at start plain",
    );
    let post_a = build_plain(
        "200:910003",
        Some("2000000000000000500"),
        Some("1760000005000"),
        "post plain",
    );
    let post_a_hyphen = build_plain(
        "910003-200",
        Some("2000000000000000800"),
        Some("1760000008000"),
        "post plain hyphen",
    );
    let no_seq_a = build_plain("200:910003", None, Some("1760000001000"), "no seq plain");
    let plain_b = build_plain(
        "300:910003",
        Some("2000000000000000900"),
        Some("1760000009000"),
        "plain B",
    );

    // 1. Fresh chat: unencrypted message in an unknown conversation succeeds.
    {
        let core = ChatCore::new();
        core.generate_keypairs().unwrap();
        let result = core.decrypt_events_with(&[&post_a], &[]);
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        assert_eq!(result.events.len(), 1);
        match &result.events[0].event {
            Event::Message(m) => {
                assert_eq!(m.text(), Some("post plain"));
                assert!(m.conversation_key_version.is_none());
                assert!(!m.verified);
            }
            other => panic!("expected Message, got {other:?}"),
        }
    }

    // 2. Mixed-history batch: pre-encryption unencrypted messages succeed with
    //    verified = false, encrypted events verify, post-encryption (and
    //    at-start and missing-sequence) unencrypted messages are rejected, and
    //    another conversation's unencrypted message succeeds — identical
    //    regardless of batch order (oldest-first vs newest-first).
    for newest_first in [false, true] {
        let core = ChatCore::new();
        let reg = core.generate_keypairs().unwrap();
        let signing_keys = [signing_key_entry_for(&reg, "910003")];
        let (kc1, ckey1) = build_ordered_keychange(
            &core,
            "200:910003",
            "1760000003000",
            Some("2000000000000000300"),
            Some("1760000003000"),
            false,
        );
        let enc1 = build_encrypted(
            &core,
            &ckey1,
            "200:910003",
            "1760000003000",
            "2000000000000000400",
            "1760000004000",
        );
        let (kc2, _) = build_ordered_keychange(
            &core,
            "200:910003",
            "1760000006000",
            Some("2000000000000000600"),
            Some("1760000006000"),
            false,
        );

        let mut events: Vec<&str> = vec![
            &old_a1, &old_a2, &kc1, &enc1, &at_a, &post_a, &no_seq_a, &kc2, &plain_b,
        ];
        if newest_first {
            events.reverse();
        }
        let result = core.decrypt_events_with(&events, &signing_keys);

        let expected_err_indices: Vec<usize> = if newest_first {
            vec![2, 3, 4] // no_seq_a, post_a, at_a
        } else {
            vec![4, 5, 6] // at_a, post_a, no_seq_a
        };
        let mut actual_err_indices: Vec<usize> = result.errors.keys().copied().collect();
        actual_err_indices.sort_unstable();
        assert_eq!(
            actual_err_indices, expected_err_indices,
            "newest_first={newest_first}, errors={:?}",
            result.errors
        );
        for idx in &expected_err_indices {
            assert!(
                result.errors[idx].contains("known to be encrypted"),
                "unexpected error at {idx}: {}",
                result.errors[idx]
            );
        }

        let mut texts: Vec<(&str, bool, bool)> = result
            .events
            .iter()
            .filter_map(|e| match &e.event {
                Event::Message(m) => Some((
                    m.text().unwrap_or(""),
                    m.verified,
                    m.conversation_key_version.is_some(),
                )),
                _ => None,
            })
            .collect();
        texts.sort_unstable();
        assert_eq!(
            texts,
            vec![
                ("encrypted body", true, true),
                ("old plain 1", false, false),
                ("old plain 2", false, false),
                ("plain B", false, false),
            ]
        );

        // Follow-up pagination / single-event calls on the same Chat:
        // pre-encryption history still decrypts (even when passing the
        // conversation keys from the batch), while post-encryption unencrypted
        // messages (including hyphenated 1:1 id) are rejected.
        let backfill = core.decrypt_events_with(&[&old_a1], &[]);
        assert!(backfill.errors.is_empty(), "{:?}", backfill.errors);
        assert_eq!(backfill.events.len(), 1);
        assert!(core
            .decrypt_event_with(&old_a1, &result.conversation_keys.keys, &[])
            .is_ok());

        let later = core.decrypt_events_with(&[&post_a_hyphen], &[]);
        assert!(later.events.is_empty());
        assert!(
            later.errors[&0].contains("known to be encrypted"),
            "unexpected error: {:?}",
            later.errors
        );
    }

    // 3. Backwards pagination: Page 1 has only the newer rotated KeyChange
    //    (seq 600); Page 2 brings the earlier KeyChange (seq 300), a downgrade
    //    between them (seq 500), and pre-encryption history (seq 200).
    //    The encryption start tightens to seq 300 so seq 500 is rejected while
    //    seq 200 succeeds.
    {
        let core = ChatCore::new();
        let reg = core.generate_keypairs().unwrap();
        let signing_keys = [signing_key_entry_for(&reg, "910003")];
        let (kc2, _) = build_ordered_keychange(
            &core,
            "200:910003",
            "1760000006000",
            Some("2000000000000000600"),
            Some("1760000006000"),
            false,
        );
        let page1 = core.decrypt_events_with(&[&kc2], &signing_keys);
        assert!(page1.errors.is_empty());

        let (kc1, _) = build_ordered_keychange(
            &core,
            "200:910003",
            "1760000003000",
            Some("2000000000000000300"),
            Some("1760000003000"),
            false,
        );
        let page2 = core.decrypt_events_with(&[&post_a, &kc1, &old_a2], &signing_keys);
        assert_eq!(page2.errors.len(), 1, "{:?}", page2.errors);
        assert!(page2.errors[&0].contains("known to be encrypted"));
        assert_eq!(page2.events.len(), 2);
    }

    // 4. Batch mixing an encrypted message (without a KeyChange) and
    //    unencrypted messages before/after it: before succeeds, after fails,
    //    in EITHER order.
    for encrypted_first in [true, false] {
        let core = ChatCore::new();
        let reg = core.generate_keypairs().unwrap();
        let signing_keys = [signing_key_entry_for(&reg, "910003")];
        let ckey = core.generate_conversation_key().unwrap();
        let enc_a = build_encrypted(
            &core,
            &ckey,
            "200:910003",
            "1760000003000",
            "2000000000000000400",
            "1760000004000",
        );

        let (events, post_idx): (Vec<&str>, usize) = if encrypted_first {
            (vec![&enc_a, &old_a1, &post_a, &plain_b], 2)
        } else {
            (vec![&post_a, &old_a1, &enc_a, &plain_b], 0)
        };
        let result = core.decrypt_events_with(&events, &signing_keys);
        assert!(
            result.errors[&post_idx].contains("known to be encrypted"),
            "order={encrypted_first}, errors={:?}",
            result.errors
        );
        let mut msg_texts: Vec<&str> = result
            .events
            .iter()
            .filter_map(|e| match &e.event {
                Event::Message(m) => m.text(),
                _ => None,
            })
            .collect();
        msg_texts.sort_unstable();
        assert_eq!(msg_texts, vec!["old plain 1", "plain B"]);
    }

    // 5. add_conversation_keys anchors encryption start to the KeyChange's
    //    sequence_id: pre-encryption unencrypted messages still succeed while
    //    post-encryption ones fail.
    {
        let core = ChatCore::new();
        let reg = core.generate_keypairs().unwrap();
        core.set_signing_keys(&[signing_key_entry_for(&reg, "910003")]);
        let (kc1, _) = build_ordered_keychange(
            &core,
            "200:910003",
            "1760000003000",
            Some("2000000000000000300"),
            Some("1760000003000"),
            false,
        );
        core.add_conversation_keys(&[ConversationKeyRecord {
            conversation_id: "200-910003".to_string(),
            key_version: "1760000003000".to_string(),
            encoded_event: kc1,
        }])
        .unwrap();

        assert!(core
            .decrypt_event_with(&old_a1, &Default::default(), &[])
            .is_ok());
        assert_eq!(
            core.decrypt_event_with(&post_a, &Default::default(), &[])
                .unwrap_err()
                .kind(),
            crate::error::ErrorKind::Verification
        );
    }

    // 6. reject_unverified = false leaves mixed batches permissive (unchanged).
    {
        let core = ChatCore::new();
        let reg = core.generate_keypairs().unwrap();
        core.set_reject_unverified(false);
        let signing_keys = [signing_key_entry_for(&reg, "910003")];
        let (kc1, _) = build_ordered_keychange(
            &core,
            "200:910003",
            "1760000003000",
            Some("2000000000000000300"),
            Some("1760000003000"),
            false,
        );
        let result = core.decrypt_events_with(&[&kc1, &post_a], &signing_keys);
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        assert_eq!(result.events.len(), 2);
    }
}
