//! Tests for conversation key lookup, verification, caching, and send-problem
//! recovery (`GET /2/chat/conversations/:id/keys` and send problem types).

use super::*;
use crate::core::test_support::{frame, Party, SIGNING_KEY_VERSION};
use crate::params::RecoverSendParams;
use crate::thrift::event::{
    ConversationKeyChangeEvent, ConversationParticipantKey as ThriftParticipantKey,
    MessageEvent as ThriftEvent, MessageEventDetail as Detail, MessageEventSignature,
};
use std::sync::{Arc, Mutex};

type KeyFetchCalls = Arc<Mutex<Vec<(String, Vec<String>)>>>;

fn party_with_identity(user_id: &str) -> Party {
    let party = Party::new(user_id);
    party
        .core
        .set_identity(&SetIdentityParams::new(user_id, SIGNING_KEY_VERSION))
        .unwrap();
    party
}

fn party_with_version(user_id: &str, key_version: &str) -> Party {
    let core = ChatCore::new();
    let reg = core.generate_keypairs().unwrap();
    core.set_identity(&SetIdentityParams::new(user_id, key_version))
        .unwrap();
    let entry = SigningKeyEntry::new(
        user_id,
        key_version,
        reg.public_key.signing_public_key,
        reg.public_key.public_key,
        reg.public_key.identity_public_key_signature,
    );
    Party {
        core,
        user_id: user_id.to_string(),
        entry,
    }
}

fn public_key_record(party: &Party) -> PublicKeyRecord {
    PublicKeyRecord::new(
        party.entry.public_key_version.as_str(),
        party.entry.identity_public_key.as_str(),
        party.entry.public_key.as_str(),
        party.entry.identity_public_key_signature.as_str(),
    )
}

fn public_key_map(parties: &[&Party]) -> HashMap<String, Vec<PublicKeyRecord>> {
    parties
        .iter()
        .map(|p| (p.user_id.clone(), vec![public_key_record(p)]))
        .collect()
}

fn public_key_input(party: &Party) -> PublicKeyInput {
    PublicKeyInput::new(
        party.user_id.as_str(),
        party.entry.identity_public_key.as_str(),
        party.entry.public_key_version.as_str(),
    )
}

/// Build an encoded `ConversationKeyChangeEvent` (as `GET /2/chat/conversations/:id/keys`
/// returns in `encoded_event`) from a `PreparedConversationChange`.
fn encoded_key_change_event(
    sender_id: &str,
    prepared: &PreparedConversationChange,
    sequence_id: Option<&str>,
) -> String {
    let sig = &prepared.action_signatures[0];
    let event = ThriftEvent {
        sequence_id: sequence_id.map(str::to_string),
        message_id: Some(sig.message_id.clone()),
        conversation_id: Some(prepared.conversation_id.clone()),
        sender_id: Some(sender_id.to_string()),
        created_at_msec: Some("1700000000000".to_string()),
        detail: Some(Detail::ConversationKeyChangeEvent(
            ConversationKeyChangeEvent {
                conversation_key_version: Some(prepared.conversation_key_version.clone()),
                conversation_participant_keys: Some(
                    prepared
                        .conversation_participant_keys
                        .iter()
                        .map(|pk| ThriftParticipantKey {
                            user_id: Some(pk.user_id.clone()),
                            encrypted_conversation_key: Some(pk.encrypted_conversation_key.clone()),
                            public_key_version: Some(pk.public_key_version.clone()),
                        })
                        .collect(),
                ),
                for_key_rotation: None,
                ratchet_tree_change: None,
            },
        )),
        message_event_signature: Some(MessageEventSignature {
            signature: Some(sig.message_event_signature.signature.clone()),
            public_key_version: Some(sig.message_event_signature.public_key_version.clone()),
            signature_version: Some(sig.message_event_signature.signature_version.clone()),
            ..Default::default()
        }),
        ..Default::default()
    };
    frame(&event)
}

fn key_record(
    sender: &Party,
    recipients: &[&Party],
    conversation_id: &str,
    version: &str,
) -> (PreparedConversationChange, ConversationKeyRecord) {
    let pk_inputs: Vec<PublicKeyInput> = recipients.iter().map(|p| public_key_input(p)).collect();
    let params = ConversationKeyChangeParams::new(pk_inputs).with_conversation_id(conversation_id);
    let prepared = sender
        .core
        .prepare_conversation_key_change_with_version(&params, version)
        .unwrap();
    let encoded = encoded_key_change_event(&sender.user_id, &prepared, Some("1"));
    let rest_id = conversation_key_store::rest_conversation_id(&prepared.conversation_id);
    let rec = ConversationKeyRecord::new(version, rest_id, encoded);
    (prepared, rec)
}

#[test]
fn add_conversation_keys_verifies_caches_and_enables_send_and_decrypt() {
    let alice = party_with_identity("100");
    let bob = party_with_identity("200");
    bob.core.set_cache_keys(true);

    // Bob initiates key version 1000 for 100:200.
    let (_prepared, rec) = key_record(&bob, &[&alice, &bob], "100-200", "1000");

    // Alice has Bob's public key and ingests the `/keys` record.
    alice.core.add_public_keys(&public_key_map(&[&bob]));
    let added = alice.core.add_conversation_keys(&[rec]);
    assert!(added.errors.is_empty());
    assert!(added.unverified_key_changes.is_empty());
    assert!(added.undecryptable_key_changes.is_empty());
    assert_eq!(
        added.conversation_keys.latest_version.as_deref(),
        Some("1000")
    );
    assert!(added.conversation_keys.get_for("100:200", "1000").is_some());

    // Alice encrypts without passing explicit conversation key bytes.
    let sent = alice
        .core
        .encrypt_message(&EncryptMessageParams::new("100-200", "hello from sender"))
        .unwrap();
    assert_eq!(sent.conversation_key_version, "1000");

    // Bob decrypts Alice's message using the same conversation key.
    bob.core.add_public_keys(&public_key_map(&[&alice]));
    let decrypted = bob
        .core
        .decrypt_events(&DecryptEventsParams::new(vec![sent.event_b64]));
    assert!(decrypted.errors.is_empty());
    assert_eq!(decrypted.events.len(), 1);
    match &decrypted.events[0].event {
        Event::Message(msg) => match &msg.content {
            MessageContent::Text { text, .. } => assert_eq!(text, "hello from sender"),
            other => panic!("expected text content, got {other:?}"),
        },
        other => panic!("expected message, got {other:?}"),
    }
}

#[test]
fn cold_cache_encrypt_fetches_latest_key_once_and_caches() {
    let alice = party_with_identity("100");
    let bob = party_with_identity("200");
    let (_prepared, rec) = key_record(&bob, &[&alice, &bob], "100-200", "2000");

    let calls: KeyFetchCalls = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&calls);
    let rec_clone = rec.clone();
    alice
        .core
        .set_resolve_conversation_keys(Some(Arc::new(move |conv_id, versions| {
            seen.lock()
                .unwrap()
                .push((conv_id.to_string(), versions.to_vec()));
            vec![rec_clone.clone()]
        })));

    // Also register resolve_public_keys so Bob's signing key is fetched automatically.
    let dir = public_key_map(&[&bob]);
    alice
        .core
        .set_resolve_public_keys(Some(Arc::new(move |ids| {
            ids.iter()
                .filter_map(|id| dir.get(id).map(|v| (id.clone(), v.clone())))
                .collect()
        })));

    // First send misses cache, calls hook with REST hyphen id "100-200" and empty key_versions.
    let sent1 = alice
        .core
        .encrypt_message(&EncryptMessageParams::new("100:200", "first"))
        .unwrap();
    assert_eq!(sent1.conversation_key_version, "2000");

    // Second send hits cache — hook is NOT called again.
    let sent2 = alice
        .core
        .encrypt_message(&EncryptMessageParams::new("200", "second"))
        .unwrap();
    assert_eq!(sent2.conversation_key_version, "2000");

    let recorded = calls.lock().unwrap();
    assert_eq!(recorded.as_slice(), &[("100-200".to_string(), Vec::new())]);
}

#[test]
fn key_versions_filtering_dedup_and_chunking_over_20() {
    let alice = party_with_identity("100");
    let bob = party_with_identity("200");
    alice.core.add_public_keys(&public_key_map(&[&bob]));

    // Build 25 distinct key versions.
    let mut store: HashMap<String, ConversationKeyRecord> = HashMap::new();
    let mut requested: Vec<String> = Vec::new();
    for v in 1..=25u64 {
        let ver = (1000 + v).to_string();
        let (_prep, rec) = key_record(&bob, &[&alice, &bob], "100-200", &ver);
        store.insert(ver.clone(), rec);
        requested.push(ver);
    }
    // Include duplicates to verify deduping before chunking.
    requested.push("1001".to_string());
    requested.push("1025".to_string());

    let calls: KeyFetchCalls = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&calls);
    alice
        .core
        .set_resolve_conversation_keys(Some(Arc::new(move |conv_id, versions| {
            seen.lock()
                .unwrap()
                .push((conv_id.to_string(), versions.to_vec()));
            versions
                .iter()
                .filter_map(|v| store.get(v).cloned())
                .collect()
        })));

    let res = alice
        .core
        .refresh_conversation_keys("100:200", &requested)
        .unwrap();
    assert!(res.errors.is_empty());
    assert_eq!(
        res.conversation_keys.latest_version.as_deref(),
        Some("1025")
    );
    assert_eq!(res.conversation_keys.len(), 25);

    let recorded = calls.lock().unwrap();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].0, "100-200");
    assert_eq!(recorded[0].1.len(), 20);
    assert_eq!(recorded[1].0, "100-200");
    assert_eq!(recorded[1].1.len(), 5);

    // Invalid key_versions are rejected before calling the hook.
    for bad in ["0", "-1", "01", "abc", "9223372036854775808"] {
        assert!(alice
            .core
            .refresh_conversation_keys("100-200", &[bad.to_string()])
            .is_err());
    }
}

#[test]
fn decrypt_events_fetches_missing_conversation_key_versions_and_handles_partial_misses() {
    let alice = party_with_identity("100");
    let bob = party_with_identity("200");
    alice.core.add_public_keys(&public_key_map(&[&bob]));

    let (prep_v1, rec_v1) = key_record(&bob, &[&alice, &bob], "100-200", "101");
    let (prep_v2, _rec_v2) = key_record(&bob, &[&alice, &bob], "100-200", "102");

    let msg_v1 = bob
        .core
        .encrypt_message(
            &EncryptMessageParams::new("100-200", "msg under v101")
                .with_conversation_key(prep_v1.conversation_key.unwrap().to_bytes(), "101"),
        )
        .unwrap();
    let msg_v2 = bob
        .core
        .encrypt_message(
            &EncryptMessageParams::new("100-200", "msg under v102")
                .with_conversation_key(prep_v2.conversation_key.unwrap().to_bytes(), "102"),
        )
        .unwrap();

    // Hook simulates 200-with-errors partial miss: returns only v101, omits v102.
    let calls: KeyFetchCalls = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&calls);
    let rec_v1_clone = rec_v1.clone();
    alice
        .core
        .set_resolve_conversation_keys(Some(Arc::new(move |conv_id, versions| {
            seen.lock()
                .unwrap()
                .push((conv_id.to_string(), versions.to_vec()));
            versions
                .iter()
                .filter(|v| v.as_str() == "101")
                .map(|_| rec_v1_clone.clone())
                .collect()
        })));

    let res = alice.core.decrypt_events(&DecryptEventsParams::new(vec![
        msg_v1.event_b64.clone(),
        msg_v2.event_b64.clone(),
    ]));
    assert_eq!(res.events.len(), 1);
    assert_eq!(res.errors.len(), 1);
    assert!(res.errors.contains_key(&1));
    assert_eq!(
        res.missing_conversation_keys,
        [(1, MissingConversationKey::new("100:200", "102"))].into()
    );
    assert_eq!(calls.lock().unwrap().len(), 1);
    assert_eq!(
        calls.lock().unwrap()[0],
        (
            "100-200".to_string(),
            vec!["101".to_string(), "102".to_string()]
        )
    );

    // Second decrypt within cooldown does NOT re-call the hook for v102.
    let _res2 = alice
        .core
        .decrypt_events(&DecryptEventsParams::new(vec![msg_v2.event_b64]));
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[test]
fn two_hundred_with_errors_empty_data_respects_cooldown_and_parse_helper() {
    let alice = party_with_identity("100");

    // 200-with-errors omitting `data` parses to an empty record list.
    let parsed = conversation_key_store::parse_conversation_key_records(
        r#"{"errors":[{"type":"https://api.x.com/2/problems/resource-not-found","detail":"Conversation not found"}]}"#,
    )
    .unwrap();
    assert!(parsed.is_empty());

    let added = alice.core.add_conversation_keys(&parsed);
    assert!(added.errors.is_empty());
    assert!(added.conversation_keys.is_empty());

    // Cold-cache send when hook returns empty (200-with-errors) fails cleanly
    // and caches negative lookup so the hook is not hammered.
    let call_count = Arc::new(Mutex::new(0usize));
    let count_clone = Arc::clone(&call_count);
    alice
        .core
        .set_resolve_conversation_keys(Some(Arc::new(move |_, _| {
            *count_clone.lock().unwrap() += 1;
            Vec::new()
        })));

    assert!(alice
        .core
        .encrypt_message(&EncryptMessageParams::new("100-200", "hi"))
        .is_err());
    assert!(alice
        .core
        .encrypt_message(&EncryptMessageParams::new("100-200", "hi again"))
        .is_err());
    assert_eq!(*call_count.lock().unwrap(), 1);

    // Explicit refresh_conversation_keys bypasses cooldown.
    let refreshed = alice
        .core
        .refresh_conversation_keys("100-200", &[])
        .unwrap();
    assert!(refreshed.conversation_keys.is_empty());
    assert_eq!(*call_count.lock().unwrap(), 2);
}

#[test]
fn invalid_tampered_and_mismatched_encoded_events_are_rejected() {
    let alice = party_with_identity("100");
    let bob = party_with_identity("200");
    let charlie = party_with_identity("300");
    alice
        .core
        .add_public_keys(&public_key_map(&[&bob, &charlie]));

    let (prep, valid_rec) = key_record(&bob, &[&alice, &bob], "100-200", "500");

    // 1. Tampered signature in encoded_event.
    let mut tampered_event = ChatCore::parse_event_b64(&valid_rec.encoded_event).unwrap();
    let sig_mut = tampered_event.message_event_signature.as_mut().unwrap();
    let mut sig_bytes = base64_decode(sig_mut.signature.as_deref().unwrap()).unwrap();
    sig_bytes[0] ^= 0xff;
    sig_mut.signature = Some(STANDARD_NO_PAD.encode(&sig_bytes));
    let tampered_sig_rec = ConversationKeyRecord::new("500", "100-200", frame(&tampered_event));

    // 2. Downgraded / unsigned signature version (< v6).
    let mut old_sig_event = ChatCore::parse_event_b64(&valid_rec.encoded_event).unwrap();
    old_sig_event
        .message_event_signature
        .as_mut()
        .unwrap()
        .signature_version = Some("5".to_string());
    let old_sig_rec = ConversationKeyRecord::new("500", "100-200", frame(&old_sig_event));

    // 3. Mismatched outer key_version.
    let wrong_ver_rec =
        ConversationKeyRecord::new("999", "100-200", valid_rec.encoded_event.clone());

    // 4. Mismatched outer conversation_id.
    let wrong_conv_rec =
        ConversationKeyRecord::new("500", "100-300", valid_rec.encoded_event.clone());

    // 5. Undecryptable (encrypted only for Bob and Charlie, not Alice).
    let (_prep_other, not_recipient_rec) = key_record(&bob, &[&bob, &charlie], "200-300", "501");

    // 6. Non-KeyChange event (a MessageCreateEvent).
    let msg = bob
        .core
        .encrypt_message(
            &EncryptMessageParams::new("100-200", "not a key change")
                .with_conversation_key(prep.conversation_key.unwrap().to_bytes(), "500"),
        )
        .unwrap();
    let wrong_type_rec = ConversationKeyRecord::new("500", "100-200", msg.event_b64);

    // 7. Corrupt base64 / Thrift payload.
    let garbage_rec = ConversationKeyRecord::new("500", "100-200", "!!!not-base64!!!");

    let res = alice.core.add_conversation_keys(&[
        tampered_sig_rec,
        old_sig_rec,
        wrong_ver_rec,
        wrong_conv_rec,
        not_recipient_rec,
        wrong_type_rec,
        garbage_rec,
    ]);

    assert!(res.conversation_keys.is_empty());
    assert_eq!(res.errors.len(), 7);
    assert_eq!(
        res.unverified_key_changes
            .get(&0)
            .map(|u| (u.reason, u.key_dropped)),
        Some((UnverifiedKeyChangeReason::InvalidSignature, true))
    );
    assert_eq!(
        res.unverified_key_changes
            .get(&1)
            .map(|u| (u.reason, u.key_dropped)),
        Some((UnverifiedKeyChangeReason::Unverifiable, true))
    );
    assert_eq!(
        res.undecryptable_key_changes.get(&4).map(|u| u.reason),
        Some(UndecryptableKeyChangeReason::NotARecipient)
    );

    // Nothing was cached: encrypting still fails.
    assert!(alice
        .core
        .encrypt_message(&EncryptMessageParams::new("100-200", "should fail"))
        .is_err());
}

#[test]
fn recover_send_conversation_key_out_of_date_with_records_and_hook() {
    let alice = party_with_identity("100");
    let bob = party_with_identity("200");
    bob.core.set_cache_keys(true);
    alice.core.add_public_keys(&public_key_map(&[&bob]));
    bob.core.add_public_keys(&public_key_map(&[&alice]));

    let (_prep1, rec1) = key_record(&bob, &[&alice, &bob], "100-200", "1000");
    let (_prep2, rec2) = key_record(&bob, &[&alice, &bob], "100-200", "2000");
    let (_prep3, rec3) = key_record(&bob, &[&alice, &bob], "100-200", "3000");

    // Alice starts on key v1000.
    let _ = alice
        .core
        .add_conversation_keys(std::slice::from_ref(&rec1));
    let stale_send = alice
        .core
        .encrypt_message(&EncryptMessageParams::new("100-200", "msg"))
        .unwrap();
    assert_eq!(stale_send.conversation_key_version, "1000");

    // 1. Recovery by handing explicit records from GET /2/chat/conversations/:id/keys.
    let problem =
        SendProblem::parse("https://api.x.com/2/problems/conversation-key-out-of-date").unwrap();
    let recovery = alice
        .core
        .recover_send(
            &RecoverSendParams::new("100-200", problem).with_conversation_keys(vec![rec2]),
        )
        .unwrap();
    assert_eq!(recovery.action, SendRecoveryAction::Reencrypt);
    assert_eq!(recovery.conversation_key_version, "2000");
    assert!(recovery.key_change.is_none());

    // Re-encrypted message uses v2000 and Bob decrypts it.
    let reencrypted = alice
        .core
        .encrypt_message(&EncryptMessageParams::new("100-200", "msg retried"))
        .unwrap();
    assert_eq!(reencrypted.conversation_key_version, "2000");
    let dec = bob
        .core
        .decrypt_events(&DecryptEventsParams::new(vec![reencrypted.event_b64]));
    assert!(dec.errors.is_empty());
    assert_eq!(dec.events.len(), 1);

    // 2. Replay downgrade (handing old v1000 when v2000 was already verified) is rejected.
    let downgrade = alice.core.recover_send(
        &RecoverSendParams::new("100-200", SendProblem::ConversationKeyOutOfDate)
            .with_conversation_keys(vec![rec1]),
    );
    assert!(downgrade.is_err());

    // 3. Recovery via resolve_conversation_keys hook to v3000.
    let rec3_clone = rec3.clone();
    alice
        .core
        .set_resolve_conversation_keys(Some(Arc::new(move |conv_id, versions| {
            assert_eq!(conv_id, "100-200");
            assert!(versions.is_empty());
            vec![rec3_clone.clone()]
        })));
    let recovery3 = alice
        .core
        .recover_send(&RecoverSendParams::new(
            "100-200",
            SendProblem::ConversationKeyOutOfDate,
        ))
        .unwrap();
    assert_eq!(recovery3.action, SendRecoveryAction::Reencrypt);
    assert_eq!(recovery3.conversation_key_version, "3000");

    let reencrypted3 = alice
        .core
        .encrypt_message(&EncryptMessageParams::new("100-200", "msg on v3000"))
        .unwrap();
    assert_eq!(reencrypted3.conversation_key_version, "3000");

    // 4. Empty (200-with-errors) response fails recovery cleanly.
    let empty_err = alice.core.recover_send(
        &RecoverSendParams::new("100-200", SendProblem::ConversationKeyOutOfDate)
            .with_conversation_keys(Vec::new()),
    );
    assert!(empty_err.is_err());
}

#[test]
fn recover_send_recipient_key_changed_rotates_and_encrypts_for_new_recipient_key() {
    let alice = party_with_identity("100");
    let bob_v1 = party_with_version("200", "1");
    let bob_v2 = party_with_version("200", "2");

    // Alice initially knows Bob's v1 key (and did NOT add her own public key to store).
    alice.core.add_public_keys(&public_key_map(&[&bob_v1]));

    // Register hook that now serves Bob's rotated v2 key (plus Alice's key).
    let refreshed_dir = public_key_map(&[&alice, &bob_v2]);
    let hook_calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let seen = Arc::clone(&hook_calls);
    alice
        .core
        .set_resolve_public_keys(Some(Arc::new(move |ids| {
            seen.lock().unwrap().push(ids.to_vec());
            ids.iter()
                .filter_map(|id| refreshed_dir.get(id).map(|v| (id.clone(), v.clone())))
                .collect()
        })));

    let problem = SendProblem::parse("https://api.x.com/2/problems/recipient-key-changed").unwrap();
    let recovery = alice
        .core
        .recover_send_with_version(&RecoverSendParams::new("100-200", problem), "4000")
        .unwrap();
    assert_eq!(recovery.action, SendRecoveryAction::RotateKey);
    assert_eq!(recovery.conversation_key_version, "4000");
    assert!(recovery.conversation_keys.is_none());
    let key_change = recovery.key_change.as_ref().unwrap();
    assert_eq!(key_change.conversation_id, "100:200");
    assert_eq!(key_change.conversation_key_version, "4000");
    let bob_entry = key_change
        .conversation_participant_keys
        .iter()
        .find(|pk| pk.user_id == "200")
        .unwrap();
    assert_eq!(bob_entry.public_key_version, "2");
    assert_eq!(hook_calls.lock().unwrap().len(), 1);

    // Alice re-encrypts the message using the cached rotated key.
    let reencrypted = alice
        .core
        .encrypt_message(&EncryptMessageParams::new("100-200", "after bob rotated"))
        .unwrap();
    assert_eq!(reencrypted.conversation_key_version, "4000");

    // Bob (with v2 keypair) decrypts the rotated key change + re-encrypted message.
    bob_v2.core.add_public_keys(&public_key_map(&[&alice]));
    let kc_event = encoded_key_change_event("100", key_change, Some("10"));
    let dec = bob_v2.core.decrypt_events(&DecryptEventsParams::new(vec![
        kc_event,
        reencrypted.event_b64,
    ]));
    assert!(dec.errors.is_empty());
    assert_eq!(dec.events.len(), 2);
    match &dec.events[1].event {
        Event::Message(msg) => match &msg.content {
            MessageContent::Text { text, .. } => assert_eq!(text, "after bob rotated"),
            other => panic!("expected text content, got {other:?}"),
        },
        other => panic!("expected message, got {other:?}"),
    }

    // Group conversation requires member_ids (unless public_keys is explicitly provided).
    assert!(alice
        .core
        .recover_send_with_version(
            &RecoverSendParams::new("g999", SendProblem::RecipientKeyChanged),
            "4001",
        )
        .is_err());

    let group_recovery = alice
        .core
        .recover_send_with_version(
            &RecoverSendParams::new("g999", SendProblem::RecipientKeyChanged)
                .with_member_ids(vec!["100".to_string(), "200".to_string()]),
            "4001",
        )
        .unwrap();
    assert_eq!(group_recovery.action, SendRecoveryAction::RotateKey);
    assert_eq!(group_recovery.key_change.unwrap().conversation_id, "g999");
}
