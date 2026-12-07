//! Tests for conversation key ingestion, verification, lookup hooks, and
//! send-problem recovery.

use super::conversation_key_store::rest_conversation_id;
use super::*;
use crate::core::test_support::{frame, Party, SIGNING_KEY_VERSION};
use crate::params::{GroupTitleChangeParams, RecoverSendParams};
use crate::protocol::serialization::{base64_decode, base64_encode};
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
                third_party_app_keys: None,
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

fn key_record_at_seq(
    sender: &Party,
    recipients: &[&Party],
    conversation_id: &str,
    version: &str,
    sequence_id: Option<&str>,
) -> (PreparedConversationChange, ConversationKeyRecord) {
    let pk_inputs: Vec<PublicKeyInput> = recipients.iter().map(|p| public_key_input(p)).collect();
    let params = ConversationKeyChangeParams::new(pk_inputs).with_conversation_id(conversation_id);
    let prepared = sender
        .core
        .prepare_conversation_key_change_with_version(&params, version)
        .unwrap();
    let encoded = encoded_key_change_event(&sender.user_id, &prepared, sequence_id);
    let rec = ConversationKeyRecord::new(version, prepared.conversation_id.as_str(), encoded);
    (prepared, rec)
}

fn key_record(
    sender: &Party,
    recipients: &[&Party],
    conversation_id: &str,
    version: &str,
) -> (PreparedConversationChange, ConversationKeyRecord) {
    key_record_at_seq(sender, recipients, conversation_id, version, Some("1"))
}

#[allow(clippy::too_many_arguments)]
fn pre_v6_key_record(
    sender: &Party,
    recipients: &[&Party],
    conversation_id: &str,
    version: &str,
    sequence_id: Option<&str>,
    sig_version: i32,
    trim_to_recipient: Option<&str>,
    corrupt_sig: bool,
) -> (PreparedConversationChange, ConversationKeyRecord) {
    let pk_inputs: Vec<PublicKeyInput> = recipients.iter().map(|p| public_key_input(p)).collect();
    let params = ConversationKeyChangeParams::new(pk_inputs).with_conversation_id(conversation_id);
    let prepared = sender
        .core
        .prepare_conversation_key_change_with_version(&params, version)
        .unwrap();
    let all_pks: Vec<ThriftParticipantKey> = prepared
        .conversation_participant_keys
        .iter()
        .map(|pk| ThriftParticipantKey {
            user_id: Some(pk.user_id.clone()),
            encrypted_conversation_key: Some(pk.encrypted_conversation_key.clone()),
            public_key_version: Some(pk.public_key_version.clone()),
        })
        .collect();
    let message_id = format!("pre-v6-{version}");
    let mut parts: Vec<&str> = vec![
        "ConversationKeyChangeEvent",
        &message_id,
        &sender.user_id,
        &prepared.conversation_id,
        &prepared.conversation_key_version,
    ];
    for pk in &all_pks {
        if let Some(u) = pk.user_id.as_deref() {
            parts.push(u);
        }
        if let Some(e) = pk.encrypted_conversation_key.as_deref() {
            parts.push(e);
        }
        if let Some(v) = pk.public_key_version.as_deref() {
            parts.push(v);
        }
    }
    let payload = parts.join(",");
    let mut sig = sender.sign(&payload, sig_version);
    if corrupt_sig {
        sig.signature = Some("AAAA".to_string());
    }
    let carried_pks = match trim_to_recipient {
        Some(uid) => all_pks
            .into_iter()
            .filter(|pk| pk.user_id.as_deref() == Some(uid))
            .collect(),
        None => all_pks,
    };
    let event = ThriftEvent {
        sequence_id: sequence_id.map(str::to_string),
        message_id: Some(message_id),
        conversation_id: Some(prepared.conversation_id.clone()),
        sender_id: Some(sender.user_id.clone()),
        created_at_msec: Some("1700000000000".to_string()),
        detail: Some(Detail::ConversationKeyChangeEvent(
            ConversationKeyChangeEvent {
                conversation_key_version: Some(prepared.conversation_key_version.clone()),
                conversation_participant_keys: Some(carried_pks),
                for_key_rotation: None,
                ratchet_tree_change: None,
                third_party_app_keys: None,
            },
        )),
        message_event_signature: Some(sig),
        ..Default::default()
    };
    let rec = ConversationKeyRecord::new(version, prepared.conversation_id.as_str(), frame(&event));
    (prepared, rec)
}

fn message_text(decrypted: &DecryptedEvent) -> Option<&str> {
    match &decrypted.event {
        Event::Message(msg) => msg.text(),
        _ => None,
    }
}

fn message_conversation_id(decrypted: &DecryptedEvent) -> Option<&str> {
    match &decrypted.event {
        Event::Message(msg) => msg.meta.conversation_id.as_deref(),
        _ => None,
    }
}

#[test]
fn add_conversation_keys_verifies_caches_and_enables_send_and_decrypt() {
    let alice = party_with_identity("100");
    let bob = party_with_identity("200");
    bob.core.set_cache_keys(true);

    let (_prepared, rec) = key_record(&bob, &[&alice, &bob], "100-200", "1000");

    alice.core.add_public_keys(&public_key_map(&[&bob]));
    alice.core.add_conversation_keys(&[rec]).unwrap();

    // Alice encrypts without reading history or passing a conversation key.
    let sent = alice
        .core
        .encrypt_message(&EncryptMessageParams::new("100-200", "hello bob"))
        .unwrap();
    assert_eq!(sent.conversation_key_version, "1000");

    // Bob decrypts Alice's message using the same conversation key.
    bob.core.add_public_keys(&public_key_map(&[&alice]));
    let dec = bob
        .core
        .decrypt_events(&DecryptEventsParams::new(vec![sent.event_b64.clone()]));
    assert!(dec.errors.is_empty(), "{:?}", dec.errors);
    assert_eq!(dec.events.len(), 1);
    assert_eq!(message_text(&dec.events[0]), Some("hello bob"));
}

#[test]
fn rest_conversation_id_converts_numeric_one_to_one_only() {
    assert_eq!(rest_conversation_id("100:200"), "100-200");
    assert_eq!(rest_conversation_id("100-200"), "100-200");
    assert_eq!(rest_conversation_id("g123456"), "g123456");
    assert_eq!(rest_conversation_id("g100:200"), "g100:200");
    assert_eq!(rest_conversation_id("100:abc"), "100:abc");
    assert_eq!(rest_conversation_id("100:200:300"), "100:200:300");
    assert_eq!(rest_conversation_id(""), "");
}

#[test]
fn sender_only_cold_cache_fetches_via_hook_with_rest_id() {
    let alice = party_with_identity("100");
    let bob = party_with_identity("200");
    let (_prepared, rec) = key_record(&bob, &[&alice, &bob], "100-200", "2000");

    let calls: KeyFetchCalls = Arc::new(Mutex::new(Vec::new()));
    let calls_ref = calls.clone();
    let rec_clone = rec.clone();
    alice
        .core
        .set_resolve_conversation_keys(Some(Arc::new(move |conv_id, versions| {
            calls_ref
                .lock()
                .unwrap()
                .push((conv_id.to_string(), versions.to_vec()));
            vec![rec_clone.clone()]
        })));
    // Missing signer public key is fetched automatically through resolve_public_keys.
    let bob_pk = public_key_map(&[&bob]);
    alice
        .core
        .set_resolve_public_keys(Some(Arc::new(move |ids| {
            ids.iter()
                .filter_map(|id| bob_pk.get(id).map(|v| (id.clone(), v.clone())))
                .collect()
        })));

    // Cold cache: caller passes canonical colon id, hook receives hyphenated REST A-B.
    let sent1 = alice
        .core
        .encrypt_message(&EncryptMessageParams::new("100:200", "first"))
        .unwrap();
    assert_eq!(sent1.conversation_key_version, "2000");
    assert_eq!(
        *calls.lock().unwrap(),
        vec![("100-200".to_string(), Vec::<String>::new())]
    );

    // Signing and verification stay on the canonical colon form ("100:200").
    bob.core.set_cache_keys(true);
    bob.core.add_public_keys(&public_key_map(&[&alice, &bob]));
    bob.core.add_conversation_keys(&[rec]).unwrap();
    let bob_dec = bob
        .core
        .decrypt_events(&DecryptEventsParams::new(vec![sent1.event_b64.clone()]));
    assert!(bob_dec.errors.is_empty(), "{:?}", bob_dec.errors);
    assert_eq!(bob_dec.events.len(), 1);
    assert_eq!(message_conversation_id(&bob_dec.events[0]), Some("100:200"));
    assert_eq!(message_text(&bob_dec.events[0]), Some("first"));

    // Warm cache: second send does not hit the hook again.
    let sent2 = alice
        .core
        .encrypt_message(&EncryptMessageParams::new("200", "second"))
        .unwrap();
    assert_eq!(sent2.conversation_key_version, "2000");
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[test]
fn group_conversation_id_passes_unchanged_to_hook_and_cold_cache_sends_work() {
    let alice = party_with_identity("100");
    let bob = party_with_identity("200");
    let (p_group, group_rec) = key_record(&bob, &[&alice, &bob], "g900", "7000");
    let (_p_group2, group_rec2) = key_record(&bob, &[&alice, &bob], "g900", "7001");

    alice.core.add_public_keys(&public_key_map(&[&bob]));
    let calls: KeyFetchCalls = Arc::new(Mutex::new(Vec::new()));
    let calls_ref = calls.clone();
    let latest = Arc::new(Mutex::new(group_rec.clone()));
    let latest_ref = latest.clone();
    alice
        .core
        .set_resolve_conversation_keys(Some(Arc::new(move |conv_id, versions| {
            calls_ref
                .lock()
                .unwrap()
                .push((conv_id.to_string(), versions.to_vec()));
            vec![latest_ref.lock().unwrap().clone()]
        })));

    // Cold-cache group reply passes "g900" unchanged to the hook.
    let reply = alice
        .core
        .encrypt_reply(
            &EncryptReplyParams::new("g900", "group reply", "").with_reply_to_sequence_id("seq-1"),
        )
        .unwrap();
    assert_eq!(reply.conversation_key_version, "7000");
    assert_eq!(
        *calls.lock().unwrap(),
        vec![("g900".to_string(), Vec::<String>::new())]
    );

    // Cold-cache group metadata change passes "g900" unchanged.
    calls.lock().unwrap().clear();
    alice.core.set_cache_keys(false);
    alice.core.set_cache_keys(true);
    let title = alice
        .core
        .prepare_group_title_change(&GroupTitleChangeParams::new("g900", "Group Title"))
        .unwrap();
    assert!(!title.encrypted_value.is_empty());
    assert_eq!(
        *calls.lock().unwrap(),
        vec![("g900".to_string(), Vec::<String>::new())]
    );

    // Explicit conversation_key bypasses the hook even on a cold cache.
    calls.lock().unwrap().clear();
    alice.core.set_cache_keys(false);
    alice.core.set_cache_keys(true);
    let explicit = alice
        .core
        .encrypt_message(
            &EncryptMessageParams::new("g900", "explicit key")
                .with_conversation_key(p_group.conversation_key.unwrap().to_bytes(), "7000"),
        )
        .unwrap();
    assert_eq!(explicit.conversation_key_version, "7000");
    assert!(calls.lock().unwrap().is_empty());

    // Group out-of-date recovery passes "g900" unchanged.
    alice
        .core
        .add_conversation_keys(std::slice::from_ref(&group_rec))
        .unwrap();
    *latest.lock().unwrap() = group_rec2;
    let recovery = alice
        .core
        .recover_send(&RecoverSendParams::new(
            "g900",
            SendProblem::ConversationKeyOutOfDate,
        ))
        .unwrap();
    assert_eq!(recovery.action, SendRecoveryAction::Reencrypt);
    assert_eq!(recovery.conversation_key_version, "7001");
    assert_eq!(
        *calls.lock().unwrap(),
        vec![("g900".to_string(), Vec::<String>::new())]
    );

    // Bob's cold decrypt of the group reply passes "g900" + ["7000"] unchanged.
    let bob_calls: KeyFetchCalls = Arc::new(Mutex::new(Vec::new()));
    let bob_calls_ref = bob_calls.clone();
    let group_rec_v7000 = group_rec;
    bob.core.add_public_keys(&public_key_map(&[&alice, &bob]));
    bob.core
        .set_resolve_conversation_keys(Some(Arc::new(move |conv_id, versions| {
            bob_calls_ref
                .lock()
                .unwrap()
                .push((conv_id.to_string(), versions.to_vec()));
            vec![group_rec_v7000.clone()]
        })));
    let dec = bob
        .core
        .decrypt_events(&DecryptEventsParams::new(vec![reply.event_b64]));
    assert!(dec.errors.is_empty(), "{:?}", dec.errors);
    assert_eq!(message_conversation_id(&dec.events[0]), Some("g900"));
    assert_eq!(
        *bob_calls.lock().unwrap(),
        vec![("g900".to_string(), vec!["7000".to_string()])]
    );
}

#[test]
fn decrypt_events_auto_fetches_specific_key_versions_and_handles_partial_and_empty_responses() {
    let alice = party_with_identity("100");
    let bob = party_with_identity("200");
    bob.core.set_cache_keys(true);

    let (p1, rec1) = key_record(&bob, &[&alice, &bob], "100-200", "101");
    let msg1 = bob
        .core
        .encrypt_message(
            &EncryptMessageParams::new("100-200", "under v101")
                .with_conversation_key(p1.conversation_key.unwrap().to_bytes(), "101"),
        )
        .unwrap();
    let (p2, _rec2) = key_record(&bob, &[&alice, &bob], "100-200", "102");
    let msg2 = bob
        .core
        .encrypt_message(
            &EncryptMessageParams::new("100-200", "under v102")
                .with_conversation_key(p2.conversation_key.unwrap().to_bytes(), "102"),
        )
        .unwrap();

    let ev1 = msg1.event_b64.clone();
    let ev2 = msg2.event_b64.clone();

    // Empty add_conversation_keys (200-with-errors) is a no-op.
    alice.core.add_conversation_keys(&[]).unwrap();

    // Hook receives REST id (A-B) + deduplicated missing versions ["101", "102"]
    // and returns only partial records ([rec1], simulating missing v102).
    let calls: KeyFetchCalls = Arc::new(Mutex::new(Vec::new()));
    let calls_ref = calls.clone();
    alice.core.add_public_keys(&public_key_map(&[&bob]));
    alice
        .core
        .set_resolve_conversation_keys(Some(Arc::new(move |conv_id, versions| {
            calls_ref
                .lock()
                .unwrap()
                .push((conv_id.to_string(), versions.to_vec()));
            vec![rec1.clone()]
        })));

    let res = alice
        .core
        .decrypt_events(&DecryptEventsParams::new(vec![ev1.clone(), ev2.clone()]));
    assert_eq!(
        *calls.lock().unwrap(),
        vec![(
            "100-200".to_string(),
            vec!["101".to_string(), "102".to_string()]
        )]
    );
    assert_eq!(res.events.len(), 1);
    assert_eq!(message_text(&res.events[0]), Some("under v101"));
    assert!(res.errors.contains_key(&1));

    // Cooldown prevents re-fetching missing v102 immediately on the next call.
    let res2 = alice
        .core
        .decrypt_events(&DecryptEventsParams::new(vec![ev1, ev2]));
    assert_eq!(calls.lock().unwrap().len(), 1);
    assert_eq!(res2.events.len(), 1);
    assert!(res2.errors.contains_key(&1));
}

#[test]
fn add_conversation_keys_rejects_tampered_mismatched_and_unverified_records_atomically() {
    let alice = party_with_identity("100");
    let bob = party_with_identity("200");
    let mallory = party_with_identity("300");

    let (_p_good, good_rec) = key_record(&bob, &[&alice, &bob], "100-200", "3000");

    // 1. Missing signer public key → error, nothing cached.
    assert!(alice
        .core
        .add_conversation_keys(std::slice::from_ref(&good_rec))
        .is_err());
    assert!(alice
        .core
        .encrypt_message(&EncryptMessageParams::new("100-200", "nope"))
        .is_err());

    alice
        .core
        .add_public_keys(&public_key_map(&[&bob, &mallory]));

    // 2. Outer key_version mismatch → error, nothing cached (even if paired with good record).
    let bad_version = ConversationKeyRecord::new("9999", "100:200", good_rec.encoded_event.clone());
    assert!(alice
        .core
        .add_conversation_keys(&[good_rec.clone(), bad_version])
        .is_err());
    assert!(alice
        .core
        .encrypt_message(&EncryptMessageParams::new("100-200", "still nope"))
        .is_err());

    // 3. Outer conversation_id mismatch → error.
    let bad_conv = ConversationKeyRecord::new("3000", "100:999", good_rec.encoded_event.clone());
    assert!(alice.core.add_conversation_keys(&[bad_conv]).is_err());

    // 4. Tampered bytes in encoded_event → error.
    let mut raw = base64_decode(&good_rec.encoded_event).unwrap();
    let mid = raw.len() / 2;
    raw[mid] ^= 0xff;
    let tampered = ConversationKeyRecord::new("3000", "100:200", base64_encode(&raw));
    assert!(alice.core.add_conversation_keys(&[tampered]).is_err());

    // 5. Not a recipient (encrypted only for bob and mallory) → error.
    let (_p_other, not_for_alice) = key_record(&bob, &[&bob, &mallory], "200-300", "3001");
    assert!(alice.core.add_conversation_keys(&[not_for_alice]).is_err());

    // 6. Malformed base64 / empty encoded_event → error.
    let empty = ConversationKeyRecord::new("3000", "100:200", "");
    assert!(alice.core.add_conversation_keys(&[empty]).is_err());

    // 7. Non-key-change event (MessageCreateEvent) → error.
    let msg_payload = bob
        .core
        .encrypt_message(
            &EncryptMessageParams::new("100-200", "not a key")
                .with_conversation_key(_p_good.conversation_key.unwrap().to_bytes(), "3000"),
        )
        .unwrap();
    let wrong_kind = ConversationKeyRecord::new("3000", "100:200", msg_payload.event_b64);
    assert!(alice.core.add_conversation_keys(&[wrong_kind]).is_err());
}

#[test]
fn recover_send_conversation_key_out_of_date_fetches_newer_key_and_rejects_stale_downgrade() {
    let alice = party_with_identity("100");
    let bob = party_with_identity("200");
    alice.core.add_public_keys(&public_key_map(&[&bob]));

    let (_p1, rec1) = key_record(&bob, &[&alice, &bob], "100-200", "4000");
    let (_p2, rec2) = key_record(&bob, &[&alice, &bob], "100-200", "5000");

    alice
        .core
        .add_conversation_keys(std::slice::from_ref(&rec1))
        .unwrap();

    let stale_err = alice.core.recover_send(
        &RecoverSendParams::new("100-200", SendProblem::ConversationKeyOutOfDate)
            .with_conversation_keys(vec![rec1]),
    );
    assert!(stale_err.is_err());

    let calls: KeyFetchCalls = Arc::new(Mutex::new(Vec::new()));
    let calls_ref = calls.clone();
    alice
        .core
        .set_resolve_conversation_keys(Some(Arc::new(move |conv_id, versions| {
            calls_ref
                .lock()
                .unwrap()
                .push((conv_id.to_string(), versions.to_vec()));
            vec![rec2.clone()]
        })));

    let recovery = alice
        .core
        .recover_send(&RecoverSendParams::new(
            "100-200",
            SendProblem::ConversationKeyOutOfDate,
        ))
        .unwrap();
    assert_eq!(recovery.action, SendRecoveryAction::Reencrypt);
    assert_eq!(recovery.conversation_key_version, "5000");
    assert!(recovery.key_change.is_none());
    assert_eq!(
        *calls.lock().unwrap(),
        vec![("100-200".to_string(), Vec::<String>::new())]
    );

    let sent = alice
        .core
        .encrypt_message(&EncryptMessageParams::new("100-200", "retry"))
        .unwrap();
    assert_eq!(sent.conversation_key_version, "5000");
}

#[test]
fn recover_send_recipient_key_changed_refreshes_public_keys_and_rotates() {
    let alice = party_with_identity("100");
    let bob_v1 = party_with_version("200", "1");
    let bob_v2 = party_with_version("200", "2");

    alice
        .core
        .add_public_keys(&public_key_map(&[&alice, &bob_v1]));

    let fetched_users: Arc<Mutex<Vec<Vec<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let fetched_ref = fetched_users.clone();
    let fresh_pks = public_key_map(&[&alice, &bob_v2]);
    alice
        .core
        .set_resolve_public_keys(Some(Arc::new(move |ids| {
            fetched_ref.lock().unwrap().push(ids.to_vec());
            ids.iter()
                .filter_map(|id| fresh_pks.get(id).map(|v| (id.clone(), v.clone())))
                .collect()
        })));

    let recovery = alice
        .core
        .recover_send_with_version(
            &RecoverSendParams::new("100-200", SendProblem::RecipientKeyChanged),
            "6000",
        )
        .unwrap();
    assert_eq!(recovery.action, SendRecoveryAction::RotateKey);
    assert_eq!(recovery.conversation_key_version, "6000");
    let kc = recovery.key_change.expect("expected rotated key_change");
    assert_eq!(kc.conversation_id, "100:200");
    assert_eq!(kc.conversation_key_version, "6000");
    assert!(kc
        .conversation_participant_keys
        .iter()
        .any(|pk| pk.user_id == "200" && pk.public_key_version == "2"));
    assert_eq!(fetched_users.lock().unwrap().len(), 1);

    // Alice's cache now holds v6000 and Bob v2 can decrypt the rotated key.
    let sent = alice
        .core
        .encrypt_message(&EncryptMessageParams::new("100-200", "after rotation"))
        .unwrap();
    assert_eq!(sent.conversation_key_version, "6000");

    let kc_event = encoded_key_change_event(&alice.user_id, &kc, Some("20"));
    bob_v2.core.add_public_keys(&public_key_map(&[&alice]));
    let dec = bob_v2
        .core
        .decrypt_events(&DecryptEventsParams::new(vec![kc_event, sent.event_b64]));
    assert!(dec.errors.is_empty(), "{:?}", dec.errors);
    assert_eq!(dec.events.len(), 2);
    assert_eq!(message_text(&dec.events[1]), Some("after rotation"));

    // Group recovery requires member_ids.
    assert!(alice
        .core
        .recover_send_with_version(
            &RecoverSendParams::new("g999", SendProblem::RecipientKeyChanged),
            "6001",
        )
        .is_err());

    let group_recovery = alice
        .core
        .recover_send_with_version(
            &RecoverSendParams::new("g999", SendProblem::RecipientKeyChanged)
                .with_member_ids(vec!["100".into(), "200".into()]),
            "6001",
        )
        .unwrap();
    assert_eq!(group_recovery.action, SendRecoveryAction::RotateKey);
    assert_eq!(group_recovery.conversation_key_version, "6001");
    assert_eq!(group_recovery.key_change.unwrap().conversation_id, "g999");
}

#[test]
fn recover_send_out_of_date_rejects_stale_after_prepared_key_without_mutating_cache() {
    let alice = party_with_identity("100");
    let bob = party_with_identity("200");

    // Prepare a key directly on Alice at version 5000 (populates cache_prepared_key
    // without setting conversation_key_high_water).
    alice.core.set_cache_keys(true);
    alice.core.add_public_keys(&public_key_map(&[&alice, &bob]));
    let prepared = alice
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![]).with_conversation_id("100:200"),
            "5000",
        )
        .unwrap();
    assert_eq!(prepared.conversation_key_version, "5000");

    // Stale version 4000 returned by the server must be rejected and must not
    // pollute the cache with version 4000.
    let (_p4000, stale_rec) = key_record(&bob, &[&alice, &bob], "100:200", "4000");
    let err = alice
        .core
        .recover_send(
            &RecoverSendParams::new("100:200", SendProblem::ConversationKeyOutOfDate)
                .with_conversation_keys(vec![stale_rec]),
        )
        .unwrap_err();
    assert!(
        matches!(err, SdkError::InvalidState(_)),
        "expected InvalidState for stale version 4000 vs prepared 5000, got {err:?}"
    );
    assert!(alice.core.cached_key_for("100:200", "4000").is_none());

    // When cache_keys is off and high_water is 5000, a stale recovery must fail
    // without flipping cache_keys on or storing the stale key.
    let charlie = party_with_identity("100");
    let (_p5000, rec5000) = key_record(&bob, &[&charlie, &bob], "100:200", "5000");
    let (_p4500, rec4500) = key_record(&bob, &[&charlie, &bob], "100:200", "4500");
    charlie.core.add_public_keys(&public_key_map(&[&bob]));
    charlie.core.add_conversation_keys(&[rec5000]).unwrap();
    charlie.core.set_cache_keys(false);

    let err2 = charlie
        .core
        .recover_send(
            &RecoverSendParams::new("100:200", SendProblem::ConversationKeyOutOfDate)
                .with_conversation_keys(vec![rec4500]),
        )
        .unwrap_err();
    assert!(matches!(err2, SdkError::InvalidState(_)));
    assert!(!charlie
        .core
        .cache_keys
        .load(std::sync::atomic::Ordering::Relaxed));
    assert!(charlie.core.cached_key_for("100:200", "4500").is_none());
}

#[test]
fn decrypt_events_isolates_bad_fetched_key_record_per_conversation() {
    let alice = party_with_identity("100");
    let bob = party_with_identity("200");
    let (_p_dm, dm_rec) = key_record(&alice, &[&alice, &bob], "100:200", "8000");
    let (_p_grp, grp_rec) = key_record(&alice, &[&alice, &bob], "g900", "8001");

    alice.core.add_public_keys(&public_key_map(&[&alice, &bob]));
    alice
        .core
        .add_conversation_keys(&[dm_rec.clone(), grp_rec.clone()])
        .unwrap();
    let dm_msg = alice
        .core
        .encrypt_message(&EncryptMessageParams::new("100:200", "dm ok"))
        .unwrap();
    let grp_msg = alice
        .core
        .encrypt_message(&EncryptMessageParams::new("g900", "grp bad"))
        .unwrap();

    let mut bad_grp_rec = grp_rec;
    bad_grp_rec.encoded_event = "AAAA".to_string();

    bob.core.add_public_keys(&public_key_map(&[&alice, &bob]));
    bob.core
        .set_resolve_conversation_keys(Some(Arc::new(move |conv_id, _versions| {
            if conv_id == "100-200" {
                vec![dm_rec.clone()]
            } else if conv_id == "g900" {
                vec![bad_grp_rec.clone()]
            } else {
                Vec::new()
            }
        })));

    let dec = bob.core.decrypt_events(&DecryptEventsParams::new(vec![
        dm_msg.event_b64,
        grp_msg.event_b64,
    ]));
    assert_eq!(dec.events.len(), 1);
    assert_eq!(message_conversation_id(&dec.events[0]), Some("100:200"));
    assert_eq!(message_text(&dec.events[0]), Some("dm ok"));
    assert!(dec.errors.contains_key(&1));
}

#[test]
fn historical_pre_v6_group_key_decrypts_backfill_but_never_enables_send_or_recovery() {
    let alice = party_with_identity("100");
    let bob = party_with_identity("200");

    // Trimmed pre-v6 group key change (only Bob's participant entry remains).
    let (p_old, old_rec) = pre_v6_key_record(
        &alice,
        &[&alice, &bob],
        "g777",
        "1000",
        Some("50"),
        5,
        Some("200"),
        false,
    );
    let old_msg = alice
        .core
        .encrypt_message(
            &EncryptMessageParams::new("g777", "historical group msg")
                .with_conversation_key(p_old.conversation_key.unwrap().to_bytes(), "1000"),
        )
        .unwrap();

    bob.core.add_public_keys(&public_key_map(&[&alice]));
    let old_rec_for_hook = old_rec.clone();
    bob.core
        .set_resolve_conversation_keys(Some(Arc::new(move |conv_id, versions| {
            if conv_id == "g777" && (versions.is_empty() || versions.iter().any(|v| v == "1000")) {
                vec![old_rec_for_hook.clone()]
            } else {
                Vec::new()
            }
        })));

    let dec = bob
        .core
        .decrypt_events(&DecryptEventsParams::new(vec![old_msg.event_b64.clone()]));
    assert!(dec.errors.is_empty(), "{:?}", dec.errors);
    assert_eq!(dec.events.len(), 1);
    assert_eq!(message_text(&dec.events[0]), Some("historical group msg"));

    // Pre-v6 keys are decrypt-only and must never be used for sending or recover_send.
    assert!(bob
        .core
        .encrypt_message(&EncryptMessageParams::new("g777", "must not use v5"))
        .is_err());
    let recover_err = bob
        .core
        .recover_send(
            &RecoverSendParams::new("g777", SendProblem::ConversationKeyOutOfDate)
                .with_conversation_keys(vec![old_rec.clone()]),
        )
        .unwrap_err();
    assert!(matches!(
        recover_err,
        SdkError::Crypto(CryptoError::VerificationFailed(_))
    ));

    // After a verified v6+ key at sequence 100, older-sequence backfill (50) is
    // accepted while a newer-sequence pre-v6 key (101) is rejected as a downgrade.
    let bob2 = party_with_identity("200");
    bob2.core.add_public_keys(&public_key_map(&[&alice]));
    let (_p_v6, v6_rec) = key_record_at_seq(&alice, &[&alice, &bob2], "g777", "2000", Some("100"));
    bob2.core
        .add_conversation_keys(std::slice::from_ref(&v6_rec))
        .unwrap();

    let (_p_backfill, backfill_rec) = pre_v6_key_record(
        &alice,
        &[&alice, &bob2],
        "g777",
        "1000",
        Some("50"),
        5,
        Some("200"),
        false,
    );
    bob2.core.add_conversation_keys(&[backfill_rec]).unwrap();
    assert!(bob2.core.cached_key_for("g777", "1000").is_some());

    let (_p_downgrade, downgrade_rec) = pre_v6_key_record(
        &alice,
        &[&alice, &bob2],
        "g777",
        "3000",
        Some("101"),
        5,
        Some("200"),
        false,
    );
    let err = bob2
        .core
        .add_conversation_keys(&[downgrade_rec])
        .unwrap_err();
    assert!(matches!(
        err,
        SdkError::Crypto(CryptoError::VerificationFailed(_))
    ));
    assert!(bob2.core.cached_key_for("g777", "3000").is_none());

    // A pre-v6 key without sequence_id cannot bypass an established v6+ floor.
    let (_p_noseq, noseq_rec) = pre_v6_key_record(
        &alice,
        &[&alice, &bob2],
        "g777",
        "3001",
        None,
        5,
        Some("200"),
        false,
    );
    let err_noseq = bob2.core.add_conversation_keys(&[noseq_rec]).unwrap_err();
    assert!(matches!(
        err_noseq,
        SdkError::Crypto(CryptoError::VerificationFailed(_))
    ));
}

#[test]
fn historical_pre_v6_one_to_one_verifies_signature_and_enforces_floor() {
    let alice = party_with_identity("100");
    let bob = party_with_identity("200");
    bob.core.add_public_keys(&public_key_map(&[&alice]));

    // Invalid pre-v6 signature on a 1:1 key change is rejected.
    let (_p_bad, bad_v5) = pre_v6_key_record(
        &alice,
        &[&alice, &bob],
        "100:200",
        "1000",
        Some("50"),
        5,
        None,
        true,
    );
    let bad_err = bob.core.add_conversation_keys(&[bad_v5]).unwrap_err();
    assert!(matches!(
        bad_err,
        SdkError::Crypto(CryptoError::VerificationFailed(_))
    ));

    // Inline verified v6+ key at sequence 100 establishes the downgrade floor.
    let (_p_v6, v6_rec) =
        key_record_at_seq(&alice, &[&alice, &bob], "100:200", "2000", Some("100"));
    bob.core.set_cache_keys(true);
    let dec_v6 = bob
        .core
        .decrypt_events(&DecryptEventsParams::new(vec![v6_rec
            .encoded_event
            .clone()]));
    assert!(dec_v6.errors.is_empty(), "{:?}", dec_v6.errors);

    // Valid pre-v6 1:1 backfill at sequence 50 is accepted for decryption only.
    let (p_v5, valid_v5) = pre_v6_key_record(
        &alice,
        &[&alice, &bob],
        "100:200",
        "1000",
        Some("50"),
        5,
        None,
        false,
    );
    let old_dm = alice
        .core
        .encrypt_message(
            &EncryptMessageParams::new("100:200", "old dm")
                .with_conversation_key(p_v5.conversation_key.unwrap().to_bytes(), "1000"),
        )
        .unwrap();
    bob.core.add_conversation_keys(&[valid_v5]).unwrap();
    let dec_old = bob
        .core
        .decrypt_events(&DecryptEventsParams::new(vec![old_dm.event_b64]));
    assert!(dec_old.errors.is_empty(), "{:?}", dec_old.errors);
    assert_eq!(message_text(&dec_old.events[0]), Some("old dm"));

    // Newer-sequence pre-v6 1:1 key at sequence 101 is rejected as a downgrade.
    let (_p_down, downgrade_v5) = pre_v6_key_record(
        &alice,
        &[&alice, &bob],
        "100:200",
        "3000",
        Some("101"),
        5,
        None,
        false,
    );
    let down_err = bob.core.add_conversation_keys(&[downgrade_v5]).unwrap_err();
    assert!(matches!(
        down_err,
        SdkError::Crypto(CryptoError::VerificationFailed(_))
    ));
    assert!(bob.core.cached_key_for("100:200", "3000").is_none());

    // Batch ordering ([newer v5, older v6]) cannot bypass the floor either.
    let bob3 = party_with_identity("200");
    bob3.core.add_public_keys(&public_key_map(&[&alice]));
    let (_p_v6_3, v6_rec_3) =
        key_record_at_seq(&alice, &[&alice, &bob3], "100:200", "2000", Some("100"));
    let (_p_down_3, down_rec_3) = pre_v6_key_record(
        &alice,
        &[&alice, &bob3],
        "100:200",
        "3000",
        Some("101"),
        5,
        None,
        false,
    );
    let batch_err = bob3
        .core
        .add_conversation_keys(&[down_rec_3, v6_rec_3])
        .unwrap_err();
    assert!(matches!(
        batch_err,
        SdkError::Crypto(CryptoError::VerificationFailed(_))
    ));
    assert!(bob3.core.cached_key_for("100:200", "3000").is_none());
    assert!(bob3.core.cached_key_for("100:200", "2000").is_none());
}
