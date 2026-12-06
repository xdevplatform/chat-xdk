//! Other users' public keys: the signing keys a batch reports missing, the
//! records `add_public_keys` stores, the lookups that are not repeated at
//! once, the keys prepare calls read from the store, and the hook.

use super::key_change_signers::{message_texts, recipient, Group, ENFORCED_SEQUENCE, GROUP};
use super::*;
use crate::core::test_support::{frame, Party, SIGNING_KEY_VERSION};
use crate::params::GroupMembersRemoveParams;
use std::sync::{Arc, Mutex};

/// The record the X API returns for `party`'s keys.
fn record(party: &Party) -> PublicKeyRecord {
    PublicKeyRecord::new(
        SIGNING_KEY_VERSION,
        party.entry.identity_public_key.as_str(),
        party.entry.public_key.as_str(),
        party.entry.identity_public_key_signature.as_str(),
    )
}

/// The records of `parties`, by user id.
fn records(parties: &[&Party]) -> HashMap<String, Vec<PublicKeyRecord>> {
    parties
        .iter()
        .map(|party| (party.user_id.clone(), vec![record(party)]))
        .collect()
}

fn user_ids(parties: &[&Party]) -> Vec<String> {
    parties.iter().map(|party| party.user_id.clone()).collect()
}

fn with_identity(user_id: &str) -> Party {
    let party = Party::new(user_id);
    party
        .core
        .set_identity(&SetIdentityParams::new(user_id, SIGNING_KEY_VERSION))
        .unwrap();
    party
}

/// The users a prepared change encrypted its key to, sorted.
fn recipients(prepared: &PreparedConversationChange) -> Vec<String> {
    let mut ids: Vec<String> = prepared
        .conversation_participant_keys
        .iter()
        .map(|key| key.user_id.clone())
        .collect();
    ids.sort();
    ids
}

/// A hook that answers from `directory`, and the user ids of each call it
/// gets.
fn hook(
    directory: HashMap<String, Vec<PublicKeyRecord>>,
) -> (ResolvePublicKeys, Arc<Mutex<Vec<Vec<String>>>>) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&calls);
    let resolve: ResolvePublicKeys = Arc::new(
        move |user_ids: &[String]| -> HashMap<String, Vec<PublicKeyRecord>> {
            seen.lock().unwrap().push(user_ids.to_vec());
            user_ids
                .iter()
                .filter_map(|id| directory.get(id).map(|found| (id.clone(), found.clone())))
                .collect()
        },
    );
    (resolve, calls)
}

#[test]
fn missing_signing_keys_lists_each_event_whose_senders_key_was_not_given() {
    let group = Group::new();
    let (change, message) = group.page(ENFORCED_SEQUENCE);
    let change = frame(&change);
    let bot = &group.bot.core;

    let result = bot.decrypt_events_with(&[&change, &message], &[]);
    assert_eq!(
        result.missing_signing_keys,
        [
            (0, MissingSigningKey::new("5001", "1")),
            (1, MissingSigningKey::new("5002", "1")),
        ]
        .into()
    );
    assert_eq!(bot.missing_public_keys(&result), ["5001", "5002"]);

    // With the member's keys given, only the admin's is missing.
    let member_keys = std::slice::from_ref(&group.member.entry);
    let result = bot.decrypt_events_with(&[&change, &message], member_keys);
    assert_eq!(
        result.missing_signing_keys,
        [(0, MissingSigningKey::new("5001", "1"))].into()
    );

    // A key that was given and rejected is not missing.
    let mut unbound = group.admin.entry.clone();
    unbound.identity_public_key_signature =
        group.member.entry.identity_public_key_signature.clone();
    let result =
        bot.decrypt_events_with(&[&change, &message], &[unbound, group.member.entry.clone()]);
    assert!(result.missing_signing_keys.is_empty());
    assert_eq!(result.rejected_signing_keys.len(), 1);

    // An event that is returned unverified is listed too.
    bot.set_reject_unverified(false);
    let result = bot.decrypt_events_with(&[&message], &[]);
    assert_eq!(
        result.missing_signing_keys,
        [(0, MissingSigningKey::new("5002", "1"))].into()
    );
}

#[test]
fn add_public_keys_stores_the_records_the_api_returns() {
    let group = Group::new();
    let (change, message) = group.page(ENFORCED_SEQUENCE);
    let change = frame(&change);
    let bot = &group.bot.core;

    // A record without its signing key is left out.
    let mut partial = record(&group.admin);
    partial.signing_public_key.clear();
    bot.add_public_keys(&[("5001".to_string(), vec![partial])].into());
    let result = bot.decrypt_events_with(&[&change, &message], &[]);
    assert!(result.events.is_empty());

    bot.add_public_keys(&records(&[&group.admin, &group.member]));
    let result = bot.decrypt_events_with(&[&change, &message], &[]);
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert!(result.missing_signing_keys.is_empty());
    assert_eq!(message_texts(&result), ["hello group"]);
}

#[test]
fn a_lookup_that_brought_no_key_is_not_repeated_until_the_retry_time() {
    let group = Group::new();
    let (change, message) = group.page(ENFORCED_SEQUENCE);
    let change = frame(&change);
    let bot = &group.bot.core;

    let result = bot.decrypt_events_with(&[&change, &message], &[]);
    assert_eq!(bot.missing_public_keys(&result), ["5001", "5002"]);
    // Nothing was added: neither key is asked for again.
    assert!(bot.missing_public_keys(&result).is_empty());

    // The admin's keys arrive; the member's lookup found nothing.
    bot.add_public_keys(&records(&[&group.admin]));
    let result = bot.decrypt_events_with(&[&change, &message], &[]);
    assert_eq!(result.missing_signing_keys.len(), 1);
    assert!(bot.missing_public_keys(&result).is_empty());

    // A key version of the member not asked for before is asked for at once.
    let newer = [MissingSigningKey::new("5002", "2")];
    assert_eq!(bot.missing_public_keys_among(&newer), ["5002"]);

    // A remembered lookup is repeated once the retry time has passed.
    let need = || vec![("5009".to_string(), Some("1".to_string()))];
    assert_eq!(bot.users_to_look_up_at(need(), 1_000), ["5009"]);
    assert!(bot
        .users_to_look_up_at(need(), 1_000 + PUBLIC_KEYS_RETRY_MS - 1)
        .is_empty());
    assert_eq!(
        bot.users_to_look_up_at(need(), 1_000 + PUBLIC_KEYS_RETRY_MS),
        ["5009"]
    );
}

#[test]
fn decrypt_events_fetches_missing_keys_through_the_hook_and_decrypts_once_more() {
    let group = Group::new();
    let (change, message) = group.page(ENFORCED_SEQUENCE);
    let events = vec![frame(&change), message];
    let bot = &group.bot.core;
    bot.set_identity(&SetIdentityParams::new("5003", SIGNING_KEY_VERSION))
        .unwrap();
    let (resolve, calls) = hook(records(&[&group.admin, &group.member]));
    bot.set_resolve_public_keys(Some(resolve));

    let result = bot.decrypt_events(&DecryptEventsParams::new(events.clone()));
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert!(result.missing_signing_keys.is_empty());
    assert_eq!(message_texts(&result), ["hello group"]);
    assert_eq!(*calls.lock().unwrap(), [["5001", "5002"]]);

    // Setting a hook turned the key cache on: a send finds the verified key.
    let payload = bot
        .encrypt_message(&crate::EncryptMessageParams::new(GROUP, "hi"))
        .unwrap();
    assert_eq!(payload.conversation_key_version, "3001");

    // The keys are stored: the next batch needs no lookup.
    bot.decrypt_events(&DecryptEventsParams::new(events));
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[test]
fn the_hook_is_not_called_for_keys_that_were_passed_or_that_it_could_not_find() {
    let group = Group::new();
    let (change, message) = group.page(ENFORCED_SEQUENCE);
    let events = vec![frame(&change), message];
    let bot = &group.bot.core;
    // The hook knows the admin alone.
    let (resolve, calls) = hook(records(&[&group.admin]));
    bot.set_resolve_public_keys(Some(resolve));

    // Signing keys that are passed are what the call verifies with.
    let passed = DecryptEventsParams::new(events.clone())
        .with_signing_keys(vec![group.member.entry.clone()]);
    let result = bot.decrypt_events(&passed);
    assert_eq!(result.missing_signing_keys.len(), 1);
    assert!(calls.lock().unwrap().is_empty());

    // The member's keys are not found: the result says so, and the next
    // call does not ask again.
    let result = bot.decrypt_events(&DecryptEventsParams::new(events.clone()));
    assert_eq!(
        result.missing_signing_keys,
        [(1, MissingSigningKey::new("5002", "1"))].into()
    );
    assert_eq!(*calls.lock().unwrap(), [["5001", "5002"]]);
    bot.decrypt_events(&DecryptEventsParams::new(events));
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[test]
fn prepare_calls_take_public_keys_from_the_store_when_none_are_passed() {
    let admin = with_identity("5001");
    let member = Party::new("5002");
    let joiner = Party::new("5004");
    admin
        .core
        .add_public_keys(&records(&[&admin, &member, &joiner]));

    let created = admin
        .core
        .prepare_group_create_with_version(
            &GroupCreateParams::new(
                Vec::new(),
                GROUP,
                user_ids(&[&admin, &member]),
                user_ids(&[&admin]),
            ),
            "4001",
        )
        .unwrap();
    assert_eq!(recipients(&created), ["5001", "5002"]);
    // The member decrypts the key the create holds for it.
    let for_member = created
        .conversation_participant_keys
        .iter()
        .find(|key| key.user_id == "5002")
        .unwrap();
    let key = member
        .core
        .decrypt_conversation_key(&for_member.encrypted_conversation_key)
        .unwrap();
    assert_eq!(
        key.to_bytes(),
        created.conversation_key.as_ref().unwrap().to_bytes()
    );

    let added = admin
        .core
        .prepare_group_members_change_with_version(
            &GroupMembersChangeParams::new(
                Vec::new(),
                GROUP,
                user_ids(&[&joiner]),
                user_ids(&[&admin, &member]),
                user_ids(&[&admin]),
                Vec::new(),
            ),
            "4002",
        )
        .unwrap();
    assert_eq!(recipients(&added), ["5001", "5002", "5004"]);

    let removed = admin
        .core
        .prepare_group_members_remove_with_version(
            &GroupMembersRemoveParams::new(Vec::new(), GROUP, user_ids(&[&joiner]))
                .with_remaining_member_ids(user_ids(&[&admin, &member])),
            "4003",
        )
        .unwrap();
    assert_eq!(recipients(&removed), ["5001", "5002"]);

    let rotated = admin
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(Vec::new())
                .with_conversation_id(GROUP)
                .with_member_ids(user_ids(&[&admin, &member])),
            "4004",
        )
        .unwrap();
    assert_eq!(recipients(&rotated), ["5001", "5002"]);

    // A one-to-one names its two users by its id, in any form the call
    // takes: here the other user's id alone.
    let direct = admin
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(Vec::new()).with_conversation_id("5002"),
            "4005",
        )
        .unwrap();
    assert_eq!(direct.conversation_id, "5001:5002");
    assert_eq!(recipients(&direct), ["5001", "5002"]);
}

#[test]
fn prepare_calls_say_whose_public_keys_the_store_lacks() {
    let admin = with_identity("5001");
    let member = Party::new("5002");
    admin.core.add_public_keys(&records(&[&admin]));
    // A key whose identity binding does not verify is not encrypted to.
    let mut unbound = record(&member);
    unbound.identity_public_key_signature = admin.entry.identity_public_key_signature.clone();
    admin
        .core
        .add_public_keys(&[("5002".to_string(), vec![unbound])].into());

    let params = GroupCreateParams::new(
        Vec::new(),
        GROUP,
        user_ids(&[&admin, &member]),
        user_ids(&[&admin]),
    );
    let err = admin
        .core
        .prepare_group_create_with_version(&params, "4001")
        .unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err:?}");
    assert!(
        err.to_string()
            .contains("public_keys is empty and no public keys are stored for user(s) 5002"),
        "{err}"
    );

    // The call names that user to look up, once.
    let call = KeyChangeCall::GroupCreate(&params);
    assert_eq!(admin.core.missing_public_keys_for(call), ["5002"]);
    assert!(admin.core.missing_public_keys_for(call).is_empty());

    // Without members to read keys for, a call reports its empty public
    // keys as it does without a store.
    let err = admin
        .core
        .prepare_group_members_remove_with_version(
            &GroupMembersRemoveParams::new(Vec::new(), GROUP, vec!["5004".to_string()]),
            "4002",
        )
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("public_keys is empty: pass the public keys of the remaining members"),
        "{err}"
    );
    let err = admin
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(Vec::new()).with_conversation_id(GROUP),
            "4003",
        )
        .unwrap_err()
        .to_string();
    assert!(err.contains("public_keys must not be empty"), "{err}");
}

#[test]
fn the_hook_supplies_the_public_keys_of_prepare_calls_that_pass_none() {
    let admin = with_identity("5001");
    let member = Party::new("5002");
    let (resolve, calls) = hook(records(&[&admin, &member]));
    admin.core.set_resolve_public_keys(Some(resolve));
    let params = GroupCreateParams::new(
        Vec::new(),
        GROUP,
        user_ids(&[&admin, &member]),
        user_ids(&[&admin]),
    );

    let created = admin
        .core
        .prepare_group_create_with_version(&params, "4001")
        .unwrap();
    assert_eq!(recipients(&created), ["5001", "5002"]);
    assert_eq!(*calls.lock().unwrap(), [["5001", "5002"]]);

    // The keys are stored: the next call needs no lookup.
    admin
        .core
        .prepare_group_create_with_version(&params, "4002")
        .unwrap();
    assert_eq!(calls.lock().unwrap().len(), 1);

    // Public keys that are passed are used as they are.
    let stranger = Party::new("5004");
    let passed = GroupCreateParams::new(
        vec![recipient(&admin), recipient(&stranger)],
        GROUP,
        user_ids(&[&admin, &stranger]),
        user_ids(&[&admin]),
    );
    let created = admin
        .core
        .prepare_group_create_with_version(&passed, "4003")
        .unwrap();
    assert_eq!(recipients(&created), ["5001", "5004"]);
    assert_eq!(calls.lock().unwrap().len(), 1);
}

fn connected_app_for(app_owner: &Party, client_app_id: &str) -> ConnectedApp {
    ConnectedApp::new(
        client_app_id,
        app_owner.user_id.as_str(),
        app_owner.entry.identity_public_key.as_str(),
        SIGNING_KEY_VERSION,
        app_owner.entry.public_key.as_str(),
        app_owner.entry.identity_public_key_signature.as_str(),
    )
}

fn app_key_owners(prepared: &PreparedConversationChange) -> Vec<String> {
    prepared
        .connected_app_conversation_keys
        .iter()
        .map(|key| key.user_id.clone())
        .collect()
}

fn decode_key_change_detail(
    prepared: &PreparedConversationChange,
) -> crate::thrift::event::ConversationKeyChangeEvent {
    let action = &prepared.action_signatures[0];
    let mut raw = TBinaryInputProtocol::new(
        Cursor::new(base64_decode(&action.encoded_message_event_detail).unwrap()),
        true,
    );
    let mut protocol = BoundedProtocol::new(&mut raw);
    match ThriftDetail::read_from_in_protocol(&mut protocol).unwrap() {
        ThriftDetail::ConversationKeyChangeEvent(kc) => kc,
        other => panic!("expected ConversationKeyChangeEvent detail, got {other:?}"),
    }
}

fn key_change_event_b64(
    prepared: &PreparedConversationChange,
    sender_id: &str,
    sequence_id: &str,
) -> String {
    let action = &prepared.action_signatures[0];
    let mut raw = TBinaryInputProtocol::new(
        Cursor::new(base64_decode(&action.encoded_message_event_detail).unwrap()),
        true,
    );
    let mut protocol = BoundedProtocol::new(&mut raw);
    let detail = ThriftDetail::read_from_in_protocol(&mut protocol).unwrap();
    let signed = &action.message_event_signature;
    let event = ThriftMessageEvent {
        sequence_id: Some(sequence_id.to_string()),
        message_id: Some(action.message_id.clone()),
        sender_id: Some(sender_id.to_string()),
        conversation_id: Some(prepared.conversation_id.clone()),
        detail: Some(detail),
        message_event_signature: Some(crate::thrift::event::MessageEventSignature {
            signature: Some(signed.signature.clone()),
            public_key_version: Some(signed.public_key_version.clone()),
            signature_version: Some(signed.signature_version.clone()),
            ..Default::default()
        }),
        ..Default::default()
    };
    frame(&event)
}

/// A message sent on `sender`'s behalf by `signer_party` (a connected app
/// owner), carrying `third_party_app_signature` and no direct `signature`.
#[allow(clippy::too_many_arguments)]
fn third_party_signed_message(
    sender_id: &str,
    signer_party: &Party,
    client_app_id: &str,
    owner_user_id: &str,
    conversation_id: &str,
    key: &XChatConversationKey,
    version: &str,
    text: &str,
    embedded_signing_pub_key: Option<&str>,
) -> String {
    let payload = signer_party
        .core
        .encrypt_message(
            &crate::EncryptMessageParams::new(conversation_id, text)
                .with_identity(sender_id, SIGNING_KEY_VERSION)
                .with_conversation_key(key.to_bytes(), version),
        )
        .unwrap();
    let mut event = parse_message_event(&base64_decode(&payload.event_b64).unwrap()).unwrap();
    let orig_sig = event.message_event_signature.take().unwrap();
    event.sequence_id = Some("2100000000000000009".to_string());
    event.message_event_signature = Some(crate::thrift::event::MessageEventSignature {
        signature: None,
        public_key_version: None,
        signature_version: None,
        third_party_app_signature: Some(crate::thrift::event::ThirdPartyAppSignature {
            client_application_id: Some(client_app_id.to_string()),
            owner_user_id: Some(owner_user_id.to_string()),
            signature: orig_sig.signature,
            public_key_version: orig_sig.public_key_version,
            signature_version: orig_sig.signature_version,
            signing_public_key: Some(
                embedded_signing_pub_key
                    .unwrap_or(signer_party.entry.public_key.as_str())
                    .to_string(),
            ),
        }),
        ..Default::default()
    });
    frame(&event)
}

#[test]
fn connected_apps_from_stored_records_and_hook_encrypt_field_6_across_all_prepare_calls() {
    let admin = with_identity("5001");
    let member = Party::new("5002");
    let joiner = Party::new("5004");
    let member_app = Party::new("9001");
    let joiner_app = Party::new("9002");

    let member_record = record(&member)
        .with_connected_apps(vec![connected_app_for(&member_app, "app-1")])
        .with_connected_apps_version("11")
        .with_connected_apps_binding_signature("apps-binding");
    let joiner_record =
        record(&joiner).with_connected_apps(vec![connected_app_for(&joiner_app, "app-2")]);
    let mut directory = HashMap::new();
    directory.insert(admin.user_id.clone(), vec![record(&admin)]);
    directory.insert(member.user_id.clone(), vec![member_record]);
    directory.insert(joiner.user_id.clone(), vec![joiner_record]);

    // 1. resolve_public_keys hook populates stored keys including connected_apps
    //    and carries them through stored_public_keys into prepare_group_create.
    let (resolve, _calls) = hook(directory);
    admin.core.set_resolve_public_keys(Some(resolve));

    let created = admin
        .core
        .prepare_group_create_with_version(
            &GroupCreateParams::new(
                Vec::new(),
                GROUP,
                user_ids(&[&admin, &member]),
                user_ids(&[&admin]),
            ),
            "4101",
        )
        .unwrap();
    assert_eq!(recipients(&created), ["5001", "5002"]);
    assert_eq!(app_key_owners(&created), ["9001"]);

    // Verify wire Thrift field 6 carries the connected-app keys and matches the result.
    let detail = decode_key_change_detail(&created);
    let wire_apps = detail.third_party_app_keys.as_ref().unwrap();
    assert_eq!(wire_apps.len(), 1);
    assert_eq!(wire_apps[0].user_id.as_deref(), Some("9001"));
    assert_eq!(
        wire_apps[0].encrypted_conversation_key.as_deref(),
        Some(
            created.connected_app_conversation_keys[0]
                .encrypted_conversation_key
                .as_str()
        )
    );

    // The app owner decrypts the conversation key via decrypt_conversation_key,
    // extract_conversation_keys, decrypt_event, and decrypt_events.
    let expected_key = created.conversation_key.as_ref().unwrap().to_bytes();
    let decrypted_direct = member_app
        .core
        .decrypt_conversation_key(
            &created.connected_app_conversation_keys[0].encrypted_conversation_key,
        )
        .unwrap();
    assert_eq!(decrypted_direct.to_bytes(), expected_key);

    let kc_event = key_change_event_b64(&created, &admin.user_id, ENFORCED_SEQUENCE);
    let extracted = member_app
        .core
        .extract_conversation_keys(&[kc_event.as_str()]);
    assert_eq!(extracted.keys.get("4101").unwrap().to_bytes(), expected_key);

    let single = member_app
        .core
        .decrypt_event(
            &DecryptEventParams::new(&kc_event, HashMap::new())
                .with_signing_keys(vec![admin.entry.clone()]),
        )
        .unwrap();
    match &single {
        Event::KeyChange(kc) => {
            assert!(kc.verified);
            assert_eq!(kc.connected_app_conversation_keys.len(), 1);
            assert_eq!(kc.connected_app_conversation_keys[0].user_id, "9001");
            assert_eq!(
                kc.find_key_for_user("9001")
                    .unwrap()
                    .encrypted_conversation_key,
                created.connected_app_conversation_keys[0].encrypted_conversation_key
            );
        }
        other => panic!("expected KeyChange event, got {other:?}"),
    }

    let batch = member_app.core.decrypt_events(
        &DecryptEventsParams::new(vec![kc_event]).with_signing_keys(vec![admin.entry.clone()]),
    );
    assert!(batch.errors.is_empty(), "{:?}", batch.errors);
    assert_eq!(
        batch.conversation_keys.keys.get("4101").unwrap().to_bytes(),
        expected_key
    );

    // 2. prepare_group_members_change includes joiner's connected app too.
    let added = admin
        .core
        .prepare_group_members_change_with_version(
            &GroupMembersChangeParams::new(
                Vec::new(),
                GROUP,
                user_ids(&[&joiner]),
                user_ids(&[&admin, &member]),
                user_ids(&[&admin]),
                Vec::new(),
            ),
            "4102",
        )
        .unwrap();
    assert_eq!(recipients(&added), ["5001", "5002", "5004"]);
    assert_eq!(app_key_owners(&added), ["9001", "9002"]);
    assert_eq!(
        joiner_app
            .core
            .decrypt_conversation_key(
                &added.connected_app_conversation_keys[1].encrypted_conversation_key
            )
            .unwrap()
            .to_bytes(),
        added.conversation_key.unwrap().to_bytes()
    );

    // 3. prepare_group_members_remove with slim remaining public_keys keeps
    //    member's stored connected app and drops removed joiner's connected app.
    let removed = admin
        .core
        .prepare_group_members_remove_with_version(
            &GroupMembersRemoveParams::new(
                vec![recipient(&admin), recipient(&member)],
                GROUP,
                user_ids(&[&joiner]),
            ),
            "4103",
        )
        .unwrap();
    assert_eq!(recipients(&removed), ["5001", "5002"]);
    assert_eq!(app_key_owners(&removed), ["9001"]);

    // 4. prepare_conversation_key_change with slim public_keys enriches from
    //    stored connected apps for those users.
    let rotated = admin
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![recipient(&admin), recipient(&member)]),
            "4104",
        )
        .unwrap();
    assert_eq!(recipients(&rotated), ["5001", "5002"]);
    assert_eq!(app_key_owners(&rotated), ["9001"]);
    assert_eq!(
        member_app
            .core
            .decrypt_conversation_key(
                &rotated.connected_app_conversation_keys[0].encrypted_conversation_key
            )
            .unwrap()
            .to_bytes(),
        rotated.conversation_key.unwrap().to_bytes()
    );
}

#[test]
fn connected_apps_slim_input_without_store_explicit_empty_dedup_and_binding_validation() {
    let admin = with_identity("5001");
    let member = Party::new("5002");
    let shared_app = Party::new("9001");

    // Slim input with nothing stored produces no connected_app_conversation_keys
    // and leaves Thrift field 6 unset (None).
    let plain = admin
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![recipient(&admin), recipient(&member)]),
            "4201",
        )
        .unwrap();
    assert!(plain.connected_app_conversation_keys.is_empty());
    assert!(decode_key_change_detail(&plain)
        .third_party_app_keys
        .is_none());

    // Passing connected_apps directly on PublicKeyInput works without add_public_keys,
    // and deduplicates when both participants connect the same app owner.
    let app = connected_app_for(&shared_app, "app-shared");
    let direct = admin
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![
                recipient(&admin).with_connected_apps(vec![app.clone()]),
                recipient(&member).with_connected_apps(vec![app.clone()]),
            ]),
            "4202",
        )
        .unwrap();
    assert_eq!(app_key_owners(&direct), ["9001"]);
    assert_eq!(
        shared_app
            .core
            .decrypt_conversation_key(
                &direct.connected_app_conversation_keys[0].encrypted_conversation_key
            )
            .unwrap()
            .to_bytes(),
        direct.conversation_key.unwrap().to_bytes()
    );

    // Explicit connected_apps: Some(vec![]) does not revive cached connected apps.
    let mut stored = HashMap::new();
    stored.insert(
        member.user_id.clone(),
        vec![record(&member).with_connected_apps(vec![app])],
    );
    admin.core.add_public_keys(&stored);
    let opted_out = admin
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![
                recipient(&admin),
                recipient(&member).with_connected_apps(Vec::new()),
            ]),
            "4203",
        )
        .unwrap();
    assert!(opted_out.connected_app_conversation_keys.is_empty());
    assert!(decode_key_change_detail(&opted_out)
        .third_party_app_keys
        .is_none());

    // Invalid binding signature on an explicit connected app is rejected.
    let mut bad_app = connected_app_for(&shared_app, "app-bad");
    bad_app.identity_public_key_signature = base64_encode(&[0u8; 64]);
    let err = admin
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![
                recipient(&admin),
                recipient(&member).with_connected_apps(vec![bad_app]),
            ]),
            "4204",
        )
        .unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err:?}");
    assert!(err.to_string().contains("Invalid connected app"), "{err}");
}

#[test]
fn decrypt_verifies_third_party_app_signature_using_sender_connected_apps() {
    let sender = Party::new("5001");
    let receiver = with_identity("5002");
    let app_owner = Party::new("9001");
    let attacker = Party::new("9999");

    let app = connected_app_for(&app_owner, "app-42");
    let sender_record = record(&sender).with_connected_apps(vec![app.clone()]);
    let sender_entry = sender.entry.clone().with_connected_apps(vec![app]);

    let prepared = receiver
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![
                recipient(&receiver),
                recipient(&sender)
                    .with_connected_apps(vec![connected_app_for(&app_owner, "app-42")]),
            ]),
            "4301",
        )
        .unwrap();
    let ckey = prepared.conversation_key.clone().unwrap();
    let cid = prepared.conversation_id.clone();
    let kc_event = key_change_event_b64(&prepared, &receiver.user_id, ENFORCED_SEQUENCE);

    let msg_b64 = third_party_signed_message(
        &sender.user_id,
        &app_owner,
        "app-42",
        &app_owner.user_id,
        &cid,
        &ckey,
        "4301",
        "sent by connected app",
        None,
    );

    // 1. Without sender's public keys, decrypt_events reports sender as missing
    //    so a caller or resolve_public_keys hook knows whose record to fetch.
    let mut ckeys = HashMap::new();
    ckeys.insert("4301".to_string(), ckey.clone());
    let missing = receiver.core.decrypt_events(
        &DecryptEventsParams::new(vec![kc_event.clone(), msg_b64.clone()])
            .with_signing_keys(vec![receiver.entry.clone()]),
    );
    assert_eq!(missing.events.len(), 1);
    assert_eq!(receiver.core.missing_public_keys(&missing), ["5001"]);

    // 2. Providing only the app owner's own SigningKeyEntry does NOT authorize
    //    them to sign as sender — authorization must come from sender's connected_apps.
    let unauth = receiver.core.decrypt_event(
        &DecryptEventParams::new(&msg_b64, ckeys.clone())
            .with_signing_keys(vec![app_owner.entry.clone()]),
    );
    assert!(unauth.is_err());

    // 3. Explicit signing_keys containing sender's connected_apps verifies the message.
    let decrypted = receiver
        .core
        .decrypt_event(
            &DecryptEventParams::new(&msg_b64, ckeys.clone())
                .with_signing_keys(vec![sender_entry.clone()]),
        )
        .unwrap();
    match &decrypted {
        Event::Message(msg) => {
            assert!(msg.verified);
            assert_eq!(msg.text(), Some("sent by connected app"));
            assert_eq!(msg.meta.sender_id.as_deref(), Some("5001"));
        }
        other => panic!("expected Message event, got {other:?}"),
    }

    // 4. resolve_public_keys hook supplies sender's record with connected_apps
    //    and verifies decrypt_events automatically when no signing_keys are passed.
    let mut directory = HashMap::new();
    directory.insert(receiver.user_id.clone(), vec![record(&receiver)]);
    directory.insert(sender.user_id.clone(), vec![sender_record]);
    let (resolve, calls) = hook(directory);
    let hook_receiver = Party::new("5005");
    let hook_prepared = receiver
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![
                recipient(&receiver),
                recipient(&hook_receiver),
                recipient(&sender),
            ])
            .with_conversation_id(&cid),
            "4301",
        )
        .unwrap();
    let hook_kc = key_change_event_b64(&hook_prepared, &receiver.user_id, ENFORCED_SEQUENCE);
    let hook_msg = third_party_signed_message(
        &sender.user_id,
        &app_owner,
        "app-42",
        &app_owner.user_id,
        &cid,
        hook_prepared.conversation_key.as_ref().unwrap(),
        "4301",
        "sent by connected app",
        None,
    );
    hook_receiver.core.set_resolve_public_keys(Some(resolve));
    let batch = hook_receiver
        .core
        .decrypt_events(&DecryptEventsParams::new(vec![hook_kc, hook_msg]));
    assert!(batch.errors.is_empty(), "{:?}", batch.errors);
    assert_eq!(message_texts(&batch), ["sent by connected app"]);
    assert_eq!(*calls.lock().unwrap(), [["5002", "5001"]]);

    // 5. Wrong client_application_id is rejected even when signed by app_owner.
    let wrong_app_id = third_party_signed_message(
        &sender.user_id,
        &app_owner,
        "app-wrong",
        &app_owner.user_id,
        &cid,
        &ckey,
        "4301",
        "wrong app id",
        None,
    );
    assert!(receiver
        .core
        .decrypt_event(
            &DecryptEventParams::new(&wrong_app_id, ckeys.clone())
                .with_signing_keys(vec![sender_entry.clone()]),
        )
        .is_err());

    // 6. Forged signature signed by attacker with attacker's signing_public_key
    //    embedded inside ThirdPartyAppSignature is rejected (embedded key never trusted).
    let forged = third_party_signed_message(
        &sender.user_id,
        &attacker,
        "app-42",
        &app_owner.user_id,
        &cid,
        &ckey,
        "4301",
        "forged",
        Some(attacker.entry.public_key.as_str()),
    );
    assert!(receiver
        .core
        .decrypt_event(
            &DecryptEventParams::new(&forged, ckeys).with_signing_keys(vec![sender_entry]),
        )
        .is_err());

    // 7. Connected app with a tampered binding signature is rejected, errors
    //    on the event, and is NOT reported in missing_signing_keys (no retry loop).
    let fresh_receiver = Party::new("5003");
    let mut bad_app = connected_app_for(&app_owner, "app-42");
    bad_app.identity_public_key_signature = base64_encode(&[0u8; 64]);
    let bad_entry = sender.entry.clone().with_connected_apps(vec![bad_app]);
    let fresh_prepared = receiver
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![
                recipient(&receiver),
                recipient(&fresh_receiver),
                recipient(&sender),
            ])
            .with_conversation_id(&cid),
            "4302",
        )
        .unwrap();
    let fresh_kc = key_change_event_b64(&fresh_prepared, &receiver.user_id, ENFORCED_SEQUENCE);
    let fresh_msg = third_party_signed_message(
        &sender.user_id,
        &app_owner,
        "app-42",
        &app_owner.user_id,
        &cid,
        &fresh_prepared.conversation_key.unwrap(),
        "4302",
        "bad binding",
        None,
    );
    let bad_batch = fresh_receiver.core.decrypt_events(
        &DecryptEventsParams::new(vec![fresh_kc, fresh_msg])
            .with_signing_keys(vec![receiver.entry.clone(), bad_entry]),
    );
    assert_eq!(bad_batch.events.len(), 1);
    assert!(bad_batch.missing_signing_keys.is_empty());
    assert!(bad_batch.errors.contains_key(&1));

    // 8. Malformed ThirdPartyAppSignature (empty owner_user_id) rejects
    //    without appearing in missing_signing_keys or triggering a hook fetch.
    let malformed_msg = third_party_signed_message(
        &sender.user_id,
        &app_owner,
        "app-42",
        "",
        &cid,
        &ckey,
        "4301",
        "malformed app sig",
        None,
    );
    let (malformed_resolve, malformed_calls) = hook(HashMap::new());
    let malformed_receiver = Party::new("5006");
    malformed_receiver
        .core
        .set_resolve_public_keys(Some(malformed_resolve));
    let malformed_batch = malformed_receiver.core.decrypt_events(
        &DecryptEventsParams::new(vec![kc_event, malformed_msg])
            .with_signing_keys(vec![receiver.entry.clone()]),
    );
    assert!(malformed_batch.missing_signing_keys.is_empty());
    assert!(malformed_calls.lock().unwrap().is_empty());
    assert!(malformed_batch.errors.contains_key(&1));
}

#[test]
fn connected_apps_disconnect_clears_cache_and_malformed_stored_app_is_skipped() {
    let admin = with_identity("5001");
    let member = Party::new("5002");
    let valid_app_owner = Party::new("9001");

    let valid_app = connected_app_for(&valid_app_owner, "app-valid");
    let mut bad_owner_app = connected_app_for(&valid_app_owner, "app-bad-owner");
    bad_owner_app.owner_id = "9001,injected".to_string();

    let mut records = HashMap::new();
    records.insert(admin.user_id.clone(), vec![record(&admin)]);
    records.insert(
        member.user_id.clone(),
        vec![record(&member).with_connected_apps(vec![bad_owner_app, valid_app])],
    );
    admin.core.add_public_keys(&records);

    // Malformed stored connected app is skipped while valid connected app still gets a key.
    let with_valid = admin
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(Vec::new()).with_conversation_id("5001:5002"),
            "4401",
        )
        .unwrap();
    assert_eq!(app_key_owners(&with_valid), ["9001"]);

    // Updating the user's stored record with no connected apps clears the cache.
    let mut disconnected = HashMap::new();
    disconnected.insert(member.user_id.clone(), vec![record(&member)]);
    admin.core.add_public_keys(&disconnected);

    let after_disconnect = admin
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(Vec::new()).with_conversation_id("5001:5002"),
            "4402",
        )
        .unwrap();
    assert!(after_disconnect.connected_app_conversation_keys.is_empty());
}
