//! Other users' public keys: the signing keys a batch reports missing, the
//! records `add_public_keys` stores, the lookups that are not repeated at
//! once, the keys prepare calls read from the store, and the hook.

use super::key_change_signers::{message_texts, recipient, Group, ENFORCED_SEQUENCE, GROUP};
use super::*;
use crate::core::test_support::{enable_v1_send, frame, Party, SIGNING_KEY_VERSION};
use crate::params::{
    ConversationArchiveParams, ConversationDeleteParams, ConversationMuteParams,
    GroupAdminsAddParams, GroupAdminsRemoveParams, GroupAvatarChangeParams,
    GroupDescriptionChangeParams, GroupInviteDisableParams, GroupInviteEnableParams,
    GroupJoinRejectParams, GroupJoinRequestParams, GroupLeaveParams, GroupMembersRemoveParams,
    GroupTitleChangeParams, MessageTtlChangeParams, MessageTtlRemoveParams, RecoverSendParams,
    ScreenCaptureParams,
};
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
    for action in &prepared.action_signatures {
        let mut raw = TBinaryInputProtocol::new(
            Cursor::new(base64_decode(&action.encoded_message_event_detail).unwrap()),
            true,
        );
        let mut protocol = BoundedProtocol::new(&mut raw);
        if let ThriftDetail::ConversationKeyChangeEvent(kc) =
            ThriftDetail::read_from_in_protocol(&mut protocol).unwrap()
        {
            return kc;
        }
    }
    panic!("no ConversationKeyChangeEvent found in action_signatures");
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
fn connected_apps_encrypted_into_one_to_one_key_change_and_skipped_for_groups_and_self_dm() {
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
    //    and carries them into non-self 1:1 prepare_conversation_key_change.
    let (resolve, _calls) = hook(directory);
    admin.core.set_resolve_public_keys(Some(resolve));

    let one_to_one = admin
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(Vec::new()).with_conversation_id("5001:5002"),
            "4101",
        )
        .unwrap();
    assert_eq!(one_to_one.conversation_id, "5001:5002");
    assert_eq!(recipients(&one_to_one), ["5001", "5002"]);
    assert_eq!(app_key_owners(&one_to_one), ["9001"]);

    // Verify wire Thrift field 6 carries the connected-app keys and matches the result.
    let detail = decode_key_change_detail(&one_to_one);
    let wire_apps = detail.third_party_app_keys.as_ref().unwrap();
    assert_eq!(wire_apps.len(), 1);
    assert_eq!(wire_apps[0].user_id.as_deref(), Some("9001"));
    assert_eq!(
        wire_apps[0].encrypted_conversation_key.as_deref(),
        Some(
            one_to_one.connected_app_conversation_keys[0]
                .encrypted_conversation_key
                .as_str()
        )
    );

    // The app owner decrypts the conversation key via decrypt_conversation_key,
    // extract_conversation_keys, decrypt_event, and decrypt_events.
    let expected_key = one_to_one.conversation_key.as_ref().unwrap().to_bytes();
    let decrypted_direct = member_app
        .core
        .decrypt_conversation_key(
            &one_to_one.connected_app_conversation_keys[0].encrypted_conversation_key,
        )
        .unwrap();
    assert_eq!(decrypted_direct.to_bytes(), expected_key);

    let kc_event = key_change_event_b64(&one_to_one, &admin.user_id, ENFORCED_SEQUENCE);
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
                one_to_one.connected_app_conversation_keys[0].encrypted_conversation_key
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

    // 2. Group creates, member additions, member removals, and group key rotations
    //    omit connected-app copies (groups are not eligible for connected-app keys).
    let created = admin
        .core
        .prepare_group_create_with_version(
            &GroupCreateParams::new(
                Vec::new(),
                GROUP,
                user_ids(&[&admin, &member]),
                user_ids(&[&admin]),
            ),
            "4102",
        )
        .unwrap();
    assert_eq!(recipients(&created), ["5001", "5002"]);
    assert!(created.connected_app_conversation_keys.is_empty());
    assert!(decode_key_change_detail(&created)
        .third_party_app_keys
        .is_none());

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
            "4103",
        )
        .unwrap();
    assert_eq!(recipients(&added), ["5001", "5002", "5004"]);
    assert!(added.connected_app_conversation_keys.is_empty());
    assert!(decode_key_change_detail(&added)
        .third_party_app_keys
        .is_none());

    let removed = admin
        .core
        .prepare_group_members_remove_with_version(
            &GroupMembersRemoveParams::new(
                vec![recipient(&admin), recipient(&member)],
                GROUP,
                user_ids(&[&joiner]),
            ),
            "4104",
        )
        .unwrap();
    assert_eq!(recipients(&removed), ["5001", "5002"]);
    assert!(removed.connected_app_conversation_keys.is_empty());
    assert!(decode_key_change_detail(&removed)
        .third_party_app_keys
        .is_none());

    let group_rotated = admin
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![recipient(&admin), recipient(&member)])
                .with_conversation_id(GROUP),
            "4105",
        )
        .unwrap();
    assert!(group_rotated.connected_app_conversation_keys.is_empty());
    assert!(decode_key_change_detail(&group_rotated)
        .third_party_app_keys
        .is_none());

    // 3. Self-DM omits connected-app keys (self-DMs are not eligible for connected-app keys).
    let self_dm = admin
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![recipient(&admin)
                .with_connected_apps(vec![connected_app_for(&member_app, "app-1")])])
            .with_conversation_id("5001:5001"),
            "4106",
        )
        .unwrap();
    assert_eq!(self_dm.conversation_id, "5001:5001");
    assert!(self_dm.connected_app_conversation_keys.is_empty());
    assert!(decode_key_change_detail(&self_dm)
        .third_party_app_keys
        .is_none());

    // 4. A connected-app owner who is also a participant still gets a
    //    connected_app_conversation_keys entry, alongside other owners.
    let participant_owned = admin
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![
                recipient(&admin).with_connected_apps(vec![connected_app_for(&member, "app-self")]),
                recipient(&member)
                    .with_connected_apps(vec![connected_app_for(&member_app, "app-1")]),
            ]),
            "4107",
        )
        .unwrap();
    assert_eq!(recipients(&participant_owned), ["5001", "5002"]);
    assert_eq!(app_key_owners(&participant_owned), ["5002", "9001"]);
    assert!(participant_owned.skipped_connected_apps.is_empty());
    let thrift_app_owners: Vec<String> = decode_key_change_detail(&participant_owned)
        .third_party_app_keys
        .unwrap()
        .into_iter()
        .map(|key| key.user_id.unwrap())
        .collect();
    assert_eq!(thrift_app_owners, ["5002", "9001"]);
    let ckey = participant_owned
        .conversation_key
        .as_ref()
        .unwrap()
        .to_bytes();
    for (owner, key) in [&member, &member_app]
        .into_iter()
        .zip(&participant_owned.connected_app_conversation_keys)
    {
        assert_eq!(
            owner
                .core
                .decrypt_conversation_key(&key.encrypted_conversation_key)
                .unwrap()
                .to_bytes(),
            ckey
        );
    }

    // 5. prepare_conversation_key_change with slim public_keys enriches from
    //    stored connected apps for those users in a 1:1.
    let rotated = admin
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![recipient(&admin), recipient(&member)]),
            "4108",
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

    // Invalid binding signature on a connected app is skipped (not fatal) and
    // reported identically in skipped_connected_apps on passed-in, stored, and
    // hook paths.
    let mut bad_app = connected_app_for(&shared_app, "app-bad");
    bad_app.identity_public_key_signature = base64_encode(&[0u8; 64]);
    let good_owner = Party::new("9009");
    let good_app = connected_app_for(&good_owner, "app-good");
    let passed_with_bad = admin
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![
                recipient(&admin),
                recipient(&member).with_connected_apps(vec![bad_app.clone(), good_app.clone()]),
            ]),
            "4204",
        )
        .unwrap();
    assert_eq!(passed_with_bad.connected_app_conversation_keys.len(), 1);
    assert_eq!(
        passed_with_bad.connected_app_conversation_keys[0].user_id,
        good_owner.user_id
    );
    assert_eq!(passed_with_bad.skipped_connected_apps.len(), 1);
    assert_eq!(
        passed_with_bad.skipped_connected_apps[0].client_app_id,
        "app-bad"
    );
    assert!(
        !passed_with_bad.skipped_connected_apps[0].reason.is_empty(),
        "skipped reason must be non-empty"
    );

    // Same skip + report via stored add_public_keys path.
    let stored_caller = with_identity(&admin.user_id);
    stored_caller.core.add_public_keys(&HashMap::from([
        (admin.user_id.clone(), vec![record(&admin)]),
        (
            member.user_id.clone(),
            vec![record(&member).with_connected_apps(vec![bad_app.clone(), good_app.clone()])],
        ),
    ]));
    let stored_with_bad = stored_caller
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(Vec::new())
                .with_conversation_id(format!("{}:{}", admin.user_id, member.user_id)),
            "4205",
        )
        .unwrap();
    assert_eq!(stored_with_bad.connected_app_conversation_keys.len(), 1);
    assert_eq!(
        stored_with_bad.skipped_connected_apps,
        passed_with_bad.skipped_connected_apps
    );

    // Same skip + report via resolve_public_keys hook path.
    let hook_caller = with_identity(&admin.user_id);
    let mut hook_dir = HashMap::new();
    hook_dir.insert(admin.user_id.clone(), vec![record(&admin)]);
    hook_dir.insert(
        member.user_id.clone(),
        vec![record(&member).with_connected_apps(vec![bad_app, good_app])],
    );
    let (resolve, _) = hook(hook_dir);
    hook_caller.core.set_resolve_public_keys(Some(resolve));
    let hook_with_bad = hook_caller
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(Vec::new())
                .with_conversation_id(format!("{}:{}", admin.user_id, member.user_id)),
            "4206",
        )
        .unwrap();
    assert_eq!(hook_with_bad.connected_app_conversation_keys.len(), 1);
    assert_eq!(
        hook_with_bad.skipped_connected_apps,
        passed_with_bad.skipped_connected_apps
    );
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

#[test]
fn connected_apps_dedup_selects_latest_owner_key_version() {
    let admin = with_identity("5001");
    let member = Party::new("5002");
    let app_old = Party::new("9001");
    let app_new = Party::new("9001");

    let mut older_app = connected_app_for(&app_old, "app-older");
    older_app.public_key_version = "100".to_string();
    let mut newer_app = connected_app_for(&app_new, "app-newer");
    newer_app.public_key_version = "200".to_string();

    let prepared = admin
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![
                recipient(&admin).with_connected_apps(vec![older_app]),
                recipient(&member).with_connected_apps(vec![newer_app]),
            ]),
            "4405",
        )
        .unwrap();
    assert_eq!(app_key_owners(&prepared), ["9001"]);
    // Only the newer owner key pair can decrypt the conversation key copy.
    assert_eq!(
        app_new
            .core
            .decrypt_conversation_key(
                &prepared.connected_app_conversation_keys[0].encrypted_conversation_key
            )
            .unwrap()
            .to_bytes(),
        prepared.conversation_key.unwrap().to_bytes()
    );
    assert!(app_old
        .core
        .decrypt_conversation_key(
            &prepared.connected_app_conversation_keys[0].encrypted_conversation_key
        )
        .is_err());
}

#[test]
fn connected_apps_owned_by_a_participant_get_a_key_for_the_owner() {
    let owner = with_identity("5001");
    let member = Party::new("5002");
    let owner_app = || connected_app_for(&owner, "app-owned");

    let prepare = |owner_apps: Vec<ConnectedApp>, member_apps: Vec<ConnectedApp>, version| {
        let mut directory = HashMap::new();
        directory.insert(
            owner.user_id.clone(),
            vec![record(&owner).with_connected_apps(owner_apps)],
        );
        directory.insert(
            member.user_id.clone(),
            vec![record(&member).with_connected_apps(member_apps)],
        );
        owner.core.add_public_keys(&directory);
        owner
            .core
            .prepare_conversation_key_change_with_version(
                &ConversationKeyChangeParams::new(Vec::new()).with_conversation_id("5001:5002"),
                version,
            )
            .unwrap()
    };

    // The sender's own record lists the app it owns.
    let sender_owned = prepare(vec![owner_app()], Vec::new(), "4501");
    // The recipient authorized an app the sender owns.
    let recipient_authorized = prepare(Vec::new(), vec![owner_app()], "4502");
    // Both participants list the sender's app: one entry per owner.
    let both = prepare(vec![owner_app()], vec![owner_app()], "4503");
    for prepared in [&sender_owned, &recipient_authorized, &both] {
        assert_eq!(recipients(prepared), ["5001", "5002"]);
        assert_eq!(app_key_owners(prepared), ["5001"]);
        assert!(prepared.skipped_connected_apps.is_empty());
        let wire_apps = decode_key_change_detail(prepared)
            .third_party_app_keys
            .unwrap();
        assert_eq!(wire_apps.len(), 1);
        assert_eq!(wire_apps[0].user_id.as_deref(), Some("5001"));
        assert_eq!(
            owner
                .core
                .decrypt_conversation_key(
                    &prepared.connected_app_conversation_keys[0].encrypted_conversation_key
                )
                .unwrap()
                .to_bytes(),
            prepared.conversation_key.as_ref().unwrap().to_bytes()
        );
    }

    // The recipient lists an app it owns itself.
    let recipient_owned = prepare(
        Vec::new(),
        vec![connected_app_for(&member, "app-member-owned")],
        "4504",
    );
    assert_eq!(app_key_owners(&recipient_owned), ["5002"]);
    assert!(recipient_owned.skipped_connected_apps.is_empty());

    // The recipient reads the key change carrying the owner's connected-app copy.
    let kc_event = key_change_event_b64(&sender_owned, &owner.user_id, ENFORCED_SEQUENCE);
    let batch = member.core.decrypt_events(
        &DecryptEventsParams::new(vec![kc_event]).with_signing_keys(vec![owner.entry.clone()]),
    );
    assert!(batch.errors.is_empty(), "{:?}", batch.errors);
    assert_eq!(
        batch.conversation_keys.keys.get("4501").unwrap().to_bytes(),
        sender_owned.conversation_key.unwrap().to_bytes()
    );
}

fn decode_wire_event(encoded_b64: &str) -> ThriftMessageEvent {
    ChatCore::parse_event_b64(encoded_b64).unwrap()
}

fn with_sequence_id(encoded_b64: &str, sequence_id: &str) -> String {
    let mut event = decode_wire_event(encoded_b64);
    event.sequence_id = Some(sequence_id.to_string());
    frame(&event)
}

fn read_receipt_event_b64(
    sender_id: &str,
    conversation_id: &str,
    action_sig: &crate::signatures::ActionSignature,
    sequence_id: &str,
) -> String {
    let mut raw = TBinaryInputProtocol::new(
        Cursor::new(base64_decode(&action_sig.encoded_message_event_detail).unwrap()),
        true,
    );
    let mut protocol = BoundedProtocol::new(&mut raw);
    let detail = ThriftDetail::read_from_in_protocol(&mut protocol).unwrap();

    let sig = &action_sig.message_event_signature;
    let third_party = sig.third_party_app_signature.as_ref().map(|app_sig| {
        crate::thrift::event::ThirdPartyAppSignature {
            client_application_id: app_sig.client_application_id.clone(),
            owner_user_id: app_sig.owner_user_id.clone(),
            public_key_version: Some(app_sig.public_key_version.clone()),
            signature_version: Some(app_sig.signature_version.clone()),
            signature: Some(app_sig.signature.clone()),
            signing_public_key: None,
        }
    });
    let mes = crate::thrift::event::MessageEventSignature {
        signature: (!sig.signature.is_empty()).then(|| sig.signature.clone()),
        signature_version: (!sig.signature_version.is_empty())
            .then(|| sig.signature_version.clone()),
        public_key_version: (!sig.public_key_version.is_empty())
            .then(|| sig.public_key_version.clone()),
        signing_public_key: (!sig.signing_public_key.is_empty())
            .then(|| sig.signing_public_key.clone()),
        message_signing_key_info_list: None,
        third_party_app_signature: third_party,
    };
    let event = ThriftMessageEvent {
        message_id: Some(action_sig.message_id.clone()),
        conversation_id: Some(conversation_id.to_string()),
        sender_id: Some(sender_id.to_string()),
        sequence_id: Some(sequence_id.to_string()),
        detail: Some(detail),
        message_event_signature: Some(mes),
        ..Default::default()
    };
    frame(&event)
}

#[test]
fn connected_app_send_round_trips_messages_actions_and_read_receipts() {
    let business = with_identity("5001");
    let customer = with_identity("5002");
    let app_owner = Party::new("9001");
    app_owner
        .core
        .set_identity(
            &SetIdentityParams::new(&app_owner.user_id, SIGNING_KEY_VERSION)
                .with_client_app_id("app-1"),
        )
        .unwrap();
    assert_eq!(app_owner.core.client_app_id().as_deref(), Some("app-1"));

    let app = connected_app_for(&app_owner, "app-1");
    let business_entry = business
        .entry
        .clone()
        .with_connected_apps(vec![app.clone()]);
    let business_record = record(&business).with_connected_apps(vec![app.clone()]);
    let customer_record = record(&customer);

    // Load both participants' public keys into the connected-app session so it
    // can infer which participant authorizes "app-1".
    app_owner.core.add_public_keys(&HashMap::from([
        (business.user_id.clone(), vec![business_record.clone()]),
        (customer.user_id.clone(), vec![customer_record.clone()]),
    ]));

    let prepared = customer
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![
                recipient(&customer),
                recipient(&business).with_connected_apps(vec![app]),
            ]),
            "4501",
        )
        .unwrap();
    let cid = prepared.conversation_id.clone();
    assert_eq!(prepared.rest_conversation_id, "5001-5002");
    assert_eq!(prepared.request_body["conversation_key_version"], "4501");
    assert!(prepared.request_body.get("conversation_key").is_none());
    assert_eq!(
        prepared.request_body["connected_app_conversation_keys"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let ckey = prepared.conversation_key.clone().unwrap();
    let ckey_bytes = ckey.to_bytes().to_vec();
    let kc_event = key_change_event_b64(&prepared, &customer.user_id, ENFORCED_SEQUENCE);

    // Connected app extracts the conversation key from the 1:1 KeyChange event.
    app_owner.core.set_cache_keys(true);
    let extracted = app_owner.core.decrypt_events(
        &DecryptEventsParams::new(vec![kc_event.clone()])
            .with_signing_keys(vec![customer.entry.clone()]),
    );
    assert!(extracted.errors.is_empty(), "{:?}", extracted.errors);
    let app_owner_ckey = extracted.conversation_keys.keys.get("4501").unwrap();
    assert_eq!(app_owner_ckey.to_bytes(), ckey.to_bytes());

    let mut ckeys = HashMap::new();
    ckeys.insert("4501".to_string(), ckey.clone());

    // 1. encrypt_message (v0): sender is inferred as business ("5001"),
    //    signed by app_owner ("9001"), and request_body is ready to POST.
    let encrypted = app_owner
        .core
        .encrypt_message(
            &EncryptMessageParams::new(&cid, "hello from connected app for business")
                .with_conversation_key(ckey_bytes.clone(), "4501"),
        )
        .unwrap();
    assert_eq!(encrypted.rest_conversation_id, "5001-5002");
    assert_eq!(encrypted.request_body["message_id"], encrypted.message_id);
    assert_eq!(
        encrypted.request_body["encoded_message_create_event"],
        encrypted.encoded_message_create_event
    );
    assert_eq!(
        encrypted.request_body["encoded_message_event_signature"],
        encrypted.encoded_message_event_signature
    );
    assert_eq!(encrypted.request_body["xdk_version"], encrypted.xdk_version);

    let wire = decode_wire_event(&encrypted.event_b64);
    assert_eq!(wire.sender_id.as_deref(), Some("5001"));
    let mes = wire.message_event_signature.as_ref().unwrap();
    assert!(mes.signature.is_none());
    assert!(mes.signature_version.is_none());
    assert!(mes.public_key_version.is_none());
    assert!(mes.signing_public_key.is_none());
    let tp = mes.third_party_app_signature.as_ref().unwrap();
    assert_eq!(tp.client_application_id.as_deref(), Some("app-1"));
    assert_eq!(tp.owner_user_id.as_deref(), Some("9001"));
    assert_eq!(tp.public_key_version.as_deref(), Some(SIGNING_KEY_VERSION));
    assert_eq!(tp.signature_version.as_deref(), Some("10"));
    assert!(!tp.signature.as_deref().unwrap_or("").is_empty());
    assert!(tp.signing_public_key.is_none());

    let delivered = with_sequence_id(&encrypted.event_b64, ENFORCED_SEQUENCE);
    let decrypted = customer
        .core
        .decrypt_event(
            &DecryptEventParams::new(&delivered, ckeys.clone())
                .with_signing_keys(vec![business_entry.clone()]),
        )
        .unwrap();
    match &decrypted {
        Event::Message(msg) => {
            assert!(msg.verified);
            assert_eq!(msg.meta.sender_id.as_deref(), Some("5001"));
            assert_eq!(msg.text(), Some("hello from connected app for business"));
        }
        other => panic!("expected Message, got {other:?}"),
    }

    // 2. encrypt_reply, encrypt_forward, encrypt_add_reaction, encrypt_remove_reaction,
    //    and encrypt_edit all infer the business sender without any per-send app param.
    let reply = app_owner
        .core
        .encrypt_reply(
            &EncryptReplyParams::new(&cid, "reply as business", &delivered)
                .with_conversation_key(ckey_bytes.clone(), "4501"),
        )
        .unwrap();
    let forward = app_owner
        .core
        .encrypt_forward(
            &EncryptForwardParams::new(&cid, "forwarded as business")
                .with_conversation_key(ckey_bytes.clone(), "4501"),
        )
        .unwrap();
    let add_rxn = app_owner
        .core
        .encrypt_add_reaction(
            &EncryptReactionParams::new(&delivered, "👍")
                .with_conversation_key(ckey_bytes.clone(), "4501"),
        )
        .unwrap();
    let rem_rxn = app_owner
        .core
        .encrypt_remove_reaction(
            &EncryptReactionParams::new(&delivered, "👍")
                .with_conversation_key(ckey_bytes.clone(), "4501"),
        )
        .unwrap();
    let edit = app_owner
        .core
        .encrypt_edit(
            &EncryptEditParams::new(&delivered, "edited as business")
                .with_conversation_key(ckey_bytes.clone(), "4501"),
        )
        .unwrap();

    let delivered_reply = with_sequence_id(&reply.event_b64, ENFORCED_SEQUENCE);
    let reply_ev = customer
        .core
        .decrypt_event(
            &DecryptEventParams::new(&delivered_reply, ckeys.clone())
                .with_signing_keys(vec![business_entry.clone()]),
        )
        .expect("reply failed to decrypt");
    match reply_ev {
        Event::Message(msg) => {
            assert!(msg.verified, "reply should be verified");
            assert_eq!(msg.meta.sender_id.as_deref(), Some("5001"));
            assert_eq!(msg.text(), Some("reply as business"));
        }
        other => panic!("reply: expected Message, got {other:?}"),
    }

    for (label, encoded) in [
        ("forward", &forward.event_b64),
        ("add_reaction", &add_rxn.event_b64),
        ("remove_reaction", &rem_rxn.event_b64),
        ("edit", &edit.event_b64),
    ] {
        let delivered_ev = with_sequence_id(encoded, ENFORCED_SEQUENCE);
        let ev = customer
            .core
            .decrypt_event(
                &DecryptEventParams::new(&delivered_ev, ckeys.clone())
                    .with_signing_keys(vec![business_entry.clone()]),
            )
            .unwrap_or_else(|e| panic!("{label} failed to decrypt: {e}"));
        match ev {
            Event::Message(msg) => {
                assert!(msg.verified, "{label} should be verified");
                assert_eq!(msg.meta.sender_id.as_deref(), Some("5001"));
            }
            other => panic!("{label}: expected Message, got {other:?}"),
        }
    }

    // 3. prepare_mark_conversation_read leaves all outer signature fields
    //    empty/omitted, places the signature exclusively in
    //    third_party_app_signature (without signing_public_key), and
    //    round-trips through decrypt_event.
    let read_action = app_owner
        .core
        .prepare_mark_conversation_read(&MarkConversationReadParams::new(&cid, ENFORCED_SEQUENCE))
        .unwrap();
    assert_eq!(read_action.rest_conversation_id, "5001-5002");
    assert_eq!(
        read_action.request_body["action_signatures"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let read_sig = &read_action.action_signatures[0];
    let app_read_sig = read_sig
        .message_event_signature
        .third_party_app_signature
        .as_ref()
        .expect("third_party_app_signature populated");
    assert_eq!(app_read_sig.client_application_id.as_deref(), Some("app-1"));
    assert_eq!(app_read_sig.owner_user_id.as_deref(), Some("9001"));
    assert_eq!(app_read_sig.public_key_version, SIGNING_KEY_VERSION);
    assert_eq!(app_read_sig.signature_version, "10");
    assert!(!app_read_sig.signature.is_empty());
    // All four outer fields must be empty on the struct and omitted in JSON.
    assert!(read_sig.message_event_signature.signature.is_empty());
    assert!(read_sig
        .message_event_signature
        .signature_version
        .is_empty());
    assert!(read_sig
        .message_event_signature
        .public_key_version
        .is_empty());
    assert!(read_sig
        .message_event_signature
        .signing_public_key
        .is_empty());
    let read_body_sig = read_action.request_body["action_signatures"][0]["message_event_signature"]
        .as_object()
        .expect("message_event_signature object");
    assert_eq!(
        read_body_sig.keys().cloned().collect::<Vec<_>>(),
        vec!["third_party_app_signature".to_string()],
        "outer signature fields must be omitted in connected-app mode: {read_body_sig:?}"
    );
    let mut tp_keys: Vec<String> = read_body_sig["third_party_app_signature"]
        .as_object()
        .expect("third_party_app_signature object")
        .keys()
        .cloned()
        .collect();
    tp_keys.sort();
    assert_eq!(
        tp_keys,
        vec![
            "client_application_id",
            "owner_user_id",
            "public_key_version",
            "signature",
            "signature_version",
        ],
        "unexpected keys on third_party_app_signature"
    );

    let read_event = read_receipt_event_b64(&business.user_id, &cid, read_sig, ENFORCED_SEQUENCE);
    let decrypted_read = customer
        .core
        .decrypt_event(
            &DecryptEventParams::new(&read_event, ckeys.clone())
                .with_signing_keys(vec![business_entry.clone()]),
        )
        .unwrap();
    match decrypted_read {
        Event::ReadReceipt(rr) => {
            assert!(rr.verified);
            assert_eq!(rr.meta.sender_id.as_deref(), Some("5001"));
            assert_eq!(
                rr.seen_until_sequence_id.as_deref(),
                Some(ENFORCED_SEQUENCE)
            );
        }
        other => panic!("expected ReadReceipt, got {other:?}"),
    }

    // 4. V1 (sig v10) feature switch enabled: both encrypt_message and
    //    prepare_mark_conversation_read emit signature_version "10" and round-trip.
    enable_v1_send(&app_owner.core);
    let v1_msg = app_owner
        .core
        .encrypt_message(
            &EncryptMessageParams::new(&cid, "v1 connected-app message")
                .with_conversation_key(ckey_bytes, "4501"),
        )
        .unwrap();
    let v1_wire = decode_wire_event(&v1_msg.event_b64);
    let v1_mes = v1_wire.message_event_signature.as_ref().unwrap();
    let v1_tp = v1_mes.third_party_app_signature.as_ref().unwrap();
    assert_eq!(v1_tp.signature_version.as_deref(), Some("10"));
    assert_eq!(
        v1_mes
            .message_signing_key_info_list
            .as_ref()
            .and_then(|infos| infos.first())
            .and_then(|info| info.member_id.as_deref()),
        Some("9001")
    );
    let delivered_v1 = with_sequence_id(&v1_msg.event_b64, ENFORCED_SEQUENCE);
    let decrypted_v1 = customer
        .core
        .decrypt_event(
            &DecryptEventParams::new(&delivered_v1, ckeys.clone())
                .with_signing_keys(vec![business_entry.clone()]),
        )
        .unwrap();
    match decrypted_v1 {
        Event::Message(msg) => {
            assert!(msg.verified);
            assert_eq!(msg.text(), Some("v1 connected-app message"));
        }
        other => panic!("expected Message, got {other:?}"),
    }

    let v1_read_action = app_owner
        .core
        .prepare_mark_conversation_read(&MarkConversationReadParams::new(&cid, ENFORCED_SEQUENCE))
        .unwrap();
    let v1_read = &v1_read_action.action_signatures[0];
    assert!(v1_read.message_event_signature.signature.is_empty());
    assert!(v1_read.message_event_signature.signature_version.is_empty());
    assert!(v1_read
        .message_event_signature
        .public_key_version
        .is_empty());
    assert!(v1_read
        .message_event_signature
        .signing_public_key
        .is_empty());
    assert_eq!(
        v1_read
            .message_event_signature
            .third_party_app_signature
            .as_ref()
            .unwrap()
            .signature_version,
        "10"
    );
    let v1_read_event = read_receipt_event_b64(&business.user_id, &cid, v1_read, ENFORCED_SEQUENCE);
    match customer
        .core
        .decrypt_event(
            &DecryptEventParams::new(&v1_read_event, ckeys).with_signing_keys(vec![business_entry]),
        )
        .unwrap()
    {
        Event::ReadReceipt(rr) => assert!(rr.verified),
        other => panic!("expected ReadReceipt, got {other:?}"),
    }
}

#[test]
fn connected_app_mode_validation_misuse_cases_and_hook_resolution() {
    let business = with_identity("5001");
    let customer = with_identity("5002");
    let app_owner = Party::new("9001");
    let app = connected_app_for(&app_owner, "app-1");

    // Blank client_app_id is rejected on set_identity.
    let err = app_owner
        .core
        .set_identity(
            &SetIdentityParams::new(&app_owner.user_id, SIGNING_KEY_VERSION)
                .with_client_app_id("   "),
        )
        .unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err:?}");

    app_owner
        .core
        .set_identity(
            &SetIdentityParams::new(&app_owner.user_id, SIGNING_KEY_VERSION)
                .with_client_app_id("app-1"),
        )
        .unwrap();

    let prepared = customer
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![
                recipient(&customer),
                recipient(&business).with_connected_apps(vec![app.clone()]),
            ]),
            "4601",
        )
        .unwrap();
    let cid = prepared.conversation_id.clone();
    let ckey = prepared.conversation_key.clone().unwrap();
    let ckey_bytes = ckey.to_bytes().to_vec();

    // 1. Missing public keys throws a clear error naming the missing participants.
    let err = app_owner
        .core
        .encrypt_message(
            &EncryptMessageParams::new(&cid, "hi")
                .with_conversation_key(ckey_bytes.clone(), "4601"),
        )
        .unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err:?}");
    assert!(err.to_string().contains("Missing public keys"), "{err}");

    // 2. Neither participant lists the app.
    app_owner.core.add_public_keys(&HashMap::from([
        (business.user_id.clone(), vec![record(&business)]),
        (customer.user_id.clone(), vec![record(&customer)]),
    ]));
    let err = app_owner
        .core
        .encrypt_message(
            &EncryptMessageParams::new(&cid, "hi")
                .with_conversation_key(ckey_bytes.clone(), "4601"),
        )
        .unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err:?}");
    assert!(err.to_string().contains("Neither participant"), "{err}");

    // 3. Both participants list the app -> asks for sender_id; explicit sender_id succeeds.
    app_owner.core.add_public_keys(&HashMap::from([
        (
            business.user_id.clone(),
            vec![record(&business).with_connected_apps(vec![app.clone()])],
        ),
        (
            customer.user_id.clone(),
            vec![record(&customer).with_connected_apps(vec![app.clone()])],
        ),
    ]));
    let err = app_owner
        .core
        .encrypt_message(
            &EncryptMessageParams::new(&cid, "hi")
                .with_conversation_key(ckey_bytes.clone(), "4601"),
        )
        .unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err:?}");
    assert!(err.to_string().contains("Both participants"), "{err}");

    let disambiguated = app_owner
        .core
        .encrypt_message(
            &EncryptMessageParams::new(&cid, "picked business")
                .with_conversation_key(ckey_bytes.clone(), "4601")
                .with_sender_id(&business.user_id),
        )
        .unwrap();
    assert_eq!(
        decode_wire_event(&disambiguated.event_b64)
            .sender_id
            .as_deref(),
        Some("5001")
    );

    // 4. Non-participant sender_id is rejected.
    let err = app_owner
        .core
        .encrypt_message(
            &EncryptMessageParams::new(&cid, "hi")
                .with_conversation_key(ckey_bytes.clone(), "4601")
                .with_sender_id("8888"),
        )
        .unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err:?}");
    assert!(err.to_string().contains("not a participant"), "{err}");

    // 5. App owner as sender_id is rejected (never fall back to app owner).
    let err = app_owner
        .core
        .encrypt_message(
            &EncryptMessageParams::new(&cid, "hi")
                .with_conversation_key(ckey_bytes.clone(), "4601")
                .with_sender_id(&app_owner.user_id),
        )
        .unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err:?}");
    assert!(err.to_string().contains("app owner"), "{err}");

    // 6. Group conversation requires explicit sender_id in connected-app mode.
    let err = app_owner
        .core
        .encrypt_message(
            &EncryptMessageParams::new("g99999", "hi")
                .with_conversation_key(ckey_bytes.clone(), "4601"),
        )
        .unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err:?}");
    assert!(err.to_string().contains("sender_id is required"), "{err}");

    let err = app_owner
        .core
        .prepare_mark_conversation_read(&MarkConversationReadParams::new(
            "g99999",
            ENFORCED_SEQUENCE,
        ))
        .unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err:?}");
    assert!(err.to_string().contains("sender_id is required"), "{err}");

    // 7. Self-DM is rejected in connected-app mode.
    let err = app_owner
        .core
        .encrypt_message(
            &EncryptMessageParams::new("5001:5001", "hi")
                .with_conversation_key(ckey_bytes.clone(), "4601"),
        )
        .unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err:?}");
    assert!(err.to_string().contains("self-DM"), "{err}");

    // 8. Wrong sender on the business-key path (1:1 participant check).
    let err = business
        .core
        .encrypt_message(
            &EncryptMessageParams::new("5002:5003", "not my chat")
                .with_conversation_key(ckey_bytes.clone(), "4601"),
        )
        .unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err:?}");
    assert!(err.to_string().contains("not a participant"), "{err}");

    let err = business
        .core
        .prepare_mark_conversation_read(&MarkConversationReadParams::new(
            "5002-5003",
            ENFORCED_SEQUENCE,
        ))
        .unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err:?}");
    assert!(err.to_string().contains("not a participant"), "{err}");

    // 9. resolve_public_keys hook automatically loads participant keys in connected-app mode.
    let hook_app = Party::new("9001");
    let hook_app_entry = connected_app_for(&hook_app, "app-hook");
    hook_app
        .core
        .set_identity(
            &SetIdentityParams::new(&hook_app.user_id, SIGNING_KEY_VERSION)
                .with_client_app_id("app-hook"),
        )
        .unwrap();
    let mut directory = HashMap::new();
    directory.insert(
        business.user_id.clone(),
        vec![record(&business).with_connected_apps(vec![hook_app_entry])],
    );
    directory.insert(customer.user_id.clone(), vec![record(&customer)]);
    let (resolve, calls) = hook(directory);
    hook_app.core.set_resolve_public_keys(Some(resolve));
    let hook_msg = hook_app
        .core
        .encrypt_message(
            &EncryptMessageParams::new(&cid, "inferred via hook")
                .with_conversation_key(ckey_bytes, "4601"),
        )
        .unwrap();
    assert_eq!(
        decode_wire_event(&hook_msg.event_b64).sender_id.as_deref(),
        Some("5001")
    );
    assert_eq!(*calls.lock().unwrap(), [["5001", "5002"]]);

    // 10. Explicit sender_id override who is a participant of the 1:1 (and differs
    //     from the app owner) but does NOT list the app is rejected.
    let err = hook_app
        .core
        .encrypt_message(
            &EncryptMessageParams::new(&cid, "customer does not list app")
                .with_sender_id(&customer.user_id)
                .with_conversation_key(ckey.to_bytes().to_vec(), "4601"),
        )
        .unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err:?}");
    assert!(
        err.to_string().contains("does not list connected app"),
        "{err}"
    );

    let err = app_owner
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![recipient(&business)])
                .with_conversation_id("5001:5001"),
            "4701",
        )
        .unwrap_err();
    assert!(
        matches!(err, SdkError::InvalidInput(_))
            && err.to_string().contains("only supports 1:1 conversations"),
        "prepare_conversation_key_change (self-DM): got {err:?}"
    );

    // 11. Group actions in connected-app mode require explicit sender_id (and
    //     group key changes require sender_id when multiple members authorize
    //     the app) rather than falling back to the app owner.
    let ckey_vec = ckey.to_bytes().to_vec();
    let needs_sender: Vec<(&str, SdkError)> = vec![
        (
            "prepare_group_leave",
            app_owner
                .core
                .prepare_group_leave(&GroupLeaveParams::new("g999"))
                .unwrap_err(),
        ),
        (
            "prepare_group_title_change",
            app_owner
                .core
                .prepare_group_title_change(
                    &GroupTitleChangeParams::new("g999", "T")
                        .with_conversation_key(ckey_vec.clone(), "4601"),
                )
                .unwrap_err(),
        ),
        (
            "prepare_group_avatar_change",
            app_owner
                .core
                .prepare_group_avatar_change(&GroupAvatarChangeParams::new(
                    "g999",
                    "https://example.com/a.png",
                    "4601",
                ))
                .unwrap_err(),
        ),
        (
            "prepare_group_description_change",
            app_owner
                .core
                .prepare_group_description_change(
                    &GroupDescriptionChangeParams::new("g999", "D")
                        .with_conversation_key(ckey_vec, "4601"),
                )
                .unwrap_err(),
        ),
        (
            "prepare_group_admins_add",
            app_owner
                .core
                .prepare_group_admins_add(&GroupAdminsAddParams::new("g999", vec!["5002".into()]))
                .unwrap_err(),
        ),
        (
            "prepare_group_admins_remove",
            app_owner
                .core
                .prepare_group_admins_remove(&GroupAdminsRemoveParams::new(
                    "g999",
                    vec!["5002".into()],
                ))
                .unwrap_err(),
        ),
        (
            "prepare_group_invite_enable",
            app_owner
                .core
                .prepare_group_invite_enable(&GroupInviteEnableParams::new(
                    "g999",
                    "https://x.com/i/chat/group_join/g999/abcdefghij",
                ))
                .unwrap_err(),
        ),
        (
            "prepare_group_invite_disable",
            app_owner
                .core
                .prepare_group_invite_disable(&GroupInviteDisableParams::new("g999"))
                .unwrap_err(),
        ),
        (
            "prepare_group_join_request",
            app_owner
                .core
                .prepare_group_join_request(&GroupJoinRequestParams::new("g999"))
                .unwrap_err(),
        ),
        (
            "prepare_group_join_reject",
            app_owner
                .core
                .prepare_group_join_reject(&GroupJoinRejectParams::new("g999", vec!["5002".into()]))
                .unwrap_err(),
        ),
    ];
    for (name, err) in needs_sender {
        assert!(
            matches!(err, SdkError::InvalidInput(_))
                && err.to_string().contains("sender_id is required"),
            "{name}: got {err:?}"
        );
    }

    // 12. Action prepares reject self-DMs, bare ids, and groups without sender_id up front.
    for bad_conv in ["g999", "5001:5001", "5002"] {
        for (name, err) in [
            (
                "prepare_message_delete",
                app_owner
                    .core
                    .prepare_message_delete(&MessageDeleteParams::new(
                        bad_conv,
                        vec!["10".into()],
                        true,
                    ))
                    .unwrap_err(),
            ),
            (
                "prepare_message_ttl_change",
                app_owner
                    .core
                    .prepare_message_ttl_change(&MessageTtlChangeParams::new(bad_conv, 60_000))
                    .unwrap_err(),
            ),
            (
                "prepare_message_ttl_remove",
                app_owner
                    .core
                    .prepare_message_ttl_remove(&MessageTtlRemoveParams::new(bad_conv))
                    .unwrap_err(),
            ),
            (
                "prepare_conversation_mute",
                app_owner
                    .core
                    .prepare_conversation_mute(&ConversationMuteParams::new(bad_conv, true))
                    .unwrap_err(),
            ),
            (
                "prepare_screen_capture",
                app_owner
                    .core
                    .prepare_screen_capture(&ScreenCaptureParams::new(
                        bad_conv,
                        ScreenCaptureChange::BlockingEnabled,
                    ))
                    .unwrap_err(),
            ),
            (
                "prepare_conversation_archive",
                app_owner
                    .core
                    .prepare_conversation_archive(&ConversationArchiveParams::new(bad_conv, true))
                    .unwrap_err(),
            ),
            (
                "prepare_conversation_delete",
                app_owner
                    .core
                    .prepare_conversation_delete(&ConversationDeleteParams::new(bad_conv))
                    .unwrap_err(),
            ),
        ] {
            assert!(
                matches!(err, SdkError::InvalidInput(_)),
                "{name}({bad_conv}): got {err:?}"
            );
        }
    }
}

#[test]
fn request_body_and_rest_conversation_id_populated_on_all_prepare_and_send_results() {
    let admin = with_identity("5001");
    let member = with_identity("5002");
    let joiner = with_identity("5003");
    let group_id = "g12345";

    // 1:1 key change without connected apps omits connected_app_conversation_keys
    // and never includes conversation_key.
    let kc = admin
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![recipient(&admin), recipient(&member)]),
            "5000",
        )
        .unwrap();
    assert_eq!(kc.rest_conversation_id, "5001-5002");
    assert!(kc.request_body.get("conversation_key").is_none());
    assert!(kc
        .request_body
        .get("connected_app_conversation_keys")
        .is_none());
    assert_eq!(kc.request_body["conversation_key_version"], "5000");

    // Message delete.
    let del = admin
        .core
        .prepare_message_delete(&MessageDeleteParams::new(
            "5001:5002",
            vec!["10".into()],
            true,
        ))
        .unwrap();
    assert_eq!(del.rest_conversation_id, "5001-5002");
    assert_eq!(del.request_body["delete_message_action"], "delete_for_all");
    assert_eq!(del.request_body["sequence_ids"], serde_json::json!(["10"]));

    // Group create.
    let created = admin
        .core
        .prepare_group_create_with_version(
            &GroupCreateParams::new(
                vec![recipient(&admin), recipient(&member)],
                group_id,
                vec!["5001".into(), "5002".into()],
                vec!["5001".into()],
            )
            .with_title("Team")
            .with_ttl_msec(60_000),
            "5001",
        )
        .unwrap();
    assert_eq!(created.rest_conversation_id, group_id);
    assert!(created.request_body.get("conversation_key").is_none());
    assert_eq!(created.request_body["conversation_id"], group_id);
    assert_eq!(created.request_body["ttl_msec"], "60000");
    assert_eq!(
        created.request_body["group_name"],
        created.encrypted_title.as_deref().unwrap()
    );
    let ckey_bytes = created
        .conversation_key
        .as_ref()
        .unwrap()
        .to_bytes()
        .to_vec();

    // Group members add.
    let added = admin
        .core
        .prepare_group_members_change_with_version(
            &GroupMembersChangeParams::new(
                vec![recipient(&admin), recipient(&member), recipient(&joiner)],
                group_id,
                vec!["5003".into()],
                vec!["5001".into(), "5002".into()],
                vec!["5001".into()],
                vec![],
            )
            .with_current_title("Team")
            .with_current_description("Desc"),
            "5002",
        )
        .unwrap();
    assert_eq!(added.rest_conversation_id, group_id);
    assert_eq!(added.request_body["user_ids"], serde_json::json!(["5003"]));
    assert_eq!(
        added.request_body["encrypted_title"],
        added.encrypted_title.as_deref().unwrap()
    );
    assert_eq!(
        added.request_body["encrypted_description"],
        added.encrypted_description.as_deref().unwrap()
    );

    // Group members remove.
    let removed = admin
        .core
        .prepare_group_members_remove_with_version(
            &GroupMembersRemoveParams::new(
                vec![recipient(&admin), recipient(&member)],
                group_id,
                vec!["5003".into()],
            )
            .with_title("Team")
            .with_description("Desc"),
            "5003",
        )
        .unwrap();
    assert_eq!(removed.rest_conversation_id, group_id);
    assert_eq!(
        removed.request_body["user_ids"],
        serde_json::json!(["5003"])
    );
    assert_eq!(
        removed.request_body["group_key_rotation_data"]["conversation_key_version"],
        "5003"
    );
    assert_eq!(
        removed.request_body["group_key_rotation_data"]["encrypted_title"],
        removed.encrypted_title.as_deref().unwrap()
    );
    assert_eq!(
        removed.request_body["group_key_rotation_data"]["encrypted_description"],
        removed.encrypted_description.as_deref().unwrap()
    );

    // Group leave.
    let left = admin
        .core
        .prepare_group_leave(&GroupLeaveParams::new(group_id))
        .unwrap();
    assert_eq!(left.rest_conversation_id, group_id);
    assert_eq!(left.request_body["user_ids"], serde_json::json!(["5001"]));

    // Group title, description, avatar.
    let title = admin
        .core
        .prepare_group_title_change(
            &GroupTitleChangeParams::new(group_id, "New Title")
                .with_conversation_key(ckey_bytes.clone(), "5001"),
        )
        .unwrap();
    assert_eq!(title.rest_conversation_id, group_id);
    assert_eq!(
        title.request_body["modified_fields"],
        serde_json::json!(["group_name"])
    );
    assert_eq!(title.request_body["group_name"], title.encrypted_value);

    let desc = admin
        .core
        .prepare_group_description_change(
            &GroupDescriptionChangeParams::new(group_id, "New Desc")
                .with_conversation_key(ckey_bytes, "5001"),
        )
        .unwrap();
    assert_eq!(desc.rest_conversation_id, group_id);
    assert_eq!(
        desc.request_body["modified_fields"],
        serde_json::json!(["group_description"])
    );
    assert_eq!(desc.request_body["group_description"], desc.encrypted_value);

    let avatar = admin
        .core
        .prepare_group_avatar_change(&GroupAvatarChangeParams::new(
            group_id,
            "https://example.com/a.png",
            "5001",
        ))
        .unwrap();
    assert_eq!(avatar.rest_conversation_id, group_id);
    assert_eq!(
        avatar.request_body["modified_fields"],
        serde_json::json!(["group_avatar_url"])
    );
    assert_eq!(
        avatar.request_body["group_avatar_url"],
        "https://example.com/a.png"
    );

    // Admins add/remove, invite enable/disable, join request/reject, ttl, mute, screen capture, archive.
    let add_admin = admin
        .core
        .prepare_group_admins_add(&GroupAdminsAddParams::new(group_id, vec!["5002".into()]))
        .unwrap();
    assert_eq!(
        add_admin.request_body["user_ids"],
        serde_json::json!(["5002"])
    );
    let rem_admin = admin
        .core
        .prepare_group_admins_remove(&GroupAdminsRemoveParams::new(group_id, vec!["5002".into()]))
        .unwrap();
    assert_eq!(
        rem_admin.request_body["user_ids"],
        serde_json::json!(["5002"])
    );

    let inv_on = admin
        .core
        .prepare_group_invite_enable(
            &GroupInviteEnableParams::new(group_id, "https://x.com/i/chat/group_join/g12345/abc")
                .with_expires_at_msec(1_900_000_000_000),
        )
        .unwrap();
    assert_eq!(
        inv_on.request_body["validity_expiry_timestamp_msec"],
        "1900000000000"
    );
    let inv_off = admin
        .core
        .prepare_group_invite_disable(&GroupInviteDisableParams::new(group_id))
        .unwrap();
    assert_eq!(inv_off.rest_conversation_id, group_id);
    assert!(inv_off.request_body["action_signatures"].is_array());

    let join_with_token = admin
        .core
        .prepare_group_join_request(&GroupJoinRequestParams::new(group_id).with_token("AbCdEf1234"))
        .unwrap();
    assert_eq!(join_with_token.rest_conversation_id, group_id);
    assert_eq!(join_with_token.request_body["token"], "AbCdEf1234");
    assert!(join_with_token.request_body["action_signatures"].is_array());

    let join_no_token = admin
        .core
        .prepare_group_join_request(&GroupJoinRequestParams::new(group_id))
        .unwrap();
    assert!(join_no_token.request_body.get("token").is_none());

    let mute = admin
        .core
        .prepare_conversation_mute(&ConversationMuteParams::new("5001:5002", true))
        .unwrap();
    assert_eq!(mute.rest_conversation_id, "5001-5002");

    let sc = admin
        .core
        .prepare_screen_capture(&ScreenCaptureParams::new(
            group_id,
            ScreenCaptureChange::BlockingEnabled,
        ))
        .unwrap();
    assert_eq!(sc.request_body["blocking"], true);
    assert!(sc.request_body["blocking_action_signatures"].is_array());

    let conv_del = admin
        .core
        .prepare_conversation_delete(&ConversationDeleteParams::new("5001:5002"))
        .unwrap();
    assert_eq!(conv_del.rest_conversation_id, "5001-5002");
    assert!(conv_del.request_body["action_signatures"].is_array());
}

#[test]
fn connected_app_starts_one_to_one_and_recovers_recipient_key_changed() {
    let user = with_identity("5001");
    let peer = with_identity("5002");
    let app_owner = Party::new("9001");
    app_owner
        .core
        .set_identity(
            &SetIdentityParams::new(&app_owner.user_id, SIGNING_KEY_VERSION)
                .with_client_app_id("app-1"),
        )
        .unwrap();

    let app_entry = connected_app_for(&app_owner, "app-1");
    let user_rec = record(&user).with_connected_apps(vec![app_entry]);
    let peer_rec = record(&peer);

    // 1. Hook-backed prepare_conversation_key_change starts a non-self 1:1.
    let pk_calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let pk_calls_hook = Arc::clone(&pk_calls);
    let user_rec_hook = user_rec.clone();
    let peer_rec_hook = peer_rec.clone();
    app_owner
        .core
        .set_resolve_public_keys(Some(Arc::new(move |ids| {
            pk_calls_hook.lock().unwrap().push(ids.to_vec());
            let mut out = HashMap::new();
            for id in ids {
                if id == "5001" {
                    out.insert(id.clone(), vec![user_rec_hook.clone()]);
                } else if id == "5002" {
                    out.insert(id.clone(), vec![peer_rec_hook.clone()]);
                }
            }
            out
        })));

    let prep = app_owner
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![]).with_conversation_id("5001:5002"),
            "7100",
        )
        .expect("connected app can prepare non-self 1:1 key change");
    assert_eq!(prep.conversation_id, "5001:5002");
    assert_eq!(prep.rest_conversation_id, "5001-5002");
    assert_eq!(prep.conversation_participant_keys.len(), 2);
    assert_eq!(prep.connected_app_conversation_keys.len(), 1);
    assert_eq!(
        prep.connected_app_conversation_keys[0].user_id,
        app_owner.user_id
    );
    assert_eq!(prep.action_signatures.len(), 1);
    let sig = &prep.action_signatures[0];
    assert!(
        sig.signature_payload.is_empty(),
        "plaintext ckey must never be retained in signature_payload"
    );
    assert!(sig.message_event_signature.signature.is_empty());
    assert!(sig.message_event_signature.public_key_version.is_empty());
    assert!(sig.message_event_signature.signature_version.is_empty());
    assert!(sig.message_event_signature.signing_public_key.is_empty());
    let tp = sig
        .message_event_signature
        .third_party_app_signature
        .as_ref()
        .expect("third_party_app_signature populated");
    assert_eq!(tp.client_application_id.as_deref(), Some("app-1"));
    assert_eq!(
        tp.owner_user_id.as_deref(),
        Some(app_owner.user_id.as_str())
    );
    assert_eq!(tp.public_key_version, SIGNING_KEY_VERSION);
    assert!(!tp.signature.is_empty());
    let body_sig = prep.request_body["action_signatures"][0]["message_event_signature"]
        .as_object()
        .expect("request_body action_signatures");
    assert_eq!(
        body_sig.keys().cloned().collect::<Vec<_>>(),
        vec!["third_party_app_signature".to_string()]
    );

    // 2. Round-trip: peer AND connected user decrypt & verify the app-signed CKCE
    //    and a follow-up message encrypted by the connected app.
    let ckce_event_b64 =
        read_receipt_event_b64(&user.user_id, &prep.conversation_id, sig, ENFORCED_SEQUENCE);
    let msg = app_owner
        .core
        .encrypt_message(&EncryptMessageParams::new("5001:5002", "hello from app"))
        .expect("connected app encrypts with newly prepared cached key");
    let msg_event_b64 = with_sequence_id(&msg.event_b64, "2020000000000000001");

    let shared_records = HashMap::from([
        (user.user_id.clone(), vec![user_rec.clone()]),
        (peer.user_id.clone(), vec![peer_rec.clone()]),
    ]);
    for reader in [&peer, &user] {
        reader.core.add_public_keys(&shared_records);
        let res = reader.core.decrypt_events(&DecryptEventsParams::new(vec![
            ckce_event_b64.clone(),
            msg_event_b64.clone(),
        ]));
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        assert!(
            res.unverified_key_changes.is_empty(),
            "unverified key changes: {:?}",
            res.unverified_key_changes
        );
        assert_eq!(
            res.conversation_keys.latest_version.as_deref(),
            Some("7100")
        );
        assert!(res.events.iter().any(|ev| matches!(
            &ev.event,
            Event::Message(m) if m.verified && m.text() == Some("hello from app")
        )));
    }

    // 3. recover_send(RecipientKeyChanged) re-fetches keys and produces an
    //    app-signed RotateKey key_change for a non-self 1:1.
    let peer_rotated = with_identity("5002");
    peer_rotated
        .core
        .set_identity(&SetIdentityParams::new("5002", "2"))
        .unwrap();
    let mut peer_rotated_rec = record(&peer_rotated);
    peer_rotated_rec.public_key_version = "2".to_string();
    let recov = app_owner
        .core
        .recover_send_with_version(
            &RecoverSendParams::new("5001:5002", SendProblem::RecipientKeyChanged)
                .with_public_keys(HashMap::from([
                    (user.user_id.clone(), vec![user_rec.clone()]),
                    (peer_rotated.user_id.clone(), vec![peer_rotated_rec.clone()]),
                ])),
            "7200",
        )
        .expect("connected app recovers RecipientKeyChanged on 1:1");
    assert_eq!(recov.action, SendRecoveryAction::RotateKey);
    assert_eq!(recov.conversation_key_version, "7200");
    let rotated_kc = recov.key_change.expect("key_change present");
    assert_eq!(rotated_kc.conversation_id, "5001:5002");
    let rotated_sig = &rotated_kc.action_signatures[0];
    assert!(rotated_sig.message_event_signature.signature.is_empty());
    assert!(rotated_sig
        .message_event_signature
        .third_party_app_signature
        .is_some());

    let rotated_ckce_b64 = read_receipt_event_b64(
        &user.user_id,
        &rotated_kc.conversation_id,
        rotated_sig,
        "2020000000000000002",
    );
    peer_rotated.core.add_public_keys(&HashMap::from([
        (user.user_id.clone(), vec![user_rec.clone()]),
        (peer_rotated.user_id.clone(), vec![peer_rotated_rec]),
    ]));
    let rotated_res = peer_rotated
        .core
        .decrypt_events(&DecryptEventsParams::new(vec![rotated_ckce_b64]));
    assert!(rotated_res.errors.is_empty(), "{:?}", rotated_res.errors);
    assert!(rotated_res.unverified_key_changes.is_empty());
    assert_eq!(
        rotated_res.conversation_keys.latest_version.as_deref(),
        Some("7200")
    );

    // 4. recover_send(RecipientKeyChanged) rejects missing participant keys
    //    without substituting the app owner's own keypair.
    let isolated_missing = Party::new("9008");
    isolated_missing
        .core
        .set_identity(
            &SetIdentityParams::new(&isolated_missing.user_id, SIGNING_KEY_VERSION)
                .with_client_app_id("app-1"),
        )
        .unwrap();
    let err = isolated_missing
        .core
        .recover_send_with_version(
            &RecoverSendParams::new("5001:5002", SendProblem::RecipientKeyChanged)
                .with_identity("5001", SIGNING_KEY_VERSION)
                .with_public_keys(HashMap::from([(
                    peer.user_id.clone(),
                    vec![peer_rec.clone()],
                )])),
            "7201",
        )
        .expect_err("must not substitute app owner key for missing connected user");
    assert!(matches!(err, SdkError::InvalidInput(_)), "{err:?}");
}

#[test]
fn recover_send_recipient_key_changed_refreshes_same_version_connected_apps() {
    // 1. Direct mode: Alice starts a 1:1 while her caller-side TTL cache holds
    //    Bob's pre-authorization record (same public_key_version, no connected_apps).
    //    After evicting the TTL cache and calling recover_send(RecipientKeyChanged),
    //    core re-fetches Bob's updated record, wraps a copy for App B, and lets
    //    App B decrypt the key and follow-up message.
    let alice = with_identity("5101");
    let bob = with_identity("5102");
    let app_b = with_identity("9102");
    let app_b_entry = connected_app_for(&app_b, "app-b");

    let alice_rec = record(&alice);
    let bob_rec_stale = record(&bob);
    let bob_rec_fresh = record(&bob).with_connected_apps(vec![app_b_entry.clone()]);

    let backend_bob = Arc::new(Mutex::new(bob_rec_stale.clone()));
    let ttl_cache: Arc<Mutex<HashMap<String, Vec<PublicKeyRecord>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let backend_for_hook = Arc::clone(&backend_bob);
    let cache_for_hook = Arc::clone(&ttl_cache);
    let alice_rec_hook = alice_rec.clone();
    alice
        .core
        .set_resolve_public_keys(Some(Arc::new(move |ids| {
            let mut cache = cache_for_hook.lock().unwrap();
            let mut out = HashMap::new();
            for id in ids {
                let recs = cache
                    .entry(id.clone())
                    .or_insert_with(|| {
                        if id == "5101" {
                            vec![alice_rec_hook.clone()]
                        } else if id == "5102" {
                            vec![backend_for_hook.lock().unwrap().clone()]
                        } else {
                            vec![]
                        }
                    })
                    .clone();
                if !recs.is_empty() {
                    out.insert(id.clone(), recs);
                }
            }
            out
        })));

    let stale_kc = alice
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![]).with_conversation_id("5101:5102"),
            "7400",
        )
        .expect("initial direct 1:1 key change succeeds");
    assert!(stale_kc.connected_app_conversation_keys.is_empty());

    // Bob authorizes App B under the same public_key_version ("1").
    *backend_bob.lock().unwrap() = bob_rec_fresh.clone();

    // Evict participants from the caller's TTL cache before recover_send.
    {
        let mut cache = ttl_cache.lock().unwrap();
        cache.remove("5101");
        cache.remove("5102");
    }

    let recov = alice
        .core
        .recover_send_with_version(
            &RecoverSendParams::new("5101:5102", SendProblem::RecipientKeyChanged),
            "7401",
        )
        .expect(
            "direct recover_send(RecipientKeyChanged) refreshes connected_apps on same version",
        );
    assert_eq!(recov.action, SendRecoveryAction::RotateKey);
    assert_eq!(recov.conversation_key_version, "7401");
    let kc = recov.key_change.expect("key_change present");
    assert_eq!(kc.connected_app_conversation_keys.len(), 1);
    assert_eq!(kc.connected_app_conversation_keys[0].user_id, app_b.user_id);
    assert_eq!(
        kc.request_body["connected_app_conversation_keys"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );

    // App B decrypts the recovered key change and a message Alice sends under it.
    let msg = alice
        .core
        .encrypt_message(&EncryptMessageParams::new("5101:5102", "hello with app B"))
        .expect("alice encrypts under recovered key");
    assert_eq!(msg.conversation_key_version, "7401");
    let kc_event_b64 = read_receipt_event_b64(
        &alice.user_id,
        &kc.conversation_id,
        &kc.action_signatures[0],
        "2020000000000000010",
    );
    app_b.core.add_public_keys(&HashMap::from([
        (alice.user_id.clone(), vec![alice_rec.clone()]),
        (bob.user_id.clone(), vec![bob_rec_fresh.clone()]),
    ]));
    let dec = app_b
        .core
        .decrypt_events(&DecryptEventsParams::new(vec![kc_event_b64, msg.event_b64]));
    assert!(dec.errors.is_empty(), "{:?}", dec.errors);
    assert_eq!(dec.events.len(), 2);
    match &dec.events[1].event {
        Event::Message(m) => assert_eq!(m.text(), Some("hello with app B")),
        other => panic!("expected message, got {other:?}"),
    }

    // 2. Connected-app mode: App A rotates a 1:1 after Bob authorizes App B.
    let app_a = Party::new("9101");
    app_a
        .core
        .set_identity(
            &SetIdentityParams::new(&app_a.user_id, SIGNING_KEY_VERSION)
                .with_client_app_id("app-a"),
        )
        .unwrap();
    let app_a_entry = connected_app_for(&app_a, "app-a");
    let alice_with_a = record(&alice).with_connected_apps(vec![app_a_entry]);
    let app_a_backend_bob = Arc::new(Mutex::new(bob_rec_stale));
    let app_a_bob_hook = Arc::clone(&app_a_backend_bob);
    let alice_with_a_hook = alice_with_a.clone();
    app_a
        .core
        .set_resolve_public_keys(Some(Arc::new(move |ids| {
            let mut out = HashMap::new();
            for id in ids {
                if id == "5101" {
                    out.insert(id.clone(), vec![alice_with_a_hook.clone()]);
                } else if id == "5102" {
                    out.insert(id.clone(), vec![app_a_bob_hook.lock().unwrap().clone()]);
                }
            }
            out
        })));

    let initial = app_a
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![]).with_conversation_id("5101:5102"),
            "7500",
        )
        .expect("app A prepares initial 1:1 key change");
    assert_eq!(initial.connected_app_conversation_keys.len(), 1);

    *app_a_backend_bob.lock().unwrap() = bob_rec_fresh.clone();
    let app_recov = app_a
        .core
        .recover_send_with_version(
            &RecoverSendParams::new("5101:5102", SendProblem::RecipientKeyChanged),
            "7501",
        )
        .expect(
            "connected-app recover_send(RecipientKeyChanged) refreshes connected_apps on same version",
        );
    assert_eq!(app_recov.action, SendRecoveryAction::RotateKey);
    let app_kc = app_recov.key_change.expect("key_change present");
    assert!(app_kc.action_signatures[0]
        .message_event_signature
        .third_party_app_signature
        .is_some());
    assert_eq!(app_kc.connected_app_conversation_keys.len(), 2);
    let app_owners: Vec<&str> = app_kc
        .connected_app_conversation_keys
        .iter()
        .map(|k| k.user_id.as_str())
        .collect();
    assert!(app_owners.contains(&app_a.user_id.as_str()));
    assert!(app_owners.contains(&app_b.user_id.as_str()));

    // App B decrypts App A's recovered key change and follow-up message.
    let app_msg = app_a
        .core
        .encrypt_message(&EncryptMessageParams::new("5101:5102", "hello from app A"))
        .expect("app A encrypts under recovered key");
    let app_kc_b64 = read_receipt_event_b64(
        &alice.user_id,
        &app_kc.conversation_id,
        &app_kc.action_signatures[0],
        "2020000000000000011",
    );
    app_b.core.add_public_keys(&HashMap::from([
        (alice.user_id.clone(), vec![alice_with_a]),
        (bob.user_id.clone(), vec![bob_rec_fresh]),
    ]));
    let app_b_dec = app_b.core.decrypt_events(&DecryptEventsParams::new(vec![
        app_kc_b64,
        app_msg.event_b64,
    ]));
    assert!(app_b_dec.errors.is_empty(), "{:?}", app_b_dec.errors);
    assert_eq!(app_b_dec.events.len(), 2);
    match &app_b_dec.events[1].event {
        Event::Message(m) => assert_eq!(m.text(), Some("hello from app A")),
        other => panic!("expected message, got {other:?}"),
    }
}

#[test]
fn connected_app_recover_send_rejects_non_one_to_one_up_front_without_side_effects() {
    let business = with_identity("5001");
    let customer = with_identity("5002");
    let app_owner = Party::new("9001");
    app_owner
        .core
        .set_identity(
            &SetIdentityParams::new(&app_owner.user_id, SIGNING_KEY_VERSION)
                .with_client_app_id("app-1"),
        )
        .unwrap();

    // Register both hooks, then explicitly disable the key cache so we can
    // prove rejected recover_send calls do not flip set_cache_keys(true) or invoke hooks.
    let pk_calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let pk_calls_hook = Arc::clone(&pk_calls);
    let bus_rec = record(&business);
    let cust_rec = record(&customer);
    app_owner
        .core
        .set_resolve_public_keys(Some(Arc::new(move |ids| {
            pk_calls_hook.lock().unwrap().push(ids.to_vec());
            HashMap::from([
                ("5001".to_string(), vec![bus_rec.clone()]),
                ("5002".to_string(), vec![cust_rec.clone()]),
            ])
        })));
    let ck_calls = Arc::new(Mutex::new(Vec::<(String, Vec<String>)>::new()));
    let ck_calls_hook = Arc::clone(&ck_calls);
    app_owner
        .core
        .set_resolve_conversation_keys(Some(Arc::new(move |conv_id, versions| {
            ck_calls_hook
                .lock()
                .unwrap()
                .push((conv_id.to_string(), versions.to_vec()));
            Vec::new()
        })));
    app_owner.core.set_cache_keys(false);

    // 1. RecipientKeyChanged rejects groups without participant_ids, self-DMs,
    //    and bare ids up front with zero hook calls and no cache mutation.
    for bad_conv in ["g999", "5001:5001", "5002"] {
        let params = RecoverSendParams::new(bad_conv, SendProblem::RecipientKeyChanged);
        let err = app_owner
            .core
            .recover_send(&params)
            .expect_err("RecipientKeyChanged on non-1:1 must fail in connected-app mode");
        assert!(
            matches!(err, SdkError::InvalidInput(_)),
            "{bad_conv}: {err:?}"
        );
        #[cfg(feature = "bindings")]
        {
            let plan_err = app_owner
                .core
                .send_recovery_fetch_plan(&params)
                .expect_err("send_recovery_fetch_plan(RecipientKeyChanged) on non-1:1 must fail");
            assert!(
                matches!(plan_err, SdkError::InvalidInput(_)),
                "{bad_conv}: {plan_err:?}"
            );
        }
    }
    assert!(
        pk_calls.lock().unwrap().is_empty(),
        "public-key hook must not be called"
    );
    assert!(
        ck_calls.lock().unwrap().is_empty(),
        "conversation-key hook must not be called"
    );
    assert!(
        !app_owner
            .core
            .cache_keys
            .load(std::sync::atomic::Ordering::Relaxed),
        "key cache must remain disabled"
    );

    // 2. ConversationKeyOutOfDate rejects self-DMs and bare ids up front
    //    with zero hook calls and no cache mutation.
    for bad_conv in ["5001:5001", "5002"] {
        assert_eq!(app_owner.core.needs_conversation_key(bad_conv, None), None);
        let out_of_date = RecoverSendParams::new(bad_conv, SendProblem::ConversationKeyOutOfDate);
        let err = app_owner
            .core
            .recover_send(&out_of_date)
            .expect_err("ConversationKeyOutOfDate on non-1:1 must fail in connected-app mode");
        assert!(
            matches!(err, SdkError::InvalidInput(_)),
            "{bad_conv}: {err:?}"
        );
        #[cfg(feature = "bindings")]
        {
            let plan_err = app_owner
                .core
                .send_recovery_fetch_plan(&out_of_date)
                .expect_err("plan for ConversationKeyOutOfDate on non-1:1 must fail");
            assert!(
                matches!(plan_err, SdkError::InvalidInput(_)),
                "{bad_conv}: {plan_err:?}"
            );
        }
    }
    assert!(pk_calls.lock().unwrap().is_empty());
    assert!(ck_calls.lock().unwrap().is_empty());
    assert!(!app_owner
        .core
        .cache_keys
        .load(std::sync::atomic::Ordering::Relaxed));

    // 5. ConversationKeyOutOfDate on a valid non-self 1:1 still works in
    //    connected-app mode and caches the newer key for re-encryption.
    let app = connected_app_for(&app_owner, "app-1");
    let business_with_app = record(&business).with_connected_apps(vec![app]);
    customer.core.add_public_keys(&HashMap::from([
        (customer.user_id.clone(), vec![record(&customer)]),
        (business.user_id.clone(), vec![business_with_app.clone()]),
    ]));
    let rotated = customer
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![]).with_conversation_id("5001:5002"),
            "4600",
        )
        .unwrap();
    let rotated_event = key_change_event_b64(&rotated, &customer.user_id, ENFORCED_SEQUENCE);
    let key_record = crate::types::ConversationKeyRecord::new("4600", "5001:5002", rotated_event);
    app_owner.core.add_public_keys(&HashMap::from([
        (customer.user_id.clone(), vec![record(&customer)]),
        (business.user_id.clone(), vec![business_with_app]),
    ]));
    let mut ood_params = RecoverSendParams::new("5001:5002", SendProblem::ConversationKeyOutOfDate);
    ood_params.conversation_keys = Some(vec![key_record]);
    let recovery = app_owner
        .core
        .recover_send(&ood_params)
        .expect("ConversationKeyOutOfDate on 1:1 should succeed in connected-app mode");
    assert_eq!(recovery.action, crate::types::SendRecoveryAction::Reencrypt);
    assert_eq!(recovery.conversation_key_version, "4600");
}

#[test]
fn connected_app_key_change_with_mixed_passed_and_hook_connected_apps() {
    let user_a = Party::new("5001");
    let user_b = Party::new("5002");
    let app_owner = Party::new("9001");
    let app = connected_app_for(&app_owner, "app-1");

    app_owner
        .core
        .set_identity(
            &SetIdentityParams::new(&app_owner.user_id, SIGNING_KEY_VERSION)
                .with_client_app_id("app-1"),
        )
        .unwrap();

    // User A is passed with explicit connected_apps while User B is passed slim
    // (connected_apps: None) and also authorizes the same app via the hook.
    let hook_calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let hook_calls_ref = hook_calls.clone();
    let user_b_id = user_b.user_id.clone();
    let user_b_record = record(&user_b).with_connected_apps(vec![app.clone()]);
    app_owner
        .core
        .set_resolve_public_keys(Some(Arc::new(move |ids: &[String]| {
            hook_calls_ref.lock().unwrap().push(ids.to_vec());
            let mut out = HashMap::new();
            if ids.iter().any(|id| id == &user_b_id) {
                out.insert(user_b_id.clone(), vec![user_b_record.clone()]);
            }
            out
        })));

    let user_a_input = PublicKeyInput::new(
        &user_a.user_id,
        &user_a.entry.identity_public_key,
        SIGNING_KEY_VERSION,
    )
    .with_connected_apps(vec![app]);
    let user_b_slim = PublicKeyInput::new(
        &user_b.user_id,
        &user_b.entry.identity_public_key,
        SIGNING_KEY_VERSION,
    );

    let ambiguous = app_owner
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![user_a_input.clone(), user_b_slim.clone()]),
            "4700",
        )
        .unwrap_err();
    assert!(
        matches!(ambiguous, SdkError::InvalidInput(_)),
        "{ambiguous:?}"
    );
    assert!(
        ambiguous.to_string().contains("Both participants"),
        "expected ambiguity error when hook reveals second participant also lists app, got: {ambiguous}"
    );
    assert_eq!(
        *hook_calls.lock().unwrap(),
        vec![vec![user_b.user_id.clone()]],
        "hook should fetch only the participant whose passed input omitted connected_apps"
    );

    // Explicit sender_id resolves the ambiguity without re-calling the hook.
    let prepared = app_owner
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![user_a_input, user_b_slim])
                .with_identity(&user_a.user_id, SIGNING_KEY_VERSION),
            "4701",
        )
        .expect("explicit sender_id should disambiguate mixed passed + hook connected_apps");
    assert_eq!(prepared.conversation_id, "5001:5002");
    assert_eq!(
        hook_calls.lock().unwrap().len(),
        1,
        "cached participant should not trigger a repeat hook call"
    );
    assert!(prepared.action_signatures[0]
        .message_event_signature
        .third_party_app_signature
        .is_some());
}

#[test]
fn missing_public_keys_for_conversation_key_records_handles_app_signed_ckce() {
    let user = with_identity("5001");
    let peer = with_identity("5002");
    let app_owner = Party::new("9001");
    let app = connected_app_for(&app_owner, "app-1");

    app_owner
        .core
        .set_identity(
            &SetIdentityParams::new(&app_owner.user_id, SIGNING_KEY_VERSION)
                .with_client_app_id("app-1"),
        )
        .unwrap();

    let user_rec = record(&user).with_connected_apps(vec![app.clone()]);
    let peer_rec = record(&peer);
    app_owner.core.add_public_keys(&HashMap::from([
        (user.user_id.clone(), vec![user_rec.clone()]),
        (peer.user_id.clone(), vec![peer_rec.clone()]),
    ]));

    let prep = app_owner
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![]).with_conversation_id("5001:5002"),
            "7300",
        )
        .expect("app prepares 1:1 key change");
    let ckce_event_b64 = read_receipt_event_b64(
        &user.user_id,
        &prep.conversation_id,
        &prep.action_signatures[0],
        ENFORCED_SEQUENCE,
    );
    let ck_record = ConversationKeyRecord {
        conversation_id: prep.conversation_id.clone(),
        key_version: prep.conversation_key_version.clone(),
        encoded_event: ckce_event_b64,
    };

    // 1. Peer already holds the sender's key with the valid connected app:
    //    no missing public keys and no spurious resolve_public_keys call.
    peer.core.add_public_keys(&HashMap::from([(
        user.user_id.clone(),
        vec![user_rec.clone()],
    )]));
    let (resolve, calls) = hook(HashMap::from([(
        user.user_id.clone(),
        vec![user_rec.clone()],
    )]));
    peer.core.set_resolve_public_keys(Some(resolve));
    assert!(
        peer.core
            .missing_public_keys_for_conversation_key_records(std::slice::from_ref(&ck_record))
            .is_empty(),
        "app-signed CKCE with stored connected app key must not look missing"
    );
    peer.core
        .add_conversation_keys(std::slice::from_ref(&ck_record))
        .expect("peer accepts app-signed CKCE with stored key");
    assert!(
        calls.lock().unwrap().is_empty(),
        "resolve_public_keys must not be called when app key is already stored"
    );

    // 2. Rejected connected-app key binding is not reported as missing.
    let peer_rejected = with_identity("5002");
    let mut bad_app = app;
    bad_app.identity_public_key_signature = "AAAA".to_string();
    let bad_user_rec = record(&user).with_connected_apps(vec![bad_app]);
    peer_rejected
        .core
        .add_public_keys(&HashMap::from([(user.user_id.clone(), vec![bad_user_rec])]));
    assert!(
        peer_rejected
            .core
            .missing_public_keys_for_conversation_key_records(std::slice::from_ref(&ck_record))
            .is_empty(),
        "rejected connected-app key binding must not be refetched"
    );

    // 3. Fresh peer without sender's keys reports sender as missing and
    //    add_conversation_keys fetches and verifies via the hook.
    let peer_fresh = Party::new("5002");
    peer_fresh
        .core
        .import_keys(&ImportKeysParams::new(peer.core.export_keys().unwrap()))
        .unwrap();
    peer_fresh
        .core
        .set_identity(&SetIdentityParams::new("5002", SIGNING_KEY_VERSION))
        .unwrap();
    assert_eq!(
        peer_fresh
            .core
            .missing_public_keys_for_conversation_key_records(std::slice::from_ref(&ck_record)),
        vec![user.user_id.clone()]
    );
    // Use a separate fresh handle (no cooldown) to verify add_conversation_keys fetches once.
    let peer_hook = Party::new("5002");
    peer_hook
        .core
        .import_keys(&ImportKeysParams::new(peer.core.export_keys().unwrap()))
        .unwrap();
    peer_hook
        .core
        .set_identity(&SetIdentityParams::new("5002", SIGNING_KEY_VERSION))
        .unwrap();
    let (resolve_fresh, calls_fresh) =
        hook(HashMap::from([(user.user_id.clone(), vec![user_rec])]));
    peer_hook.core.set_resolve_public_keys(Some(resolve_fresh));
    peer_hook
        .core
        .add_conversation_keys(&[ck_record])
        .expect("fresh peer fetches sender keys and verifies app-signed CKCE");
    assert_eq!(*calls_fresh.lock().unwrap(), vec![vec![user.user_id]]);
}

#[test]
fn missing_public_keys_for_connected_app_slim_public_keys() {
    let user_a = Party::new("5001");
    let user_b = Party::new("5002");
    let app_owner = Party::new("9001");
    let app = connected_app_for(&app_owner, "app-1");

    app_owner
        .core
        .set_identity(
            &SetIdentityParams::new(&app_owner.user_id, SIGNING_KEY_VERSION)
                .with_client_app_id("app-1"),
        )
        .unwrap();

    let slim_a = PublicKeyInput::new(
        &user_a.user_id,
        &user_a.entry.identity_public_key,
        SIGNING_KEY_VERSION,
    );
    let slim_b = PublicKeyInput::new(
        &user_b.user_id,
        &user_b.entry.identity_public_key,
        SIGNING_KEY_VERSION,
    );

    let params = ConversationKeyChangeParams::new(vec![slim_a.clone(), slim_b.clone()]);
    assert_eq!(
        app_owner
            .core
            .missing_public_keys_for(KeyChangeCall::ConversationKeyChange(&params)),
        vec![user_a.user_id.clone(), user_b.user_id.clone()]
    );
    // Cooldown suppresses immediate repeat lookups.
    assert!(app_owner
        .core
        .missing_public_keys_for(KeyChangeCall::ConversationKeyChange(&params))
        .is_empty());

    // With explicit sender_id on a fresh instance, both slim participants are
    // reported so neither participant's connected apps are dropped.
    let app_owner_explicit = Party::new("9001");
    app_owner_explicit
        .core
        .set_identity(
            &SetIdentityParams::new(&app_owner_explicit.user_id, SIGNING_KEY_VERSION)
                .with_client_app_id("app-1"),
        )
        .unwrap();
    let explicit_params = ConversationKeyChangeParams::new(vec![slim_a.clone(), slim_b.clone()])
        .with_identity(&user_a.user_id, SIGNING_KEY_VERSION);
    assert_eq!(
        app_owner_explicit
            .core
            .missing_public_keys_for(KeyChangeCall::ConversationKeyChange(&explicit_params)),
        vec![user_a.user_id.clone(), user_b.user_id.clone()]
    );

    // Once keys are added (or connected_apps are already on the passed inputs),
    // missing_public_keys_for returns empty.
    app_owner_explicit.core.add_public_keys(&HashMap::from([
        (
            user_a.user_id.clone(),
            vec![record(&user_a).with_connected_apps(vec![app.clone()])],
        ),
        (user_b.user_id.clone(), vec![record(&user_b)]),
    ]));
    assert!(app_owner_explicit
        .core
        .missing_public_keys_for(KeyChangeCall::ConversationKeyChange(&params))
        .is_empty());

    let full_a = slim_a.with_connected_apps(vec![app]);
    let full_b = slim_b.with_connected_apps(vec![]);
    let full_params = ConversationKeyChangeParams::new(vec![full_a, full_b]);
    let app_owner_full = Party::new("9001");
    app_owner_full
        .core
        .set_identity(
            &SetIdentityParams::new(&app_owner_full.user_id, SIGNING_KEY_VERSION)
                .with_client_app_id("app-1"),
        )
        .unwrap();
    assert!(app_owner_full
        .core
        .missing_public_keys_for(KeyChangeCall::ConversationKeyChange(&full_params))
        .is_empty());
}

#[test]
fn direct_mode_slim_public_keys_fetches_connected_apps_through_hook() {
    let alice = with_identity("5201");
    let bob = with_identity("5202");
    let app_a = with_identity("9201");
    let app_b = with_identity("9202");

    let alice_rec = record(&alice).with_connected_apps(vec![connected_app_for(&app_a, "app-a")]);
    let bob_rec = record(&bob).with_connected_apps(vec![connected_app_for(&app_b, "app-b")]);

    let slim_alice = PublicKeyInput::new(
        &alice.user_id,
        &alice.entry.identity_public_key,
        SIGNING_KEY_VERSION,
    );
    let slim_bob = PublicKeyInput::new(
        &bob.user_id,
        &bob.entry.identity_public_key,
        SIGNING_KEY_VERSION,
    );

    let hook_calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let calls_ref = Arc::clone(&hook_calls);
    let alice_rec_hook = alice_rec.clone();
    let bob_rec_hook = bob_rec.clone();
    alice
        .core
        .set_resolve_public_keys(Some(Arc::new(move |ids| {
            calls_ref.lock().unwrap().push(ids.to_vec());
            let mut out = HashMap::new();
            for id in ids {
                if id == "5201" {
                    out.insert(id.clone(), vec![alice_rec_hook.clone()]);
                } else if id == "5202" {
                    out.insert(id.clone(), vec![bob_rec_hook.clone()]);
                }
            }
            out
        })));

    // 1. Direct-mode slim PublicKeyInputs (connected_apps: None) fetch both
    //    uncached participants via resolve_public_keys and wrap both apps.
    let prepared = alice
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![slim_alice.clone(), slim_bob.clone()]),
            "7700",
        )
        .expect("direct slim key change resolves connected apps via hook");
    assert_eq!(
        *hook_calls.lock().unwrap(),
        vec![vec!["5201".to_string(), "5202".to_string()]]
    );
    assert_eq!(prepared.connected_app_conversation_keys.len(), 2);
    let ckey = prepared.conversation_key.as_ref().expect("ckey present");
    for (app, owner_id) in [(&app_a, "9201"), (&app_b, "9202")] {
        let entry = prepared
            .connected_app_conversation_keys
            .iter()
            .find(|k| k.user_id == owner_id)
            .expect("app key entry present");
        let unwrapped = app
            .core
            .decrypt_conversation_key(&entry.encrypted_conversation_key)
            .expect("app decrypts conversation key");
        assert_eq!(unwrapped.to_bytes(), ckey.to_bytes());
    }

    // 2. Explicit connected_apps: Some(vec![]) stays authoritative and makes no hook calls.
    let explicit_alice = with_identity("5201");
    let explicit_calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let explicit_ref = Arc::clone(&explicit_calls);
    explicit_alice
        .core
        .set_resolve_public_keys(Some(Arc::new(move |ids| {
            explicit_ref.lock().unwrap().push(ids.to_vec());
            HashMap::new()
        })));
    let explicit_prep = explicit_alice
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![
                slim_alice.clone().with_connected_apps(vec![]),
                slim_bob.clone().with_connected_apps(vec![]),
            ]),
            "7701",
        )
        .expect("explicit empty connected_apps succeeds");
    assert!(explicit_calls.lock().unwrap().is_empty());
    assert!(explicit_prep.connected_app_conversation_keys.is_empty());

    // 3. Without a hook, slim inputs keep current behavior with no error.
    let no_hook_alice = with_identity("5201");
    let no_hook_prep = no_hook_alice
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![slim_alice, slim_bob]),
            "7702",
        )
        .expect("no-hook slim inputs still succeed");
    assert!(no_hook_prep.connected_app_conversation_keys.is_empty());
}

#[test]
fn direct_mode_recover_send_fetches_sender_connected_apps_before_local_fallback() {
    let alice = with_identity("5301");
    let bob = with_identity("5302");
    let app_a = with_identity("9301");

    let alice_rec = record(&alice).with_connected_apps(vec![connected_app_for(&app_a, "app-a")]);
    let bob_rec = record(&bob);

    // 1. Caller passes only Bob's public_keys, with a resolve_public_keys hook set:
    //    core fetches Alice (sender_id) through the hook before falling back to
    //    the local identity key, so App A receives a copy.
    let hook_calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let calls_ref = Arc::clone(&hook_calls);
    let alice_rec_hook = alice_rec.clone();
    alice
        .core
        .set_resolve_public_keys(Some(Arc::new(move |ids| {
            calls_ref.lock().unwrap().push(ids.to_vec());
            let mut out = HashMap::new();
            for id in ids {
                if id == "5301" {
                    out.insert(id.clone(), vec![alice_rec_hook.clone()]);
                }
            }
            out
        })));

    let recov = alice
        .core
        .recover_send_with_version(
            &RecoverSendParams::new("5301:5302", SendProblem::RecipientKeyChanged)
                .with_public_keys(HashMap::from([(
                    bob.user_id.clone(),
                    vec![bob_rec.clone()],
                )])),
            "7800",
        )
        .expect("recover_send fetches missing sender via hook");
    assert_eq!(*hook_calls.lock().unwrap(), vec![vec!["5301".to_string()]]);
    let kc = recov.key_change.expect("key_change present");
    assert_eq!(kc.connected_app_conversation_keys.len(), 1);
    assert_eq!(kc.connected_app_conversation_keys[0].user_id, app_a.user_id);
    let unwrapped = app_a
        .core
        .decrypt_conversation_key(&kc.connected_app_conversation_keys[0].encrypted_conversation_key)
        .expect("app A decrypts recovered key");
    assert_eq!(
        unwrapped.to_bytes(),
        kc.conversation_key.as_ref().unwrap().to_bytes()
    );

    // 2. When the hook returns nothing for sender_id, core falls back to the
    //    local identity key with no connected apps and no error.
    let empty_hook_alice = with_identity("5301");
    let empty_calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let empty_ref = Arc::clone(&empty_calls);
    empty_hook_alice
        .core
        .set_resolve_public_keys(Some(Arc::new(move |ids| {
            empty_ref.lock().unwrap().push(ids.to_vec());
            HashMap::new()
        })));
    let fallback_recov = empty_hook_alice
        .core
        .recover_send_with_version(
            &RecoverSendParams::new("5301:5302", SendProblem::RecipientKeyChanged)
                .with_public_keys(HashMap::from([(
                    bob.user_id.clone(),
                    vec![bob_rec.clone()],
                )])),
            "7801",
        )
        .expect("empty hook for sender falls back to local identity");
    assert_eq!(*empty_calls.lock().unwrap(), vec![vec!["5301".to_string()]]);
    assert!(fallback_recov
        .key_change
        .expect("key_change present")
        .connected_app_conversation_keys
        .is_empty());

    // 3. Without a hook, passing only Bob's records keeps the local-identity fallback.
    let no_hook_alice = with_identity("5301");
    let no_hook_recov = no_hook_alice
        .core
        .recover_send_with_version(
            &RecoverSendParams::new("5301:5302", SendProblem::RecipientKeyChanged)
                .with_public_keys(HashMap::from([(bob.user_id.clone(), vec![bob_rec])])),
            "7802",
        )
        .expect("no-hook partial public_keys falls back to local identity");
    assert!(no_hook_recov
        .key_change
        .expect("key_change present")
        .connected_app_conversation_keys
        .is_empty());
}

#[test]
fn connected_app_self_owned_error_guides_normal_session() {
    let app_owner = Party::new("9001");
    let peer = Party::new("5002");
    let app = connected_app_for(&app_owner, "app-1");

    app_owner
        .core
        .set_identity(
            &SetIdentityParams::new(&app_owner.user_id, SIGNING_KEY_VERSION)
                .with_client_app_id("app-1"),
        )
        .unwrap();
    app_owner.core.add_public_keys(&HashMap::from([
        (
            app_owner.user_id.clone(),
            vec![record(&app_owner).with_connected_apps(vec![app])],
        ),
        (peer.user_id.clone(), vec![record(&peer)]),
    ]));

    // 1. Explicit sender_id == owner_id.
    let err = app_owner
        .core
        .prepare_mark_conversation_read(
            &MarkConversationReadParams::new("5002:9001", ENFORCED_SEQUENCE)
                .with_sender_id(&app_owner.user_id),
        )
        .unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err:?}");
    let msg = err.to_string();
    assert!(msg.contains("app owner"), "{msg}");
    assert!(msg.contains("without clientAppId"), "{msg}");

    // 2. Omitted sender_id where only the app owner authorizes the app.
    let err = app_owner
        .core
        .prepare_mark_conversation_read(&MarkConversationReadParams::new(
            "5002:9001",
            ENFORCED_SEQUENCE,
        ))
        .unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err:?}");
    let msg = err.to_string();
    assert!(msg.contains("app owner"), "{msg}");
    assert!(msg.contains("without clientAppId"), "{msg}");
}

#[test]
fn prepare_conversation_delete_direct_and_connected_app_one_to_one_actions() {
    use crate::types::{Event, SettingsChange};

    let user = with_identity("5001");
    let peer = with_identity("5002");
    let app_owner = Party::new("9001");
    let app = connected_app_for(&app_owner, "app-1");

    let user_rec = record(&user).with_connected_apps(vec![app.clone()]);
    let peer_rec = record(&peer);

    // 1. Direct prepare_conversation_delete on 1:1 (A-B, A:B, bare id) and group.
    peer.core.add_public_keys(&HashMap::from([
        (user.user_id.clone(), vec![user_rec.clone()]),
        (peer.user_id.clone(), vec![peer_rec.clone()]),
    ]));
    user.core.add_public_keys(&HashMap::from([
        (user.user_id.clone(), vec![user_rec.clone()]),
        (peer.user_id.clone(), vec![peer_rec.clone()]),
    ]));

    let direct_del = user
        .core
        .prepare_conversation_delete(&ConversationDeleteParams::new("5001-5002"))
        .expect("direct prepare_conversation_delete on 1:1");
    assert_eq!(direct_del.rest_conversation_id, "5001-5002");
    assert_eq!(direct_del.action_signatures.len(), 1);
    let direct_sig = &direct_del.action_signatures[0];
    assert!(direct_sig
        .message_event_signature
        .third_party_app_signature
        .is_none());
    let direct_event = read_receipt_event_b64("5001", "5001:5002", direct_sig, ENFORCED_SEQUENCE);
    let dec = peer
        .core
        .decrypt_event(&DecryptEventParams::new(direct_event, HashMap::new()))
        .expect("peer verifies direct ConversationDeleteEvent");
    assert!(matches!(
        dec,
        Event::ConversationDeleted(ref d) if d.verified && !d.clear_all_messages
    ));

    let group_del = user
        .core
        .prepare_conversation_delete(&ConversationDeleteParams::new("g999"))
        .expect("direct prepare_conversation_delete on group");
    assert_eq!(group_del.rest_conversation_id, "g999");

    let empty_err = user
        .core
        .prepare_conversation_delete(&ConversationDeleteParams::new(""))
        .unwrap_err();
    assert!(matches!(empty_err, SdkError::InvalidInput(_)));

    // 2. Connected-app mode: all 7 1:1 action prepares resolve sender via hook,
    //    emit third_party_app_signature with the four outer fields omitted, and
    //    verify end-to-end when decrypted by participants.
    app_owner
        .core
        .set_identity(
            &SetIdentityParams::new(&app_owner.user_id, SIGNING_KEY_VERSION)
                .with_client_app_id("app-1"),
        )
        .unwrap();
    let (resolve, calls) = hook(HashMap::from([
        (user.user_id.clone(), vec![user_rec.clone()]),
        (peer.user_id.clone(), vec![peer_rec.clone()]),
    ]));
    app_owner.core.set_resolve_public_keys(Some(resolve));

    let assert_app_sig = |action: &PreparedAction, body_sig_field: &str| {
        assert_eq!(action.rest_conversation_id, "5001-5002");
        assert_eq!(action.action_signatures.len(), 1);
        let sig = &action.action_signatures[0].message_event_signature;
        assert!(sig.signature.is_empty());
        assert!(sig.signature_version.is_empty());
        assert!(sig.public_key_version.is_empty());
        assert!(sig.signing_public_key.is_empty());
        let tp = sig
            .third_party_app_signature
            .as_ref()
            .expect("third_party_app_signature present");
        assert_eq!(tp.client_application_id.as_deref(), Some("app-1"));
        assert_eq!(tp.owner_user_id.as_deref(), Some("9001"));
        assert_eq!(tp.public_key_version, SIGNING_KEY_VERSION);
        assert!(!tp.signature.is_empty());
        let body_sig = action.request_body[body_sig_field][0]["message_event_signature"]
            .as_object()
            .expect("request_body signature object");
        assert_eq!(
            body_sig.keys().cloned().collect::<Vec<_>>(),
            vec!["third_party_app_signature".to_string()]
        );
        assert!(body_sig["third_party_app_signature"]
            .get("signing_public_key")
            .is_none());
    };

    // 2a. Message delete (for self and for all)
    for delete_for_all in [false, true] {
        let act = app_owner
            .core
            .prepare_message_delete(&MessageDeleteParams::new(
                "5001-5002",
                vec!["101".into(), "102".into()],
                delete_for_all,
            ))
            .expect("connected-app prepare_message_delete");
        assert_app_sig(&act, "action_signatures");
        let ev = read_receipt_event_b64(
            "5001",
            "5001:5002",
            &act.action_signatures[0],
            ENFORCED_SEQUENCE,
        );
        let dec = peer
            .core
            .decrypt_event(&DecryptEventParams::new(ev, HashMap::new()))
            .expect("peer verifies app-signed MessageDeleteEvent");
        assert!(matches!(
            dec,
            Event::MessageDeleted(ref d)
                if d.verified
                    && d.delete_for_all == delete_for_all
                    && d.meta.sender_id.as_deref() == Some("5001")
                    && d.sequence_ids == vec!["101".to_string(), "102".to_string()]
        ));
    }
    assert_eq!(calls.lock().unwrap().len(), 1);

    // 2b. Message TTL change and remove
    let ttl_set = app_owner
        .core
        .prepare_message_ttl_change(&MessageTtlChangeParams::new("5001:5002", 86_400_000))
        .expect("connected-app prepare_message_ttl_change");
    assert_app_sig(&ttl_set, "action_signatures");
    let ev = read_receipt_event_b64(
        "5001",
        "5001:5002",
        &ttl_set.action_signatures[0],
        ENFORCED_SEQUENCE,
    );
    let dec = peer
        .core
        .decrypt_event(&DecryptEventParams::new(ev, HashMap::new()))
        .expect("peer verifies app-signed MessageDurationChange");
    assert!(matches!(
        dec,
        Event::SettingsChange(ref s)
            if s.verified && matches!(s.change, SettingsChange::MessageDuration { ttl_msec: 86_400_000, .. })
    ));

    let ttl_rm = app_owner
        .core
        .prepare_message_ttl_remove(&MessageTtlRemoveParams::new("5001:5002"))
        .expect("connected-app prepare_message_ttl_remove");
    assert_app_sig(&ttl_rm, "action_signatures");
    let ev = read_receipt_event_b64(
        "5001",
        "5001:5002",
        &ttl_rm.action_signatures[0],
        ENFORCED_SEQUENCE,
    );
    let dec = peer
        .core
        .decrypt_event(&DecryptEventParams::new(ev, HashMap::new()))
        .expect("peer verifies app-signed MessageDurationRemove");
    assert!(matches!(
        dec,
        Event::SettingsChange(ref s)
            if s.verified && matches!(s.change, SettingsChange::MessageDurationRemoved)
    ));

    // 2c. Mute and unmute (signed on acted-for user's self conversation 5001:5001)
    for muted in [true, false] {
        let act = app_owner
            .core
            .prepare_conversation_mute(&ConversationMuteParams::new("5001-5002", muted))
            .expect("connected-app prepare_conversation_mute");
        assert_app_sig(&act, "action_signatures");
        let ev = read_receipt_event_b64(
            "5001",
            "5001:5001",
            &act.action_signatures[0],
            ENFORCED_SEQUENCE,
        );
        let dec = user
            .core
            .decrypt_event(&DecryptEventParams::new(ev, HashMap::new()))
            .expect("user verifies app-signed Mute/UnmuteConversation");
        let expected_match = if muted {
            matches!(dec, Event::SettingsChange(ref s) if s.verified && matches!(s.change, SettingsChange::Muted))
        } else {
            matches!(dec, Event::SettingsChange(ref s) if s.verified && matches!(s.change, SettingsChange::Unmuted))
        };
        assert!(expected_match, "unexpected mute decrypt: {dec:?}");
    }

    // 2d. Screen capture (blocking + detection enable/disable)
    for (change, field) in [
        (
            ScreenCaptureChange::BlockingEnabled,
            "blocking_action_signatures",
        ),
        (
            ScreenCaptureChange::BlockingDisabled,
            "blocking_action_signatures",
        ),
        (
            ScreenCaptureChange::DetectionEnabled,
            "detection_action_signatures",
        ),
        (
            ScreenCaptureChange::DetectionDisabled,
            "detection_action_signatures",
        ),
    ] {
        let act = app_owner
            .core
            .prepare_screen_capture(&ScreenCaptureParams::new("5001:5002", change))
            .expect("connected-app prepare_screen_capture");
        assert_app_sig(&act, field);
        let ev = read_receipt_event_b64(
            "5001",
            "5001:5002",
            &act.action_signatures[0],
            ENFORCED_SEQUENCE,
        );
        let dec = peer
            .core
            .decrypt_event(&DecryptEventParams::new(ev, HashMap::new()))
            .expect("peer verifies app-signed ScreenCapture change");
        assert!(matches!(dec, Event::SettingsChange(ref s) if s.verified));
    }

    // 2e. Archive and unarchive
    for archived in [true, false] {
        let act = app_owner
            .core
            .prepare_conversation_archive(&ConversationArchiveParams::new("5001:5002", archived))
            .expect("connected-app prepare_conversation_archive");
        assert_app_sig(&act, "action_signatures");
        let ev = read_receipt_event_b64(
            "5001",
            "5001:5002",
            &act.action_signatures[0],
            ENFORCED_SEQUENCE,
        );
        let dec = peer
            .core
            .decrypt_event(&DecryptEventParams::new(ev, HashMap::new()))
            .expect("peer verifies app-signed Archive/Unarchive");
        let expected_match = if archived {
            matches!(dec, Event::SettingsChange(ref s) if s.verified && matches!(s.change, SettingsChange::Archived))
        } else {
            matches!(dec, Event::SettingsChange(ref s) if s.verified && matches!(s.change, SettingsChange::Unarchived))
        };
        assert!(expected_match, "unexpected archive decrypt: {dec:?}");
    }

    // 2f. Conversation delete
    let conv_del = app_owner
        .core
        .prepare_conversation_delete(&ConversationDeleteParams::new("5001-5002"))
        .expect("connected-app prepare_conversation_delete");
    assert_app_sig(&conv_del, "action_signatures");
    let ev = read_receipt_event_b64(
        "5001",
        "5001:5002",
        &conv_del.action_signatures[0],
        ENFORCED_SEQUENCE,
    );
    let dec = peer
        .core
        .decrypt_event(&DecryptEventParams::new(ev, HashMap::new()))
        .expect("peer verifies app-signed ConversationDeleteEvent");
    assert!(matches!(
        dec,
        Event::ConversationDeleted(ref d)
            if d.verified && !d.clear_all_messages && d.meta.sender_id.as_deref() == Some("5001")
    ));

    // 3. Explicit with_sender_id disambiguates when both participants authorize the app.
    let both_peer_rec = record(&peer).with_connected_apps(vec![app]);
    app_owner.core.add_public_keys(&HashMap::from([(
        peer.user_id.clone(),
        vec![both_peer_rec],
    )]));
    let ambig = app_owner
        .core
        .prepare_conversation_delete(&ConversationDeleteParams::new("5001:5002"))
        .unwrap_err();
    assert!(matches!(ambig, SdkError::InvalidInput(_)));
    assert!(ambig.to_string().contains("Both participants"), "{ambig}");

    let disambig = app_owner
        .core
        .prepare_conversation_delete(
            &ConversationDeleteParams::new("5001:5002").with_sender_id("5002"),
        )
        .expect("with_sender_id disambiguates");
    assert_app_sig(&disambig, "action_signatures");
    let del_disambig = app_owner
        .core
        .prepare_message_delete(
            &MessageDeleteParams::new("5001:5002", vec!["10".into()], false).with_sender_id("5002"),
        )
        .expect("MessageDeleteParams::with_sender_id disambiguates");
    assert_app_sig(&del_disambig, "action_signatures");
    let _ = app_owner
        .core
        .prepare_message_ttl_change(
            &MessageTtlChangeParams::new("5001:5002", 60_000).with_sender_id("5002"),
        )
        .unwrap();
    let _ = app_owner
        .core
        .prepare_message_ttl_remove(
            &MessageTtlRemoveParams::new("5001:5002").with_sender_id("5002"),
        )
        .unwrap();
    let _ = app_owner
        .core
        .prepare_conversation_mute(
            &ConversationMuteParams::new("5001:5002", true).with_sender_id("5002"),
        )
        .unwrap();
    let _ = app_owner
        .core
        .prepare_screen_capture(
            &ScreenCaptureParams::new("5001:5002", ScreenCaptureChange::BlockingEnabled)
                .with_sender_id("5002"),
        )
        .unwrap();
    let _ = app_owner
        .core
        .prepare_conversation_archive(
            &ConversationArchiveParams::new("5001:5002", true).with_sender_id("5002"),
        )
        .unwrap();

    // 4. Groups, self-DMs, and bare ids are rejected up front without calling the hook.
    let isolated = Party::new("9002");
    isolated
        .core
        .set_identity(
            &SetIdentityParams::new(&isolated.user_id, SIGNING_KEY_VERSION)
                .with_client_app_id("app-2"),
        )
        .unwrap();
    let (iso_resolve, iso_calls) = hook(HashMap::new());
    isolated.core.set_resolve_public_keys(Some(iso_resolve));
    for bad in ["g999", "5001:5001", "5002"] {
        assert!(isolated
            .core
            .prepare_message_delete(&MessageDeleteParams::new(bad, vec!["1".into()], true))
            .is_err());
        assert!(isolated
            .core
            .prepare_message_ttl_change(&MessageTtlChangeParams::new(bad, 60_000))
            .is_err());
        assert!(isolated
            .core
            .prepare_message_ttl_remove(&MessageTtlRemoveParams::new(bad))
            .is_err());
        assert!(isolated
            .core
            .prepare_conversation_mute(&ConversationMuteParams::new(bad, true))
            .is_err());
        assert!(isolated
            .core
            .prepare_screen_capture(&ScreenCaptureParams::new(
                bad,
                ScreenCaptureChange::BlockingEnabled,
            ))
            .is_err());
        assert!(isolated
            .core
            .prepare_conversation_archive(&ConversationArchiveParams::new(bad, true))
            .is_err());
        assert!(isolated
            .core
            .prepare_conversation_delete(&ConversationDeleteParams::new(bad))
            .is_err());
    }
    assert!(
        iso_calls.lock().unwrap().is_empty(),
        "rejected non-1:1 targets must not call resolve_public_keys"
    );
}

#[test]
fn connected_app_group_sends_actions_and_key_changes_round_trip() {
    let user = Party::new("5001");
    let peer = Party::new("5002");
    let third = Party::new("5003");
    let app_owner = Party::new("9001");
    let app = connected_app_for(&app_owner, "app-1");

    app_owner
        .core
        .set_identity(
            &SetIdentityParams::new(&app_owner.user_id, SIGNING_KEY_VERSION)
                .with_client_app_id("app-1"),
        )
        .unwrap();

    let user_rec = record(&user).with_connected_apps(vec![app.clone()]);
    let peer_rec = record(&peer);
    let third_rec = record(&third);
    let all_records = HashMap::from([
        (user.user_id.clone(), vec![user_rec.clone()]),
        (peer.user_id.clone(), vec![peer_rec.clone()]),
        (third.user_id.clone(), vec![third_rec.clone()]),
    ]);
    app_owner.core.add_public_keys(&all_records);
    peer.core.add_public_keys(&all_records);

    let group_id = "g999";

    // 1. Group create, members add, members remove, and group key rotation
    //    infer the unique authorizing member when unambiguous, sign every
    //    action with third_party_app_signature, and omit connected_app_conversation_keys.
    let created = app_owner
        .core
        .prepare_group_create_with_version(
            &GroupCreateParams::new(
                vec![recipient(&user), recipient(&peer)],
                group_id,
                vec!["5001".into(), "5002".into()],
                vec!["5001".into()],
            )
            .with_title("Team Chat"),
            "4701",
        )
        .expect("connected-app prepare_group_create");
    assert_eq!(created.conversation_id, group_id);
    assert!(created.connected_app_conversation_keys.is_empty());
    assert!(created
        .request_body
        .get("connected_app_conversation_keys")
        .is_none());
    assert_eq!(created.action_signatures.len(), 2);
    for sig in &created.action_signatures {
        assert!(sig
            .message_event_signature
            .third_party_app_signature
            .is_some());
        assert!(sig.message_event_signature.signature.is_empty());
    }
    let ckey = created.conversation_key.as_ref().unwrap().clone();
    let ckey_bytes = ckey.to_bytes().to_vec();

    let added = app_owner
        .core
        .prepare_group_members_change_with_version(
            &GroupMembersChangeParams::new(
                vec![recipient(&user), recipient(&peer), recipient(&third)],
                group_id,
                vec!["5003".into()],
                vec!["5001".into(), "5002".into()],
                vec!["5001".into()],
                vec![],
            ),
            "4702",
        )
        .expect("connected-app prepare_group_members_change");
    assert!(added.connected_app_conversation_keys.is_empty());
    assert_eq!(added.action_signatures.len(), 2);
    for sig in &added.action_signatures {
        assert!(sig
            .message_event_signature
            .third_party_app_signature
            .is_some());
    }

    let removed = app_owner
        .core
        .prepare_group_members_remove_with_version(
            &GroupMembersRemoveParams::new(
                vec![recipient(&user), recipient(&peer)],
                group_id,
                vec!["5003".into()],
            ),
            "4703",
        )
        .expect("connected-app prepare_group_members_remove");
    assert!(removed.connected_app_conversation_keys.is_empty());
    assert_eq!(removed.action_signatures.len(), 2);
    for sig in &removed.action_signatures {
        assert!(sig
            .message_event_signature
            .third_party_app_signature
            .is_some());
    }

    let rotated = app_owner
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![recipient(&user), recipient(&peer)])
                .with_conversation_id(group_id),
            "4704",
        )
        .expect("connected-app group key rotation");
    assert!(rotated.connected_app_conversation_keys.is_empty());
    assert!(rotated
        .request_body
        .get("connected_app_conversation_keys")
        .is_none());
    assert!(rotated.action_signatures[0]
        .message_event_signature
        .third_party_app_signature
        .is_some());

    // 2. Group sends and group actions require explicit sender_id and verify on recipient.
    let sent = app_owner
        .core
        .encrypt_message(
            &EncryptMessageParams::new(group_id, "hello group")
                .with_sender_id("5001")
                .with_conversation_key(ckey_bytes.clone(), "4701"),
        )
        .expect("connected-app group encrypt_message");
    let dec = peer
        .core
        .decrypt_event(&DecryptEventParams::new(
            sent.event_b64,
            HashMap::from([("4701".to_string(), ckey)]),
        ))
        .expect("peer decrypts app-signed group message");
    assert!(matches!(
        dec,
        Event::Message(ref m)
            if m.verified
                && m.meta.sender_id.as_deref() == Some("5001")
                && matches!(m.content, MessageContent::Text { ref text, .. } if text == "hello group")
    ));

    let title_change = app_owner
        .core
        .prepare_group_title_change(
            &GroupTitleChangeParams::new(group_id, "Renamed")
                .with_sender_id("5001")
                .with_conversation_key(ckey_bytes.clone(), "4701"),
        )
        .expect("connected-app prepare_group_title_change");
    assert!(title_change.action_signatures[0]
        .message_event_signature
        .third_party_app_signature
        .is_some());

    for act in [
        app_owner
            .core
            .prepare_group_leave(&GroupLeaveParams::new(group_id).with_sender_id("5001"))
            .unwrap(),
        app_owner
            .core
            .prepare_group_admins_add(
                &GroupAdminsAddParams::new(group_id, vec!["5002".into()]).with_sender_id("5001"),
            )
            .unwrap(),
        app_owner
            .core
            .prepare_group_admins_remove(
                &GroupAdminsRemoveParams::new(group_id, vec!["5002".into()]).with_sender_id("5001"),
            )
            .unwrap(),
        app_owner
            .core
            .prepare_group_avatar_change(
                &GroupAvatarChangeParams::new(group_id, "https://example.com/a.png", "4701")
                    .with_sender_id("5001"),
            )
            .unwrap(),
        app_owner
            .core
            .prepare_group_invite_enable(
                &GroupInviteEnableParams::new(
                    group_id,
                    "https://x.com/i/chat/group_join/g999/abcdefghij",
                )
                .with_sender_id("5001"),
            )
            .unwrap(),
        app_owner
            .core
            .prepare_group_invite_disable(
                &GroupInviteDisableParams::new(group_id).with_sender_id("5001"),
            )
            .unwrap(),
        app_owner
            .core
            .prepare_group_join_request(
                &GroupJoinRequestParams::new(group_id).with_sender_id("5001"),
            )
            .unwrap(),
        app_owner
            .core
            .prepare_group_join_reject(
                &GroupJoinRejectParams::new(group_id, vec!["5003".into()]).with_sender_id("5001"),
            )
            .unwrap(),
        app_owner
            .core
            .prepare_message_delete(
                &MessageDeleteParams::new(group_id, vec!["10".into()], true).with_sender_id("5001"),
            )
            .unwrap(),
        app_owner
            .core
            .prepare_conversation_archive(
                &ConversationArchiveParams::new(group_id, true).with_sender_id("5001"),
            )
            .unwrap(),
        app_owner
            .core
            .prepare_conversation_delete(
                &ConversationDeleteParams::new(group_id).with_sender_id("5001"),
            )
            .unwrap(),
        app_owner
            .core
            .prepare_conversation_mute(
                &ConversationMuteParams::new(group_id, true).with_sender_id("5001"),
            )
            .unwrap(),
    ] {
        assert_eq!(act.rest_conversation_id, group_id);
        for sig in &act.action_signatures {
            assert!(sig
                .message_event_signature
                .third_party_app_signature
                .is_some());
        }
    }

    // 3. When multiple group members authorize the app, key-change calls require
    //    explicit sender_id to disambiguate.
    app_owner.core.add_public_keys(&HashMap::from([(
        peer.user_id.clone(),
        vec![record(&peer).with_connected_apps(vec![app])],
    )]));
    let ambig = app_owner
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![recipient(&user), recipient(&peer)])
                .with_conversation_id(group_id),
            "4705",
        )
        .unwrap_err();
    assert!(matches!(ambig, SdkError::InvalidInput(_)));
    let disambig = app_owner
        .core
        .prepare_conversation_key_change_with_version(
            &ConversationKeyChangeParams::new(vec![recipient(&user), recipient(&peer)])
                .with_conversation_id(group_id)
                .with_sender_id("5002"),
            "4705",
        )
        .expect("explicit sender_id disambiguates group key change");
    assert!(disambig.connected_app_conversation_keys.is_empty());
    assert!(disambig.action_signatures[0]
        .message_event_signature
        .third_party_app_signature
        .is_some());
}
