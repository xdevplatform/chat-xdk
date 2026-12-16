use super::*;
use crate::files::{
    chat_xdk_decrypt_file, chat_xdk_encrypt_file, chat_xdk_file_decryptor_finish,
    chat_xdk_file_decryptor_free, chat_xdk_file_decryptor_new, chat_xdk_file_decryptor_push,
};
use crate::prepare::{
    chat_xdk_prepare_conversation_key_change, chat_xdk_prepare_group_avatar_change,
};

/// Take a string the library returned, freeing it.
fn take(ptr: *mut c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
    chat_xdk_free_string(ptr);
    Some(text)
}

/// The data of a result that must succeed.
fn data(result: FfiResult) -> Option<String> {
    let error = take(result.error);
    assert!(error.is_none(), "unexpected error: {error:?}");
    take(result.data)
}

/// The error document of a result that must fail.
fn error(result: FfiResult) -> serde_json::Value {
    assert!(take(result.data).is_none());
    serde_json::from_str(&take(result.error).expect("an error")).unwrap()
}

fn c(text: &str) -> CString {
    CString::new(text).unwrap()
}

/// A chat with fresh keys, signing as user 1001, and no Juicebox config.
fn new_chat() -> *mut ChatHandle {
    let mut chat = std::ptr::null_mut();
    data(chat_xdk_new(std::ptr::null(), &mut chat));
    assert!(!chat.is_null());
    data(chat_xdk_generate_keypairs(chat));
    let identity = c(r#"{"user_id":"1001","signing_key_version":"1"}"#);
    data(chat_xdk_set_identity(chat, identity.as_ptr()));
    chat
}

/// The signature version a message sent from `chat` signs at: "7" for v0,
/// "10" for v1.
fn send(chat: *mut ChatHandle) -> String {
    let params = c(&serde_json::json!({
        "conversation_id": "1001:2002",
        "text": "hi",
        "conversation_key": BASE64.encode([7u8; 32]),
        "conversation_key_version": "1",
    })
    .to_string());
    let payload: serde_json::Value =
        serde_json::from_str(&data(chat_xdk_encrypt_message(chat, params.as_ptr())).unwrap())
            .unwrap();
    payload["signature_info"]["signature_version"]
        .as_str()
        .unwrap()
        .to_string()
}

fn answer(chat: *mut ChatHandle, status: i32, body: &[u8]) {
    data(chat_xdk_set_feature_switches(
        chat,
        status,
        body.as_ptr(),
        body.len(),
    ));
}

#[test]
fn the_feature_switch_constants_are_the_cores() {
    assert_eq!(
        CHAT_XDK_FEATURES_TIMEOUT_MS,
        chat_xdk_core::FEATURES_TIMEOUT_MS
    );
    assert_eq!(CHAT_XDK_FEATURES_MAX_BODY, chat_xdk_core::FEATURES_MAX_BODY);
    assert_eq!(
        CHAT_XDK_FEATURES_REFRESH_MS,
        chat_xdk_core::FEATURES_REFRESH_MS
    );
    let header = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../go/chatxdk/include/chat_xdk.h"
    ))
    .unwrap();
    let endpoint = format!(
        "#define CHAT_XDK_FEATURES_ENDPOINT \"{}\"",
        chat_xdk_core::FEATURES_ENDPOINT
    );
    assert!(header.contains(&endpoint), "the header lacks {endpoint}");
}

#[test]
fn a_caller_hands_a_chat_each_answer_for_its_senders_url() {
    let on = br#"{"features":{"v1_send":true}}"#;
    let chat = new_chat();
    assert_eq!(
        data(chat_xdk_feature_switches_url(chat)).as_deref(),
        Some(format!("{}?bucket=1001", chat_xdk_core::FEATURES_ENDPOINT).as_str()),
        "the bucket of user 1001"
    );
    assert_eq!(send(chat), "7", "no answer: v0");
    answer(chat, 200, on);
    assert_eq!(send(chat), "10");
    answer(chat, 200, br#"{"features":{"v1_send":false}}"#);
    assert_eq!(send(chat), "7", "a later answer replaces it");
    chat_xdk_free(chat);
    assert_eq!(
        error(chat_xdk_feature_switches_url(std::ptr::null()))["kind"],
        "invalid_input"
    );

    let mut oversized = on.to_vec();
    oversized.resize(CHAT_XDK_FEATURES_MAX_BODY + 1, b' ');
    for (status, body) in [
        (404, on.as_slice()),
        (0, b"".as_slice()),
        (200, b"not json".as_slice()),
        (200, oversized.as_slice()),
    ] {
        let chat = new_chat();
        answer(chat, status, body);
        assert_eq!(send(chat), "7", "{status} {}", body.len());
        answer(chat, 200, on);
        assert_eq!(send(chat), "10", "the answer to a retried request");
        chat_xdk_free(chat);
    }

    let chat = new_chat();
    data(chat_xdk_set_feature_switches(
        chat,
        200,
        std::ptr::null(),
        0,
    ));
    assert_eq!(send(chat), "7", "an empty answer");
    chat_xdk_free(chat);
    assert_eq!(
        error(chat_xdk_set_feature_switches(
            std::ptr::null(),
            200,
            std::ptr::null(),
            0
        ))["kind"],
        "invalid_input"
    );
}

#[test]
fn a_group_leave_signs_at_the_version_sends_sign_at() {
    let chat = new_chat();
    let leave = || {
        let params = c(r#"{"conversation_id":"g100"}"#);
        let prepared: serde_json::Value = serde_json::from_str(
            &data(prepare::chat_xdk_prepare_group_leave(chat, params.as_ptr())).unwrap(),
        )
        .unwrap();
        prepared["action_signatures"].as_array().unwrap().clone()
    };
    let signed_at = |signatures: &[serde_json::Value]| -> Vec<String> {
        signatures
            .iter()
            .map(|s| s["message_event_signature"]["signature_version"].to_string())
            .collect()
    };
    assert_eq!(signed_at(&leave()), [r#""7""#, r#""7""#]);
    answer(chat, 200, br#"{"features":{"v1_send":true}}"#);
    let signatures = leave();
    assert_eq!(signed_at(&signatures), [r#""10""#, r#""10""#]);
    for (signature, fields) in signatures.iter().zip([
        "GroupChangeEvent.GroupMemberRemoveChange,{id},1001,g100,1001,signature_version=10",
        "ConversationDeleteEvent,{id},1001,g100,signature_version=10",
    ]) {
        let payload = fields.replace("{id}", signature["message_id"].as_str().unwrap());
        let signed = &signature["message_event_signature"];
        let public_key = c(signed["signing_public_key"].as_str().unwrap());
        let unpadded = signed["signature"].as_str().unwrap();
        let raw = c(&format!(
            "{unpadded}{}",
            "=".repeat((4 - unpadded.len() % 4) % 4)
        ));
        let valid = data(signing::chat_xdk_verify(
            chat,
            public_key.as_ptr(),
            raw.as_ptr(),
            payload.as_ptr(),
            payload.len(),
        ));
        assert_eq!(valid.as_deref(), Some("true"), "{payload}");
    }
    chat_xdk_free(chat);
}

#[test]
fn invalid_entities_and_attachments_fail_with_invalid_input() {
    let chat = new_chat();
    let encrypt = |fields: serde_json::Value| {
        let mut params = serde_json::json!({
            "conversation_id": "1001:2002",
            "text": "hi @bob",
            "conversation_key": BASE64.encode([7u8; 32]),
            "conversation_key_version": "1",
        });
        params
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        let params = c(&params.to_string());
        error(chat_xdk_encrypt_message(chat, params.as_ptr()))
    };
    let invalid_input = |message: String| {
        serde_json::json!({
            "kind": "invalid_input",
            "message": message,
        })
    };
    for entity_type in ["bogus", ""] {
        assert_eq!(
            encrypt(serde_json::json!({ "entities": [[3, 7, entity_type]] })),
            invalid_input(format!(
                "Invalid entity_type '{entity_type}': pass url, mention, hashtag, cashtag, \
                 email, address or phone_number"
            ))
        );
    }
    for (start, end, problem) in [
        (-1, 4, "offsets count UTF-16 code units of the text, from 0"),
        (5, 3, "end is before start"),
        (3, 3, "range is empty (start must be less than end)"),
        (
            3,
            8,
            "end is past the end of the text, which is 7 UTF-16 code units",
        ),
    ] {
        assert_eq!(
            encrypt(serde_json::json!({ "entities": [[start, end, "mention"]] })),
            invalid_input(format!("Invalid entity offsets {start}..{end}: {problem}"))
        );
    }
    assert_eq!(
        encrypt(serde_json::json!({ "text": "😀 @bob", "entities": [[0, 1, "mention"]] })),
        invalid_input("Invalid entity offsets 0..1: end (1) splits a UTF-16 surrogate pair".into())
    );
    let photo = |filesize_bytes: i64, filename: &str| {
        serde_json::json!({
            "attachment_type": "media",
            "media_hash_key": "photo",
            "width": 100,
            "height": 100,
            "filesize_bytes": filesize_bytes,
            "filename": filename,
        })
    };
    let banner = serde_json::json!({
        "attachment_type": "url",
        "url": "https://example.com",
        "banner_image": { "media_hash_key": "banner", "filesize_bytes": 0, "filename": "b.png" },
    });
    let mut negative_width = photo(1000, "photo.jpg");
    negative_width["width"] = (-1).into();
    let mut short_hash = photo(1000, "photo.jpg");
    short_hash["plaintext_sha256"] = "c2hvcnQ=".into();
    for (attachment, message) in [
        (
            short_hash,
            "media_hash_key 'photo' has plaintext_sha256 'c2hvcnQ=': pass the base64 SHA-256 \
             of the file's plaintext bytes (32 bytes)",
        ),
        (
            photo(1000, ""),
            "media_hash_key 'photo' has an empty filename: pass the file's original name",
        ),
        (
            banner,
            "media_hash_key 'banner' has filesize_bytes 0: pass the encrypted file's size, \
             which encrypted_file_size gives",
        ),
        (
            negative_width,
            "media_hash_key 'photo' has width -1: pass the width in pixels, 0 or more",
        ),
        (
            serde_json::json!({ "attachment_type": "url", "url": "" }),
            "a URL card's url is empty: pass the link the card shows",
        ),
        (
            serde_json::json!({ "attachment_type": "post" }),
            "a post attachment has neither rest_id nor post_url: pass the post's id or its URL",
        ),
    ] {
        assert_eq!(
            encrypt(serde_json::json!({ "attachments": [attachment] })),
            invalid_input(message.to_string())
        );
    }
    chat_xdk_free(chat);
}

#[test]
fn files_round_trip_under_a_key_the_caller_holds() {
    use crate::files::{chat_xdk_decrypt_file_with_key, chat_xdk_encrypt_file_with_key};
    let chat = new_chat();
    let key = BASE64.encode([7u8; 32]);
    let encrypt = |document: serde_json::Value| {
        let params = c(&document.to_string());
        chat_xdk_encrypt_file_with_key(chat, params.as_ptr())
    };
    let decrypt = |document: serde_json::Value| {
        let params = c(&document.to_string());
        chat_xdk_decrypt_file_with_key(chat, params.as_ptr())
    };
    for size in [0usize, 1500, 2048] {
        let file: Vec<u8> = (0..size).map(|i| i as u8).collect();
        let encrypted = data(encrypt(
            serde_json::json!({ "file": BASE64.encode(&file), "key": key }),
        ))
        .unwrap();
        assert_eq!(
            Some(BASE64.decode(&encrypted).unwrap().len() as u64),
            chat_xdk_core::utils::encrypted_file_size(size as u64),
            "size {size}"
        );
        let opened = data(decrypt(
            serde_json::json!({ "encrypted": encrypted, "key": key }),
        ));
        assert_eq!(BASE64.decode(opened.unwrap()).unwrap(), file, "size {size}");
    }

    // The avatar-shaped file 0.5.2 encrypted with encrypt_stream opens under
    // the same key.
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/compat_v0_5_2.json")).unwrap();
    let opened = data(decrypt(serde_json::json!({
        "encrypted": fixture["avatar_file"]["ciphertext_b64"],
        "key": fixture["conversation_key_b64"],
    })));
    assert_eq!(
        opened.as_deref(),
        fixture["avatar_file"]["plaintext_b64"].as_str()
    );

    let short_key = BASE64.encode([7u8; 31]);
    for document in [
        error(encrypt(
            serde_json::json!({ "file": "AAAA", "key": short_key }),
        )),
        error(decrypt(
            serde_json::json!({ "encrypted": "AAAA", "key": short_key }),
        )),
        error(encrypt(serde_json::json!({ "file": "AAAA" }))),
        error(encrypt(
            serde_json::json!({ "file": "AAAA", "key": "not base64" }),
        )),
    ] {
        assert_eq!(document["kind"], "invalid_input", "{document}");
    }
    let bad = error(decrypt(serde_json::json!({
        "encrypted": BASE64.encode([0u8; 60]),
        "key": key,
    })));
    assert_eq!(bad["kind"], "decryption", "{bad}");
    chat_xdk_free(chat);
}

#[test]
fn a_group_removal_drops_the_title_and_description_reencryptions() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/sdk_vectors.json")).unwrap();
    let text = |key: &str| v[key].as_str().unwrap().to_string();
    let mut chat = std::ptr::null_mut();
    data(chat_xdk_new(std::ptr::null(), &mut chat));
    let keys = BASE64.decode(text("private_keys_concat_b64")).unwrap();
    let import = c(&serde_json::json!({
        "signing_key_version": text("event_recipient_key_version"),
    })
    .to_string());
    data(chat_xdk_import_keys(
        chat,
        keys.as_ptr(),
        keys.len(),
        import.as_ptr(),
    ));
    let signing_keys = serde_json::json!([{
        "user_id": text("event_sender_id"),
        "public_key_version": text("event_signing_key_version"),
        "public_key": text("signing_public_b64"),
        "identity_public_key": text("identity_public_b64"),
        "identity_public_key_signature": text("identity_public_key_signature_b64"),
    }]);
    let flow = v["event_group_removal_flow_b64"].as_array().unwrap();
    let params =
        c(&serde_json::json!({ "events": flow, "signing_keys": signing_keys }).to_string());
    let result: serde_json::Value =
        serde_json::from_str(&data(chat_xdk_decrypt_events(chat, params.as_ptr())).unwrap())
            .unwrap();

    let mut dropped: Vec<u64> = result["errors"]
        .as_object()
        .unwrap()
        .keys()
        .map(|index| index.parse().unwrap())
        .collect();
    dropped.sort_unstable();
    let expected: Vec<u64> = v["event_group_removal_dropped_indices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|index| index.as_u64().unwrap())
        .collect();
    assert_eq!(dropped, expected);
    let version = text("event_group_removal_conversation_key_version");
    assert_eq!(result["conversation_keys"]["latest_version"], version);
    let kept: Vec<&serde_json::Value> = result["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| &event["event"])
        .collect();
    assert_eq!(kept.len(), 3, "{kept:?}");
    assert_eq!(kept[0]["change"]["change_type"], "MembersRemoved");
    assert_eq!(
        kept[0]["change"]["member_ids"],
        serde_json::json!([text("event_group_removed_member_id")])
    );
    assert_eq!(kept[1]["type"], "KeyChange");
    assert_eq!(kept[1]["conversation_key_version"], version);
    assert_eq!(kept[2]["change"]["change_type"], "TitleChanged");
    assert_eq!(
        kept[2]["change"]["new_title"],
        serde_json::json!({ "kind": "Text", "text": text("event_group_renamed_title") })
    );
    for event in &kept {
        assert_eq!(event["verified"], true, "{event}");
    }

    for index in expected {
        let params = c(&serde_json::json!({
            "event_b64": flow[index as usize],
            "conversation_keys": result["conversation_keys"]["keys"],
            "signing_keys": signing_keys,
        })
        .to_string());
        assert_eq!(
            error(chat_xdk_decrypt_event(chat, params.as_ptr())),
            serde_json::json!({
                "kind": "invalid_input",
                "message": result["errors"][index.to_string()],
            })
        );
    }
    chat_xdk_free(chat);
}

#[test]
fn decrypt_events_keys_its_diagnostics_by_index_and_its_keys_by_conversation() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/sdk_vectors.json")).unwrap();
    let text = |key: &str| v[key].as_str().unwrap().to_string();
    let mut chat = std::ptr::null_mut();
    data(chat_xdk_new(std::ptr::null(), &mut chat));
    let keys = BASE64.decode(text("private_keys_concat_b64")).unwrap();
    let import = c(&serde_json::json!({
        "signing_key_version": text("event_recipient_key_version"),
    })
    .to_string());
    data(chat_xdk_import_keys(
        chat,
        keys.as_ptr(),
        keys.len(),
        import.as_ptr(),
    ));
    let flow = v["event_group_removal_flow_b64"].as_array().unwrap();
    let decrypt = |signing_keys: serde_json::Value| -> serde_json::Value {
        let params =
            c(&serde_json::json!({ "events": flow, "signing_keys": signing_keys }).to_string());
        serde_json::from_str(&data(chat_xdk_decrypt_events(chat, params.as_ptr())).unwrap())
            .unwrap()
    };
    let group = text("event_group_id");
    let version = text("event_group_removal_conversation_key_version");
    let signing_key = |identity_public_key_signature: String| {
        serde_json::json!([{
            "user_id": text("event_sender_id"),
            "public_key_version": text("event_signing_key_version"),
            "public_key": text("signing_public_b64"),
            "identity_public_key": text("identity_public_b64"),
            "identity_public_key_signature": identity_public_key_signature,
        }])
    };
    let unverified_key_change = |reason: &str| {
        serde_json::json!({
            "3": {
                "reason": reason,
                "key_dropped": false,
                "conversation_id": group,
                "conversation_key_version": version,
                "sender_id": text("event_sender_id"),
                "public_key_version": text("event_signing_key_version"),
            },
        })
    };

    // Without its signer's keys the flow's key change, its fourth event, does
    // not verify. It is sequenced before the cut-over, so its key is kept.
    let unverified = decrypt(serde_json::json!([]));
    assert_eq!(
        unverified["unverified_key_changes"],
        unverified_key_change("MissingSigningKey")
    );
    assert_eq!(
        unverified["undecryptable_key_changes"],
        serde_json::json!({})
    );
    assert_eq!(unverified["rejected_signing_keys"], serde_json::json!({}));
    let conversation_keys = &unverified["conversation_keys"];
    assert!(conversation_keys["keys"].get(&version).is_some());
    assert_eq!(
        conversation_keys["keys_by_conversation"][&group],
        conversation_keys["keys"]
    );
    assert_eq!(conversation_keys["latest_version"], serde_json::Value::Null);
    assert_eq!(conversation_keys["latest_versions"], serde_json::json!({}));

    // A signing key whose binding signature is not its signature over the
    // identity key is left out, and the key change says so.
    let rejected = decrypt(signing_key(BASE64.encode([7u8; 64])));
    assert_eq!(
        rejected["rejected_signing_keys"],
        serde_json::json!({
            "0": {
                "user_id": text("event_sender_id"),
                "public_key_version": text("event_signing_key_version"),
            },
        })
    );
    assert_eq!(
        rejected["unverified_key_changes"],
        unverified_key_change("RejectedSigningKey")
    );

    let verified = decrypt(signing_key(text("identity_public_key_signature_b64")));
    assert_eq!(verified["unverified_key_changes"], serde_json::json!({}));
    assert_eq!(verified["rejected_signing_keys"], serde_json::json!({}));
    assert_eq!(verified["conversation_keys"]["latest_version"], version);
    let mut latest_versions = serde_json::Map::new();
    latest_versions.insert(group.clone(), version.clone().into());
    assert_eq!(
        verified["conversation_keys"]["latest_versions"],
        serde_json::Value::Object(latest_versions)
    );

    // extract_conversation_keys returns the same shape for the keys.
    let events = c(&serde_json::Value::Array(flow.clone()).to_string());
    let extracted: serde_json::Value = serde_json::from_str(
        &data(chat_xdk_extract_conversation_keys(chat, events.as_ptr())).unwrap(),
    )
    .unwrap();
    assert_eq!(
        extracted["keys_by_conversation"],
        verified["conversation_keys"]["keys_by_conversation"]
    );
    assert_eq!(extracted["keys"], verified["conversation_keys"]["keys"]);
    assert_eq!(extracted["latest_version"], version);
    chat_xdk_free(chat);
}

/// A chat with fresh keys signing as `user_id`, and the signing-key entry
/// other chats verify its events with.
fn party(user_id: &str) -> (*mut ChatHandle, serde_json::Value) {
    let mut chat = std::ptr::null_mut();
    data(chat_xdk_new(std::ptr::null(), &mut chat));
    let registration: serde_json::Value =
        serde_json::from_str(&data(chat_xdk_generate_keypairs(chat)).unwrap()).unwrap();
    let identity =
        c(&serde_json::json!({ "user_id": user_id, "signing_key_version": "1" }).to_string());
    data(chat_xdk_set_identity(chat, identity.as_ptr()));
    let public_key = &registration["public_key"];
    let signing_key = serde_json::json!({
        "user_id": user_id,
        "public_key_version": "1",
        "public_key": public_key["signing_public_key"],
        "identity_public_key": public_key["public_key"],
        "identity_public_key_signature": public_key["identity_public_key_signature"],
    });
    (chat, signing_key)
}

/// An event a chat sent, as delivered: with the sequence id the server
/// assigns, the event's first field.
fn delivered(event_b64: &str) -> String {
    let sequence_id = "2100000000000000001";
    let mut event: Vec<u8> = vec![11, 0, 1];
    event.extend((sequence_id.len() as u32).to_be_bytes());
    event.extend(sequence_id.as_bytes());
    event.extend(BASE64.decode(event_b64).unwrap());
    BASE64.encode(event)
}

/// Whether a result succeeded, freeing its strings.
fn succeeded(result: FfiResult) -> bool {
    let error = take(result.error);
    take(result.data);
    error.is_none()
}

/// Whether the action signature `signature` verifies, under its signer's
/// signing key, over `payload`: the comma-joined fields its event signs.
fn signed_over(chat: *mut ChatHandle, signature: &serde_json::Value, payload: &str) -> bool {
    let signed = &signature["message_event_signature"];
    let public_key = c(signed["signing_public_key"].as_str().unwrap());
    let unpadded = signed["signature"].as_str().unwrap();
    let raw = c(&format!(
        "{unpadded}{}",
        "=".repeat((4 - unpadded.len() % 4) % 4)
    ));
    let valid = data(signing::chat_xdk_verify(
        chat,
        public_key.as_ptr(),
        raw.as_ptr(),
        payload.as_ptr(),
        payload.len(),
    ));
    valid.as_deref() == Some("true")
}

#[test]
fn add_signing_keys_adds_to_the_stored_keys_and_set_signing_keys_replaces_them() {
    let (alice, alice_keys) = party("5001");
    let (bob, bob_keys) = party("5002");
    let (reader, _) = party("5003");
    let key = BASE64.encode([7u8; 32]);
    // Whether `reader` decrypts a message from `author` and verifies it with
    // the signing keys it stores.
    let reads = |author: *mut ChatHandle| {
        let message = c(&serde_json::json!({
            "conversation_id": "g900",
            "text": "hi",
            "conversation_key": key,
            "conversation_key_version": "7",
        })
        .to_string());
        let payload: serde_json::Value = serde_json::from_str(
            &data(chat_xdk_encrypt_message(author, message.as_ptr())).unwrap(),
        )
        .unwrap();
        let params = c(&serde_json::json!({
            "event_b64": delivered(payload["event_b64"].as_str().unwrap()),
            "conversation_keys": { "7": key },
        })
        .to_string());
        succeeded(chat_xdk_decrypt_event(reader, params.as_ptr()))
    };
    let set = |signing_keys: serde_json::Value| {
        let signing_keys = c(&signing_keys.to_string());
        data(chat_xdk_set_signing_keys(reader, signing_keys.as_ptr()));
    };
    let add = |signing_keys: serde_json::Value| {
        let signing_keys = c(&signing_keys.to_string());
        data(chat_xdk_add_signing_keys(reader, signing_keys.as_ptr()));
    };

    set(serde_json::json!([alice_keys]));
    assert!(reads(alice));
    assert!(!reads(bob));

    // Adding keeps what is stored.
    add(serde_json::json!([bob_keys]));
    assert!(reads(alice));
    assert!(reads(bob));

    // An entry for a stored user and key version replaces that entry alone.
    let mut wrong = bob_keys.clone();
    wrong["user_id"] = "5001".into();
    add(serde_json::json!([wrong]));
    assert!(!reads(alice));
    assert!(reads(bob));

    // Setting replaces the whole set.
    set(serde_json::json!([alice_keys]));
    assert!(reads(alice));
    assert!(!reads(bob));

    // Null, empty and `[]` add nothing; a malformed array is an error.
    for nothing in ["null", "", "[]"] {
        let nothing = c(nothing);
        data(chat_xdk_add_signing_keys(reader, nothing.as_ptr()));
    }
    data(chat_xdk_add_signing_keys(reader, std::ptr::null()));
    assert!(reads(alice));
    let malformed = c(r#"[{"user_id":"5002"}]"#);
    for document in [
        error(chat_xdk_add_signing_keys(reader, malformed.as_ptr())),
        error(chat_xdk_add_signing_keys(
            std::ptr::null(),
            malformed.as_ptr(),
        )),
    ] {
        assert_eq!(document["kind"], "invalid_input", "{document}");
    }
    assert!(reads(alice));

    for chat in [alice, bob, reader] {
        chat_xdk_free(chat);
    }
}

/// A Thrift string field: its id, then the value's length and bytes.
fn thrift_string(id: u16, value: &str) -> Vec<u8> {
    let mut field = vec![11u8];
    field.extend(id.to_be_bytes());
    field.extend((value.len() as u32).to_be_bytes());
    field.extend(value.as_bytes());
    field
}

/// A signed action as delivered: the event the server relays for `action`,
/// an entry of a prepared change's `action_signatures`, from `sender_id` in
/// `conversation_id`, sequenced where a key change that does not verify
/// loses its key.
fn delivered_action(action: &serde_json::Value, sender_id: &str, conversation_id: &str) -> String {
    let text = |value: &serde_json::Value| value.as_str().unwrap().to_string();
    let signed = &action["message_event_signature"];
    let mut event = thrift_string(1, "2100000000000000000");
    event.extend(thrift_string(2, &text(&action["message_id"])));
    event.extend(thrift_string(3, sender_id));
    event.extend(thrift_string(4, conversation_id));
    event.extend([12u8, 0, 7]);
    event.extend(
        BASE64
            .decode(text(&action["encoded_message_event_detail"]))
            .unwrap(),
    );
    event.extend([12u8, 0, 9]);
    event.extend(thrift_string(1, &text(&signed["signature"])));
    event.extend(thrift_string(2, &text(&signed["public_key_version"])));
    event.extend(thrift_string(3, &text(&signed["signature_version"])));
    // The end of the signature, then the end of the event.
    event.extend([0u8, 0]);
    BASE64.encode(event)
}

/// The record `GET /2/users/{id}/public_keys` returns for the keys of a
/// [`party`], given its signing-key entry, with a field the SDK does not
/// read.
fn public_key_record(signing_key: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "public_key_version": signing_key["public_key_version"],
        "public_key": signing_key["identity_public_key"],
        "signing_public_key": signing_key["public_key"],
        "identity_public_key_signature": signing_key["identity_public_key_signature"],
        "juicebox_config": { "realms": [] },
    })
}

/// The entry a key change's `public_keys` holds for a [`party`], given its
/// signing-key entry.
fn public_key_input(signing_key: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "user_id": signing_key["user_id"],
        "identity_public_key": signing_key["identity_public_key"],
        "public_key_version": signing_key["public_key_version"],
    })
}

/// A JSON document a call returned in `data`.
fn document(result: FfiResult) -> serde_json::Value {
    serde_json::from_str(&data(result).unwrap()).unwrap()
}

#[test]
fn decrypt_events_names_the_signing_keys_it_lacked_and_add_public_keys_supplies_them() {
    // An admin rotates a group's key and a member sends a message under it.
    let (admin, admin_keys) = party("5001");
    let (member, member_keys) = party("5002");
    let (bot, bot_keys) = party("5003");
    let change = c(&serde_json::json!({
        "public_keys": [
            public_key_input(&admin_keys),
            public_key_input(&member_keys),
            public_key_input(&bot_keys),
        ],
        "conversation_id": "g900",
    })
    .to_string());
    let prepared = document(chat_xdk_prepare_conversation_key_change(
        admin,
        change.as_ptr(),
    ));
    let message = c(&serde_json::json!({
        "conversation_id": "g900",
        "text": "hello group",
        "conversation_key": prepared["conversation_key"],
        "conversation_key_version": prepared["conversation_key_version"],
    })
    .to_string());
    let payload = document(chat_xdk_encrypt_message(member, message.as_ptr()));
    let events = serde_json::json!([
        delivered_action(&prepared["action_signatures"][0], "5001", "g900"),
        delivered(payload["event_b64"].as_str().unwrap()),
    ]);
    let decrypt = || {
        let params = c(&serde_json::json!({ "events": events }).to_string());
        document(chat_xdk_decrypt_events(bot, params.as_ptr()))
    };
    let missing_users = |missing_signing_keys: &serde_json::Value| {
        let missing_signing_keys = c(&missing_signing_keys.to_string());
        document(chat_xdk_missing_public_keys(
            bot,
            missing_signing_keys.as_ptr(),
        ))
    };
    let add = |records: serde_json::Value| {
        let records = c(&records.to_string());
        assert!(data(chat_xdk_add_public_keys(bot, records.as_ptr())).is_none());
    };

    // With no signing keys the result names the key each event needed, by
    // the event's index.
    let unverified = decrypt();
    assert_eq!(unverified["events"], serde_json::json!([]));
    assert_eq!(
        unverified["missing_signing_keys"],
        serde_json::json!({
            "0": { "user_id": "5001", "public_key_version": "1" },
            "1": { "user_id": "5002", "public_key_version": "1" },
        })
    );
    assert_eq!(unverified["rejected_signing_keys"], serde_json::json!({}));

    // The users to fetch keys for come in batch order, and are not asked for
    // again at once.
    assert_eq!(
        missing_users(&unverified["missing_signing_keys"]),
        serde_json::json!(["5001", "5002"])
    );
    assert_eq!(
        missing_users(&unverified["missing_signing_keys"]),
        serde_json::json!([])
    );

    // A record without its signing key is left out.
    let mut partial = public_key_record(&admin_keys);
    partial
        .as_object_mut()
        .unwrap()
        .remove("signing_public_key");
    add(serde_json::json!({ "5001": [partial] }));
    assert_eq!(decrypt()["events"], serde_json::json!([]));

    // Records as the X API returns them, one of them with camelCase names
    // and its key version as a number.
    add(serde_json::json!({
        "5001": [public_key_record(&admin_keys)],
        "5002": [{
            "publicKeyVersion": 1,
            "publicKey": member_keys["identity_public_key"],
            "signingPublicKey": member_keys["public_key"],
            "identityPublicKeySignature": member_keys["identity_public_key_signature"],
        }],
    }));
    let verified = decrypt();
    assert_eq!(verified["errors"], serde_json::json!({}));
    assert_eq!(verified["missing_signing_keys"], serde_json::json!({}));
    assert_eq!(verified["unverified_key_changes"], serde_json::json!({}));
    let decrypted = verified["events"].as_array().unwrap();
    assert_eq!(decrypted.len(), 2);
    assert_eq!(decrypted[0]["event"]["type"], "KeyChange");
    assert_eq!(decrypted[1]["event"]["type"], "Message");

    // Null, empty and `{}` hold nothing; a document of another shape is an
    // error.
    for nothing in ["null", "", "{}"] {
        let nothing = c(nothing);
        assert!(data(chat_xdk_add_public_keys(bot, nothing.as_ptr())).is_none());
        assert_eq!(
            data(chat_xdk_missing_public_keys(bot, nothing.as_ptr())).as_deref(),
            Some("[]")
        );
    }
    assert!(data(chat_xdk_add_public_keys(bot, std::ptr::null())).is_none());
    assert_eq!(
        data(chat_xdk_missing_public_keys(bot, std::ptr::null())).as_deref(),
        Some("[]")
    );
    // A user whose lookup found nothing may carry null or no records.
    add(serde_json::json!({ "5004": null, "5005": [] }));
    let malformed = c(r#"{"5001":"not a record"}"#);
    for failed in [
        error(chat_xdk_add_public_keys(bot, malformed.as_ptr())),
        error(chat_xdk_add_public_keys(
            std::ptr::null(),
            malformed.as_ptr(),
        )),
        error(chat_xdk_missing_public_keys(bot, malformed.as_ptr())),
        error(chat_xdk_missing_public_keys(
            std::ptr::null(),
            malformed.as_ptr(),
        )),
    ] {
        assert_eq!(failed["kind"], "invalid_input", "{failed}");
    }

    for chat in [admin, member, bot] {
        chat_xdk_free(chat);
    }
}

#[test]
fn prepare_calls_read_stored_public_keys_and_missing_public_keys_for_names_the_users_without() {
    let (admin, admin_keys) = party("5001");
    let (member, member_keys) = party("5002");
    let (joiner, joiner_keys) = party("5004");
    let missing_for = |call: &str, params: &serde_json::Value| {
        let call = c(call);
        let params = c(&params.to_string());
        prepare::chat_xdk_missing_public_keys_for(admin, call.as_ptr(), params.as_ptr())
    };
    // The users a prepared change encrypted its key to, sorted.
    let recipients = |prepared: FfiResult| {
        let prepared = document(prepared);
        let mut user_ids: Vec<String> = prepared["conversation_participant_keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|key| key["user_id"].as_str().unwrap().to_string())
            .collect();
        user_ids.sort();
        user_ids
    };

    let create = serde_json::json!({
        "conversation_id": "g900",
        "member_ids": ["5001", "5002"],
        "admin_ids": ["5001"],
    });
    let add_members = serde_json::json!({
        "public_keys": null,
        "conversation_id": "g900",
        "new_member_ids": ["5004"],
        "current_member_ids": ["5001", "5002"],
        "current_admin_ids": ["5001"],
        "current_pending_member_ids": [],
    });
    let remove = serde_json::json!({
        "public_keys": [],
        "conversation_id": "g900",
        "user_ids": ["5004"],
        "remaining_member_ids": ["5001", "5002"],
    });
    let rotate = serde_json::json!({
        "conversation_id": "g900",
        "member_ids": ["5001", "5002"],
    });
    let direct = serde_json::json!({ "conversation_id": "5002" });

    // With nothing stored, a call that passes no public keys fails naming
    // the users it has no keys for, and the lookup names them once.
    let params = c(&create.to_string());
    let failed = error(prepare::chat_xdk_prepare_group_create(
        admin,
        params.as_ptr(),
    ));
    assert_eq!(failed["kind"], "invalid_input", "{failed}");
    assert!(
        failed["message"]
            .as_str()
            .unwrap()
            .contains("no public keys are stored for user(s) 5001, 5002"),
        "{failed}"
    );
    assert_eq!(
        document(missing_for("group_create", &create)),
        serde_json::json!(["5001", "5002"])
    );
    assert_eq!(
        document(missing_for("group_create", &create)),
        serde_json::json!([])
    );
    // A user not asked for before is named by the call that needs its keys.
    assert_eq!(
        document(missing_for("group_members_change", &add_members)),
        serde_json::json!(["5004"])
    );

    let records = c(&serde_json::json!({
        "5001": [public_key_record(&admin_keys)],
        "5002": [public_key_record(&member_keys)],
        "5004": [public_key_record(&joiner_keys)],
    })
    .to_string());
    data(chat_xdk_add_public_keys(admin, records.as_ptr()));

    // Each call encrypts its key to the stored keys of the members it names.
    let params = c(&create.to_string());
    assert_eq!(
        recipients(prepare::chat_xdk_prepare_group_create(
            admin,
            params.as_ptr()
        )),
        ["5001", "5002"]
    );
    let params = c(&add_members.to_string());
    assert_eq!(
        recipients(prepare::chat_xdk_prepare_group_members_change(
            admin,
            params.as_ptr()
        )),
        ["5001", "5002", "5004"]
    );
    let params = c(&remove.to_string());
    assert_eq!(
        recipients(prepare::chat_xdk_prepare_group_members_remove(
            admin,
            params.as_ptr()
        )),
        ["5001", "5002"]
    );
    let params = c(&rotate.to_string());
    assert_eq!(
        recipients(chat_xdk_prepare_conversation_key_change(
            admin,
            params.as_ptr()
        )),
        ["5001", "5002"]
    );
    // A one-to-one names its two users by its id: here the other user's.
    let params = c(&direct.to_string());
    assert_eq!(
        recipients(chat_xdk_prepare_conversation_key_change(
            admin,
            params.as_ptr()
        )),
        ["5001", "5002"]
    );
    for (call, params) in [
        ("group_create", &create),
        ("group_members_change", &add_members),
        ("group_members_remove", &remove),
        ("conversation_key_change", &rotate),
        ("conversation_key_change", &direct),
    ] {
        assert_eq!(
            document(missing_for(call, params)),
            serde_json::json!([]),
            "{call}"
        );
    }

    // A call that passes its public keys is missing none, whoever it names.
    let mut passed = create.clone();
    passed["member_ids"] = serde_json::json!(["5001", "5009"]);
    passed["public_keys"] = serde_json::json!([public_key_input(&admin_keys)]);
    assert_eq!(
        document(missing_for("group_create", &passed)),
        serde_json::json!([])
    );

    // A call that names no members reports its empty public keys as before.
    let params = c(r#"{"conversation_id":"g900","user_ids":["5004"]}"#);
    let failed = error(prepare::chat_xdk_prepare_group_members_remove(
        admin,
        params.as_ptr(),
    ));
    assert!(
        failed["message"]
            .as_str()
            .unwrap()
            .contains("public_keys is empty: pass the public keys of the remaining members"),
        "{failed}"
    );
    let params = c(r#"{"conversation_id":"g900"}"#);
    let failed = error(chat_xdk_prepare_conversation_key_change(
        admin,
        params.as_ptr(),
    ));
    assert!(
        failed["message"]
            .as_str()
            .unwrap()
            .contains("public_keys must not be empty"),
        "{failed}"
    );

    // An unknown call, a document that does not parse and a null handle are
    // invalid input.
    let call = c("group_create");
    let params = c(&create.to_string());
    for failed in [
        error(missing_for("group_rename", &create)),
        error(missing_for("group_create", &serde_json::json!({}))),
        error(prepare::chat_xdk_missing_public_keys_for(
            std::ptr::null(),
            call.as_ptr(),
            params.as_ptr(),
        )),
    ] {
        assert_eq!(failed["kind"], "invalid_input", "{failed}");
    }

    for chat in [admin, member, joiner] {
        chat_xdk_free(chat);
    }
}

#[test]
fn file_decryption_and_the_avatar_change_read_the_key_cache_for_a_key_left_out() {
    let (chat, signing_key) = party("5001");
    data(chat_xdk_set_cache_keys(chat, 1));
    let url = "https://ton.x.com/xchat_media/g900/avatar";
    let avatar = |fields: serde_json::Value| {
        let mut params = serde_json::json!({ "conversation_id": "g900", "new_avatar_url": url });
        params
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        let params = c(&params.to_string());
        chat_xdk_prepare_group_avatar_change(chat, params.as_ptr())
    };
    // The ways a params document leaves the key version out.
    let left_out = || {
        [
            serde_json::json!({}),
            serde_json::json!({ "conversation_key_version": null }),
            serde_json::json!({ "conversation_key_version": "" }),
        ]
    };

    // With no key cached there is no version to sign.
    for fields in left_out() {
        let document = error(avatar(fields));
        assert_eq!(document["kind"], "invalid_state", "{document}");
        assert!(
            document["message"].as_str().unwrap().contains(
                "conversation_key_version is not set and no conversation key is cached for 'g900'"
            ),
            "{document}"
        );
    }

    // A key change the chat prepares caches its key.
    let key_change = c(&serde_json::json!({
        "conversation_id": "g900",
        "public_keys": [{
            "user_id": "5001",
            "identity_public_key": signing_key["identity_public_key"],
            "public_key_version": "1",
        }],
    })
    .to_string());
    let prepared: serde_json::Value = serde_json::from_str(
        &data(chat_xdk_prepare_conversation_key_change(
            chat,
            key_change.as_ptr(),
        ))
        .unwrap(),
    )
    .unwrap();
    let version = prepared["conversation_key_version"].as_str().unwrap();

    // The avatar change signs the cached key's version when none is passed,
    // and a version that is passed as is.
    let signed_version = |fields: serde_json::Value, version: &str| {
        let prepared: serde_json::Value =
            serde_json::from_str(&data(avatar(fields)).unwrap()).unwrap();
        let signature = &prepared["action_signatures"][0];
        let payload = format!(
            "GroupChangeEvent.GroupAvatarUrlChange,{},5001,g900,{version},{url}",
            signature["message_id"].as_str().unwrap()
        );
        signed_over(chat, signature, &payload)
    };
    for fields in left_out() {
        assert!(signed_version(fields, version));
    }
    assert!(signed_version(
        serde_json::json!({ "conversation_key_version": "4" }),
        "4"
    ));

    // A message and its file, encrypted under the cached key.
    let message = c(&serde_json::json!({
        "conversation_id": "g900",
        "text": "a photo",
        "attachments": [{
            "attachment_type": "media",
            "media_hash_key": "photo",
            "width": 1,
            "height": 1,
            "filesize_bytes": 10,
            "filename": "photo.jpg",
        }],
    })
    .to_string());
    let payload: serde_json::Value =
        serde_json::from_str(&data(chat_xdk_encrypt_message(chat, message.as_ptr())).unwrap())
            .unwrap();
    assert_eq!(payload["conversation_key_version"], version);
    let event_b64 = &payload["event_b64"];
    let file = b"photo bytes";
    let encrypt = c(&serde_json::json!({
        "file": BASE64.encode(file),
        "event_b64": event_b64,
        "media_hash_key": "photo",
    })
    .to_string());
    let encrypted = data(chat_xdk_encrypt_file(chat, encrypt.as_ptr())).unwrap();
    let decrypt = |fields: serde_json::Value| {
        let mut params = serde_json::json!({
            "encrypted": encrypted,
            "event_b64": event_b64,
            "media_hash_key": "photo",
        });
        params
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        let params = c(&params.to_string());
        chat_xdk_decrypt_file(chat, params.as_ptr())
    };

    // Without a key map the file decrypts with the cached keys, whole and in
    // chunks.
    for fields in [
        serde_json::json!({}),
        serde_json::json!({ "conversation_keys": null }),
        serde_json::json!({ "conversation_keys": {} }),
    ] {
        let decrypted = data(decrypt(fields)).unwrap();
        assert_eq!(BASE64.decode(decrypted).unwrap(), file);
    }
    let decryptor_params =
        c(&serde_json::json!({ "event_b64": event_b64, "media_hash_key": "photo" }).to_string());
    let mut decryptor = std::ptr::null_mut();
    data(chat_xdk_file_decryptor_new(
        chat,
        decryptor_params.as_ptr(),
        &mut decryptor,
    ));
    let chunk = c(&encrypted);
    let mut streamed = BASE64
        .decode(data(chat_xdk_file_decryptor_push(decryptor, chunk.as_ptr())).unwrap())
        .unwrap();
    streamed.extend(
        BASE64
            .decode(data(chat_xdk_file_decryptor_finish(decryptor)).unwrap())
            .unwrap(),
    );
    chat_xdk_file_decryptor_free(decryptor);
    assert_eq!(streamed, file);

    // A key map that is passed is the only source: one without the message's
    // version fails though the cache holds that version.
    let no_key = format!("conversation_keys has no key for version '{version}'");
    let other_version = serde_json::json!({
        "conversation_keys": { "9": BASE64.encode([7u8; 32]) },
    });
    let document = error(decrypt(other_version));
    assert!(
        document["message"].as_str().unwrap().contains(&no_key),
        "{document}"
    );

    // With the cache off there are no keys to read.
    data(chat_xdk_set_cache_keys(chat, 0));
    let document = error(decrypt(serde_json::json!({})));
    assert!(
        document["message"].as_str().unwrap().contains(&no_key),
        "{document}"
    );
    chat_xdk_free(chat);
}

#[cfg(feature = "juicebox")]
#[test]
fn an_empty_juicebox_config_fails_with_the_no_config_error() {
    let no_config = serde_json::json!({
        "kind": "invalid_state",
        "message": "Invalid state: no Juicebox config: pass the juicebox_config the X API \
                    returns when you create the chat, or call update_config() first",
    });
    for empty in ["", "  "] {
        let config = c(empty);
        let mut chat = std::ptr::null_mut();
        assert_eq!(error(chat_xdk_new(config.as_ptr(), &mut chat)), no_config);
        assert!(chat.is_null());
    }
    let chat = new_chat();
    let empty = c("");
    assert_eq!(
        error(chat_xdk_update_config(chat, empty.as_ptr())),
        no_config
    );
    chat_xdk_free(chat);
}

#[cfg(feature = "juicebox")]
#[test]
fn juicebox_calls_without_a_config_fail_with_the_cores_invalid_state_error() {
    let chat = new_chat();
    let (pin, new_pin) = (b"2580", b"1359");
    let failures = [
        error(chat_xdk_setup(chat, pin.as_ptr(), pin.len())),
        error(chat_xdk_unlock(chat, pin.as_ptr(), pin.len())),
        error(chat_xdk_change_pin(
            chat,
            pin.as_ptr(),
            pin.len(),
            new_pin.as_ptr(),
            new_pin.len(),
        )),
        error(chat_xdk_delete(chat)),
    ];
    for document in failures {
        assert_eq!(
            document,
            serde_json::json!({
                "kind": "invalid_state",
                "message": "Invalid state: no Juicebox config: pass the juicebox_config the X \
                            API returns when you create the chat, or call update_config() first",
            })
        );
    }
    assert_eq!(data(chat_xdk_is_unlocked(chat)).as_deref(), Some("true"));
    chat_xdk_free(chat);
}

#[test]
fn connected_apps_are_kept_through_add_public_keys_and_public_key_inputs() {
    let (admin, admin_keys) = party("5001");
    let (member, member_keys) = party("5002");
    let (app_owner, app_keys) = party("9001");

    let app_json = serde_json::json!({
        "client_app_id": "app-1",
        "owner_id": "9001",
        "public_key": app_keys["identity_public_key"],
        "public_key_version": app_keys["public_key_version"],
        "signing_public_key": app_keys["public_key"],
        "identity_public_key_signature": app_keys["identity_public_key_signature"],
    });
    let mut member_rec = public_key_record(&member_keys);
    member_rec["connected_apps"] = serde_json::json!([app_json]);
    member_rec["connected_apps_version"] = serde_json::json!("3");
    member_rec["connected_apps_binding_signature"] = serde_json::json!("apps-sig");

    let records = c(&serde_json::json!({
        "5001": [public_key_record(&admin_keys)],
        "5002": [member_rec],
    })
    .to_string());
    data(chat_xdk_add_public_keys(admin, records.as_ptr()));

    // 1. Keyless group create omits connected_app_conversation_keys (1:1 only).
    let create = c(&serde_json::json!({
        "conversation_id": "g1",
        "member_ids": ["5001", "5002"],
        "admin_ids": ["5001"],
    })
    .to_string());
    let created = document(prepare::chat_xdk_prepare_group_create(
        admin,
        create.as_ptr(),
    ));
    assert!(created.get("connected_app_conversation_keys").is_none());

    // 2. Slim PublicKeyInput (no connected_apps) in a 1:1 enriches from stored connected_apps.
    let slim = c(&serde_json::json!({
        "public_keys": [public_key_input(&admin_keys), public_key_input(&member_keys)],
    })
    .to_string());
    let rotated = document(chat_xdk_prepare_conversation_key_change(
        admin,
        slim.as_ptr(),
    ));
    let app_keys_out = rotated["connected_app_conversation_keys"]
        .as_array()
        .unwrap();
    assert_eq!(app_keys_out.len(), 1);
    assert_eq!(app_keys_out[0]["user_id"], "9001");

    // The app owner decrypts the conversation key from connected_app_conversation_keys.
    let enc_b64 = c(app_keys_out[0]["encrypted_conversation_key"]
        .as_str()
        .unwrap());
    let dec = data(chat_xdk_decrypt_conversation_key(
        app_owner,
        enc_b64.as_ptr(),
    ))
    .unwrap();
    assert_eq!(dec, rotated["conversation_key"].as_str().unwrap());

    // 3. Explicit empty connected_apps overrides stored connected_apps.
    let mut member_opted_out = public_key_input(&member_keys);
    member_opted_out["connected_apps"] = serde_json::json!([]);
    let opt_out = c(&serde_json::json!({
        "public_keys": [public_key_input(&admin_keys), member_opted_out],
    })
    .to_string());
    let opted_out = document(chat_xdk_prepare_conversation_key_change(
        admin,
        opt_out.as_ptr(),
    ));
    assert!(opted_out.get("connected_app_conversation_keys").is_none());

    // 4. Explicit PublicKeyInput with connected_apps works on a chat with no store.
    let (fresh, _) = party("5001");
    let mut member_with_apps = public_key_input(&member_keys);
    member_with_apps["connected_apps"] = serde_json::json!([app_json]);
    let explicit = c(&serde_json::json!({
        "public_keys": [public_key_input(&admin_keys), member_with_apps],
    })
    .to_string());
    let direct = document(chat_xdk_prepare_conversation_key_change(
        fresh,
        explicit.as_ptr(),
    ));
    assert_eq!(
        direct["connected_app_conversation_keys"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        direct["connected_app_conversation_keys"][0]["user_id"],
        "9001"
    );

    // Verify request_body & rest_conversation_id on key change (includes connected_app_conversation_keys, never conversation_key).
    assert_eq!(rotated["rest_conversation_id"], "5001-5002");
    assert_eq!(
        rotated["request_body"]["connected_app_conversation_keys"][0]["user_id"],
        "9001"
    );
    assert!(rotated["request_body"].get("conversation_key").is_none());

    // 5. Connected-app mode via set_identity(client_app_id): sender is inferred from stored public keys.
    let app_identity = c(&serde_json::json!({
        "user_id": "9001",
        "signing_key_version": "1",
        "client_app_id": "app-1",
    })
    .to_string());
    data(chat_xdk_set_identity(app_owner, app_identity.as_ptr()));
    // Missing keys reported via missing_public_keys_for("send", ...) and sync send rejects.
    let send_lookup = c(&serde_json::json!({
        "conversation_id": rotated["conversation_id"],
    })
    .to_string());
    let send_call = c("send");
    let missing_for_send = document(prepare::chat_xdk_missing_public_keys_for(
        app_owner,
        send_call.as_ptr(),
        send_lookup.as_ptr(),
    ));
    assert_eq!(missing_for_send, serde_json::json!(["5001", "5002"]));
    let enc_params = c(&serde_json::json!({
        "conversation_id": rotated["conversation_id"],
        "text": "hello from connected app over FFI",
        "conversation_key": dec,
        "conversation_key_version": rotated["conversation_key_version"],
    })
    .to_string());
    let missing_err = error(chat_xdk_encrypt_message(app_owner, enc_params.as_ptr()));
    assert_eq!(missing_err["kind"], "invalid_input");

    // Load both participants' public keys into app_owner and send without passing sender_id.
    data(chat_xdk_add_public_keys(app_owner, records.as_ptr()));
    let sent = document(chat_xdk_encrypt_message(app_owner, enc_params.as_ptr()));
    assert_eq!(sent["rest_conversation_id"], "5001-5002");
    assert_eq!(sent["request_body"]["message_id"], sent["message_id"]);
    assert_eq!(
        sent["request_body"]["encoded_message_create_event"],
        sent["encoded_message_create_event"]
    );
    let dec_params = c(&serde_json::json!({
        "event_b64": sent["event_b64"],
        "conversation_keys": {
            rotated["conversation_key_version"].as_str().unwrap(): dec,
        },
    })
    .to_string());
    let decrypted = document(chat_xdk_decrypt_event(admin, dec_params.as_ptr()));
    assert_eq!(decrypted["verified"], true);
    assert_eq!(decrypted["sender_id"], "5002");
    assert_eq!(
        decrypted["content"]["text"],
        "hello from connected app over FFI"
    );

    let read_params = c(&serde_json::json!({
        "conversation_id": rotated["conversation_id"],
        "seen_until_sequence_id": "2011626338877079553",
    })
    .to_string());
    let read_action = document(prepare::chat_xdk_prepare_mark_conversation_read(
        app_owner,
        read_params.as_ptr(),
    ));
    assert_eq!(read_action["rest_conversation_id"], "5001-5002");
    assert_eq!(
        read_action["request_body"]["action_signatures"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let read_sig = &read_action["action_signatures"][0]["message_event_signature"];
    assert_eq!(
        read_sig
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        vec!["third_party_app_signature".to_string()]
    );
    let tp = &read_sig["third_party_app_signature"];
    assert_eq!(tp["client_application_id"], "app-1");
    assert_eq!(tp["owner_user_id"], "9001");
    assert!(!tp["signature"].as_str().unwrap().is_empty());
    assert!(!tp["signature_version"].as_str().unwrap().is_empty());
    assert!(!tp["public_key_version"].as_str().unwrap().is_empty());
    assert!(tp.get("signing_public_key").is_none());
    let body_sig = &read_action["request_body"]["action_signatures"][0]["message_event_signature"];
    assert_eq!(body_sig, read_sig);

    // 5b. Connected-app missing_public_keys_for reports missing participants
    // when slim public_keys (without connected_apps) are passed, and succeeds
    // once those records are loaded.
    let (slim_app, slim_app_keys) = party("9001");
    let slim_app_json = serde_json::json!({
        "client_app_id": "app-1",
        "owner_id": "9001",
        "public_key": slim_app_keys["identity_public_key"],
        "public_key_version": slim_app_keys["public_key_version"],
        "signing_public_key": slim_app_keys["public_key"],
        "identity_public_key_signature": slim_app_keys["identity_public_key_signature"],
    });
    let mut slim_member_rec = public_key_record(&member_keys);
    slim_member_rec["connected_apps"] = serde_json::json!([slim_app_json]);
    let slim_records = c(&serde_json::json!({
        "5001": [public_key_record(&admin_keys)],
        "5002": [slim_member_rec],
    })
    .to_string());
    data(chat_xdk_set_identity(slim_app, app_identity.as_ptr()));
    let slim_kc_params = c(&serde_json::json!({
        "public_keys": [public_key_input(&admin_keys), public_key_input(&member_keys)],
    })
    .to_string());
    let kc_call = c("conversation_key_change");
    let missing_for_slim = document(prepare::chat_xdk_missing_public_keys_for(
        slim_app,
        kc_call.as_ptr(),
        slim_kc_params.as_ptr(),
    ));
    assert_eq!(missing_for_slim, serde_json::json!(["5001", "5002"]));
    data(chat_xdk_add_public_keys(slim_app, slim_records.as_ptr()));
    let missing_after_add = document(prepare::chat_xdk_missing_public_keys_for(
        slim_app,
        kc_call.as_ptr(),
        slim_kc_params.as_ptr(),
    ));
    assert_eq!(missing_after_add, serde_json::json!([]));
    let slim_kc = document(chat_xdk_prepare_conversation_key_change(
        slim_app,
        slim_kc_params.as_ptr(),
    ));
    assert_eq!(slim_kc["conversation_id"], "5001:5002");
    assert!(slim_kc["action_signatures"][0]["message_event_signature"]
        ["third_party_app_signature"]
        .is_object());
    chat_xdk_free(slim_app);

    // 6. Broken connected app entry is skipped and reported in skipped_connected_apps.
    let mut bad_app = app_json.clone();
    bad_app["identity_public_key_signature"] = serde_json::json!("AAAA");
    let mut member_with_bad_app = public_key_input(&member_keys);
    member_with_bad_app["connected_apps"] = serde_json::json!([bad_app]);
    let with_bad = c(&serde_json::json!({
        "public_keys": [public_key_input(&admin_keys), member_with_bad_app],
    })
    .to_string());
    let skipped_res = document(chat_xdk_prepare_conversation_key_change(
        fresh,
        with_bad.as_ptr(),
    ));
    assert!(skipped_res.get("connected_app_conversation_keys").is_none());
    assert_eq!(
        skipped_res["skipped_connected_apps"][0]["client_app_id"],
        "app-1"
    );
    assert!(!skipped_res["skipped_connected_apps"][0]["reason"]
        .as_str()
        .unwrap()
        .is_empty());

    // 7. Participant sender_id who does not list the app is rejected, and
    //    unsupported actions in connected-app mode fail with invalid_input.
    let unauth_sender = c(&serde_json::json!({
        "conversation_id": rotated["conversation_id"],
        "text": "admin does not list app",
        "sender_id": "5001",
        "conversation_key": dec,
        "conversation_key_version": rotated["conversation_key_version"],
    })
    .to_string());
    assert_eq!(
        error(chat_xdk_encrypt_message(app_owner, unauth_sender.as_ptr()))["kind"],
        "invalid_input"
    );

    let del_params = c(&serde_json::json!({
        "conversation_id": rotated["conversation_id"],
        "sequence_ids": ["10"],
        "delete_for_all": true,
    })
    .to_string());
    let del_action = document(prepare::chat_xdk_prepare_message_delete(
        app_owner,
        del_params.as_ptr(),
    ));
    assert_eq!(del_action["rest_conversation_id"], "5001-5002");
    assert!(
        del_action["action_signatures"][0]["message_event_signature"]["third_party_app_signature"]
            .is_object()
    );

    let ttl_set_params = c(&serde_json::json!({
        "conversation_id": rotated["conversation_id"],
        "ttl_msec": 86_400_000,
    })
    .to_string());
    let ttl_set_action = document(prepare::chat_xdk_prepare_message_ttl_change(
        app_owner,
        ttl_set_params.as_ptr(),
    ));
    assert!(
        ttl_set_action["action_signatures"][0]["message_event_signature"]
            ["third_party_app_signature"]
            .is_object()
    );

    let ttl_rm_params = c(&serde_json::json!({
        "conversation_id": rotated["conversation_id"],
    })
    .to_string());
    let ttl_rm_action = document(prepare::chat_xdk_prepare_message_ttl_remove(
        app_owner,
        ttl_rm_params.as_ptr(),
    ));
    assert!(
        ttl_rm_action["action_signatures"][0]["message_event_signature"]
            ["third_party_app_signature"]
            .is_object()
    );

    let mute_params = c(&serde_json::json!({
        "conversation_id": rotated["conversation_id"],
        "muted": true,
    })
    .to_string());
    let mute_action = document(prepare::chat_xdk_prepare_conversation_mute(
        app_owner,
        mute_params.as_ptr(),
    ));
    assert_eq!(mute_action["rest_conversation_id"], "5001-5002");
    assert!(
        mute_action["action_signatures"][0]["message_event_signature"]["third_party_app_signature"]
            .is_object()
    );

    let sc_params = c(&serde_json::json!({
        "conversation_id": rotated["conversation_id"],
        "change": "BlockingEnabled",
    })
    .to_string());
    let sc_action = document(prepare::chat_xdk_prepare_screen_capture(
        app_owner,
        sc_params.as_ptr(),
    ));
    assert!(sc_action["action_signatures"][0]["message_event_signature"]
        ["third_party_app_signature"]
        .is_object());

    let archive_params = c(&serde_json::json!({
        "conversation_id": rotated["conversation_id"],
        "archived": true,
    })
    .to_string());
    let archive_action = document(prepare::chat_xdk_prepare_conversation_archive(
        app_owner,
        archive_params.as_ptr(),
    ));
    assert!(
        archive_action["action_signatures"][0]["message_event_signature"]
            ["third_party_app_signature"]
            .is_object()
    );

    let conv_del_params = c(&serde_json::json!({
        "conversation_id": rotated["conversation_id"],
    })
    .to_string());
    let conv_del_action = document(prepare::chat_xdk_prepare_conversation_delete(
        app_owner,
        conv_del_params.as_ptr(),
    ));
    assert_eq!(conv_del_action["rest_conversation_id"], "5001-5002");
    assert!(
        conv_del_action["action_signatures"][0]["message_event_signature"]
            ["third_party_app_signature"]
            .is_object()
    );
    let direct_conv_del = document(prepare::chat_xdk_prepare_conversation_delete(
        admin,
        conv_del_params.as_ptr(),
    ));
    assert_eq!(direct_conv_del["rest_conversation_id"], "5001-5002");
    assert!(
        direct_conv_del["action_signatures"][0]["message_event_signature"]
            .get("third_party_app_signature")
            .is_none()
    );

    let app_kc = document(chat_xdk_prepare_conversation_key_change(
        app_owner,
        slim.as_ptr(),
    ));
    assert_eq!(app_kc["conversation_id"], "5001:5002");
    assert!(
        app_kc["action_signatures"][0]["message_event_signature"]["third_party_app_signature"]
            .is_object()
    );
    let group_kc_params = c(&serde_json::json!({
        "conversation_id": "g999",
        "member_ids": ["5001", "5002"],
    })
    .to_string());
    let group_kc = document(chat_xdk_prepare_conversation_key_change(
        app_owner,
        group_kc_params.as_ptr(),
    ));
    assert_eq!(group_kc["conversation_id"], "g999");
    assert!(group_kc["action_signatures"][0]["message_event_signature"]
        ["third_party_app_signature"]
        .is_object());
    assert!(group_kc.get("connected_app_conversation_keys").is_none());
    assert!(group_kc["request_body"]
        .get("connected_app_conversation_keys")
        .is_none());

    let group_created = document(prepare::chat_xdk_prepare_group_create(
        app_owner,
        create.as_ptr(),
    ));
    assert_eq!(group_created["conversation_id"], "g1");
    assert_eq!(
        group_created["action_signatures"].as_array().unwrap().len(),
        2
    );
    for sig in group_created["action_signatures"].as_array().unwrap() {
        assert!(sig["message_event_signature"]["third_party_app_signature"].is_object());
    }
    assert!(group_created
        .get("connected_app_conversation_keys")
        .is_none());

    let group_archive_no_sender = c(&serde_json::json!({
        "conversation_id": "g999",
        "archived": true,
    })
    .to_string());
    assert_eq!(
        error(prepare::chat_xdk_prepare_conversation_archive(
            app_owner,
            group_archive_no_sender.as_ptr(),
        ))["kind"],
        "invalid_input"
    );
    let group_archive = c(&serde_json::json!({
        "conversation_id": "g999",
        "archived": true,
        "sender_id": "5002",
    })
    .to_string());
    let group_archive_doc = document(prepare::chat_xdk_prepare_conversation_archive(
        app_owner,
        group_archive.as_ptr(),
    ));
    assert_eq!(group_archive_doc["rest_conversation_id"], "g999");
    assert!(
        group_archive_doc["action_signatures"][0]["message_event_signature"]
            ["third_party_app_signature"]
            .is_object()
    );

    let group_conv_del = c(&serde_json::json!({
        "conversation_id": "g999",
        "sender_id": "5002",
    })
    .to_string());
    let group_conv_del_doc = document(prepare::chat_xdk_prepare_conversation_delete(
        app_owner,
        group_conv_del.as_ptr(),
    ));
    assert_eq!(group_conv_del_doc["rest_conversation_id"], "g999");
    assert!(
        group_conv_del_doc["action_signatures"][0]["message_event_signature"]
            ["third_party_app_signature"]
            .is_object()
    );

    let recover_group_no_members = c(&serde_json::json!({
        "conversation_id": "g999",
        "problem": "recipient_key_changed",
    })
    .to_string());
    assert_eq!(
        error(chat_xdk_recover_send(
            app_owner,
            recover_group_no_members.as_ptr(),
        ))["kind"],
        "invalid_input"
    );
    let recover_group_plan = c(&serde_json::json!({
        "kind": "for_recovery",
        "params": {
            "conversation_id": "g999",
            "problem": "recipient_key_changed",
            "member_ids": ["5001", "5002"],
        },
    })
    .to_string());
    let group_plan_doc = document(chat_xdk_conversation_key_fetch_plan(
        app_owner,
        recover_group_plan.as_ptr(),
    ));
    assert_eq!(group_plan_doc["conversation_id"], "g999");
    let recover_one_to_one_plan = c(&serde_json::json!({
        "kind": "for_recovery",
        "params": {
            "conversation_id": rotated["conversation_id"],
            "problem": "recipient_key_changed",
        },
    })
    .to_string());
    let plan_doc = document(chat_xdk_conversation_key_fetch_plan(
        app_owner,
        recover_one_to_one_plan.as_ptr(),
    ));
    assert_eq!(
        plan_doc["fetch_public_keys"],
        serde_json::json!(["5001", "5002"])
    );

    // 8. prepare_group_join_request with token includes token in request_body.
    let join_params = c(&serde_json::json!({
        "conversation_id": "g1",
        "token": "AbCdEf1234",
    })
    .to_string());
    let join_res = document(prepare::chat_xdk_prepare_group_join_request(
        admin,
        join_params.as_ptr(),
    ));
    assert_eq!(join_res["request_body"]["token"], "AbCdEf1234");

    for chat in [fresh, admin, member, app_owner] {
        chat_xdk_free(chat);
    }
}

#[test]
fn conversation_keys_and_send_recovery_roundtrip_over_ffi() {
    let (alice, alice_pk) = party("100");
    let (bob, bob_pk) = party("200");

    let bob_records = c(&serde_json::json!({ "200": [public_key_record(&bob_pk)] }).to_string());
    let alice_records =
        c(&serde_json::json!({ "100": [public_key_record(&alice_pk)] }).to_string());
    data(chat_xdk_add_public_keys(alice, bob_records.as_ptr()));
    data(chat_xdk_add_public_keys(bob, alice_records.as_ptr()));

    let empty = c("[]");
    assert!(data(chat_xdk_add_conversation_keys(alice, empty.as_ptr())).is_none());

    let bad = c(r#"[{"key_version":"1","conversation_id":"100:200","encoded_event":"bad!!"}]"#);
    assert!(
        error(chat_xdk_add_conversation_keys(alice, bad.as_ptr()))["message"]
            .as_str()
            .is_some()
    );

    let recover_rkc = c(&serde_json::json!({
        "conversation_id": "100-200",
        "problem": "recipient_key_changed",
        "public_keys": { "200": [public_key_record(&bob_pk)] },
    })
    .to_string());
    let rkc = document(chat_xdk_recover_send(alice, recover_rkc.as_ptr()));
    assert_eq!(rkc["action"], "rotate_key");
    let rotated_ver = rkc["conversation_key_version"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!rotated_ver.is_empty());
    assert_eq!(rkc["key_change"]["conversation_id"], "100:200");

    let msg_params = c(&serde_json::json!({
        "conversation_id": "100-200",
        "text": "hello after rotate",
    })
    .to_string());
    let sent = document(chat_xdk_encrypt_message(alice, msg_params.as_ptr()));
    assert_eq!(sent["conversation_key_version"], rotated_ver);

    let plan_req = c(&serde_json::json!({
        "kind": "for_events",
        "events": [sent["event_b64"].as_str().unwrap()],
    })
    .to_string());
    let grouped = document(chat_xdk_conversation_key_fetch_plan(bob, plan_req.as_ptr()));
    assert_eq!(grouped["100-200"], serde_json::json!([rotated_ver]));

    let send_plan_req = c(&serde_json::json!({
        "kind": "for_send",
        "conversation_id": "100:200",
    })
    .to_string());
    let needed = document(chat_xdk_conversation_key_fetch_plan(
        bob,
        send_plan_req.as_ptr(),
    ));
    assert_eq!(needed, serde_json::json!("100-200"));

    // A fresh handle avoids the negative-lookup cooldown recorded on `bob`.
    let carol = new_chat();
    let event_plan_req = c(&serde_json::json!({
        "kind": "for_event",
        "event_b64": sent["event_b64"].as_str().unwrap(),
    })
    .to_string());
    let needed_for_event = document(chat_xdk_conversation_key_fetch_plan(
        carol,
        event_plan_req.as_ptr(),
    ));
    assert_eq!(needed_for_event, serde_json::json!("100-200"));
    chat_xdk_free(carol);

    chat_xdk_free(alice);
    chat_xdk_free(bob);
}

#[test]
fn extract_entities_auto_entities_and_reply_to_events_over_ffi() {
    let text = c("😂 @alice see https://x.com #news $AAPL bob@x.com");
    let extracted = document(chat_xdk_extract_entities(text.as_ptr()));
    assert_eq!(
        extracted,
        serde_json::json!([
            [3, 9, "mention"],
            [14, 27, "url"],
            [28, 33, "hashtag"],
            [34, 39, "cashtag"],
            [40, 49, "email"]
        ])
    );

    let (alice, alice_pk) = party("100");
    let (bob, bob_pk) = party("200");
    let bob_records = c(&serde_json::json!({ "200": [public_key_record(&bob_pk)] }).to_string());
    let alice_records =
        c(&serde_json::json!({ "100": [public_key_record(&alice_pk)] }).to_string());
    data(chat_xdk_add_public_keys(alice, alice_records.as_ptr()));
    data(chat_xdk_add_public_keys(alice, bob_records.as_ptr()));
    data(chat_xdk_add_public_keys(bob, alice_records.as_ptr()));
    data(chat_xdk_add_public_keys(bob, bob_records.as_ptr()));

    let kc = document(prepare::chat_xdk_prepare_conversation_key_change(
        alice,
        c(&serde_json::json!({
            "conversation_id": "100:200",
            "key_version": "1",
        })
        .to_string())
        .as_ptr(),
    ));
    let ckey_b64 = kc["conversation_key"].as_str().unwrap().to_string();

    // Auto-extracted entities when `entities` is omitted; none when `entities: []`.
    let msg_auto = document(chat_xdk_encrypt_message(
        alice,
        c(&serde_json::json!({
            "conversation_id": "100:200",
            "text": "hi @bob",
            "conversation_key": ckey_b64,
            "conversation_key_version": "1",
        })
        .to_string())
        .as_ptr(),
    ));
    let msg_empty = document(chat_xdk_encrypt_message(
        alice,
        c(&serde_json::json!({
            "conversation_id": "100:200",
            "text": "hi @bob",
            "entities": [],
            "conversation_key": ckey_b64,
            "conversation_key_version": "1",
        })
        .to_string())
        .as_ptr(),
    ));

    let dec = |ev_b64: &str| {
        document(events::chat_xdk_decrypt_event(
            bob,
            c(&serde_json::json!({
                "event_b64": ev_b64,
                "conversation_keys": { "1": ckey_b64 },
                "signing_keys": [alice_pk.clone(), bob_pk.clone()]
            })
            .to_string())
            .as_ptr(),
        ))
    };

    let d_auto = dec(msg_auto["event_b64"].as_str().unwrap());
    assert_eq!(d_auto["content"]["entities"].as_array().unwrap().len(), 1);
    let d_empty = dec(msg_empty["event_b64"].as_str().unwrap());
    assert!(d_empty["content"].get("entities").is_none());

    // Edit the message, then reply via reply_to_events (no reply_to_event or reply_to_edit_event).
    let with_seq = |event_b64: &str, seq: &str| -> String {
        let mut event: Vec<u8> = vec![11, 0, 1];
        event.extend((seq.len() as u32).to_be_bytes());
        event.extend(seq.as_bytes());
        event.extend(BASE64.decode(event_b64).unwrap());
        BASE64.encode(event)
    };
    let orig_with_seq = with_seq(msg_auto["event_b64"].as_str().unwrap(), "10");
    let edit_payload = document(chat_xdk_encrypt_edit(
        alice,
        c(&serde_json::json!({
            "target_event": orig_with_seq,
            "updated_text": "edited https://x.com",
            "conversation_key": ckey_b64,
            "conversation_key_version": "1",
        })
        .to_string())
        .as_ptr(),
    ));
    let edit_with_seq = with_seq(edit_payload["event_b64"].as_str().unwrap(), "11");

    let reply_payload = document(chat_xdk_encrypt_reply(
        bob,
        c(&serde_json::json!({
            "conversation_id": "100:200",
            "text": "got it @alice",
            "reply_to_events": [edit_with_seq, orig_with_seq],
            "conversation_key": ckey_b64,
            "conversation_key_version": "1",
        })
        .to_string())
        .as_ptr(),
    ));
    let d_reply = dec(reply_payload["event_b64"].as_str().unwrap());
    assert_eq!(d_reply["reply_preview_validation"], "Valid");
    assert_eq!(
        d_reply["content"]["replying_to_preview"]["message_text"],
        "edited https://x.com"
    );
    assert_eq!(d_reply["content"]["entities"].as_array().unwrap().len(), 1);

    chat_xdk_free(alice);
    chat_xdk_free(bob);
}
