//! Replies and reactions: round trips, targets taken from the original
//! event, and reply-preview validation.

use super::*;

#[test]
fn encrypt_reply_signature_verifies_on_decrypt() {
    let core = ChatCore::new();
    let reg = core.generate_keypairs().unwrap();
    let ckey = core.generate_conversation_key().unwrap();

    let mut reply_params = crate::EncryptReplyParams::new("conv-1", "a reply", "")
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    reply_params.reply_to_sequence_id = Some("seq-99".into());
    let payload = core.encrypt_reply(&reply_params).unwrap();
    let event_b64 = wrap_signed_payload(&payload, &payload.message_id, "4001", "conv-1");

    let conv_keys = [("9001".to_string(), ckey)].into_iter().collect();
    let signing_keys = [SigningKeyEntry::new(
        "4001",
        "61",
        &reg.public_key.signing_public_key,
        &reg.public_key.public_key,
        &reg.public_key.identity_public_key_signature,
    )];

    let event = core
        .decrypt_event_with(&event_b64, &conv_keys, &signing_keys)
        .unwrap();
    match event {
        Event::Message(msg) => {
            assert!(msg.verified, "self-signed reply must verify");
            assert_eq!(msg.text(), Some("a reply"));
        }
        other => panic!("expected Message, got {:?}", other),
    }
}

#[test]
fn encrypt_add_reaction_signature_verifies_on_decrypt() {
    let core = ChatCore::new();
    let reg = core.generate_keypairs().unwrap();
    let ckey = core.generate_conversation_key().unwrap();

    let mut params = crate::EncryptReactionParams::new("", "thumbs")
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    params.conversation_id = Some("conv-1".into());
    params.target_message_sequence_id = Some("seq-42".into());
    let payload = core.encrypt_add_reaction(&params).unwrap();
    let event_b64 = wrap_signed_payload(&payload, &payload.message_id, "4001", "conv-1");

    let conv_keys = [("9001".to_string(), ckey)].into_iter().collect();
    let signing_keys = [SigningKeyEntry::new(
        "4001",
        "61",
        &reg.public_key.signing_public_key,
        &reg.public_key.public_key,
        &reg.public_key.identity_public_key_signature,
    )];

    let event = core
        .decrypt_event_with(&event_b64, &conv_keys, &signing_keys)
        .unwrap();
    match event {
        Event::Message(msg) => {
            assert!(msg.verified, "self-signed reaction must verify");
            match &msg.content {
                MessageContent::Reaction {
                    emoji,
                    target_message_sequence_id,
                    target_attachment_id,
                } => {
                    assert_eq!(emoji, "thumbs");
                    assert_eq!(target_message_sequence_id, "seq-42");
                    assert_eq!(target_attachment_id, &None);
                }
                other => panic!("expected Reaction, got {:?}", other),
            }
        }
        other => panic!("expected Message, got {:?}", other),
    }
}

#[test]
fn encrypt_remove_reaction_signature_verifies_on_decrypt() {
    let core = ChatCore::new();
    let reg = core.generate_keypairs().unwrap();
    let ckey = core.generate_conversation_key().unwrap();

    let mut params = crate::EncryptReactionParams::new("", "thumbs")
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    params.conversation_id = Some("conv-1".into());
    params.target_message_sequence_id = Some("seq-42".into());
    let payload = core.encrypt_remove_reaction(&params).unwrap();
    let event_b64 = wrap_signed_payload(&payload, &payload.message_id, "4001", "conv-1");

    let conv_keys = [("9001".to_string(), ckey)].into_iter().collect();
    let signing_keys = [SigningKeyEntry::new(
        "4001",
        "61",
        &reg.public_key.signing_public_key,
        &reg.public_key.public_key,
        &reg.public_key.identity_public_key_signature,
    )];

    let event = core
        .decrypt_event_with(&event_b64, &conv_keys, &signing_keys)
        .unwrap();
    match event {
        Event::Message(msg) => {
            assert!(msg.verified, "self-signed reaction-remove must verify");
            match &msg.content {
                MessageContent::ReactionRemoved {
                    emoji,
                    target_message_sequence_id,
                    target_attachment_id,
                } => {
                    assert_eq!(emoji, "thumbs");
                    assert_eq!(target_message_sequence_id, "seq-42");
                    assert_eq!(target_attachment_id, &None);
                }
                other => panic!("expected ReactionRemoved, got {:?}", other),
            }
        }
        other => panic!("expected Message, got {:?}", other),
    }
}

// Event-based replies and reactions + reply-preview validation

/// Two-party setup: returns (receiver core, sender identities) where both
/// senders' signing keys are known to the receiver.
fn reply_test_setup() -> (ChatCore, XChatConversationKey, Vec<SigningKeyEntry>) {
    let core = ChatCore::new();
    let reg = core.generate_keypairs().unwrap();
    let ckey = core.generate_conversation_key().unwrap();
    // Both participants sign with the same test keypair; only the
    // user ids differ, which is what key selection filters on.
    let signing_keys = vec![
        signing_key_entry_for(&reg, "4001"),
        signing_key_entry_for(&reg, "4002"),
    ];
    (core, ckey, signing_keys)
}

fn original_event_b64(core: &ChatCore, ckey: &XChatConversationKey, text: &str) -> String {
    let payload = core
        .encrypt_message(
            &crate::EncryptMessageParams::new("conv-1", text)
                .with_identity("4002", "61")
                .with_conversation_key(ckey.to_bytes(), "9001"),
        )
        .unwrap();
    wrap_signed_payload_with_seq(&payload, "4002", "conv-1", "seq-orig")
}

fn decrypt_reply(
    core: &ChatCore,
    ckey: &XChatConversationKey,
    reply_payload: &SendPayload,
    signing_keys: &[SigningKeyEntry],
) -> Message {
    let reply_b64 = wrap_signed_payload_with_seq(reply_payload, "4001", "conv-1", "seq-reply");
    let conv_keys = [("9001".to_string(), ckey.clone())].into_iter().collect();
    match core
        .decrypt_event_with(&reply_b64, &conv_keys, signing_keys)
        .unwrap()
    {
        Event::Message(msg) => *msg,
        other => panic!("expected Message, got {:?}", other),
    }
}

#[test]
fn encrypt_reply_derives_preview_from_raw_event_and_validates() {
    let (core, ckey, signing_keys) = reply_test_setup();
    let orig_b64 = original_event_b64(&core, &ckey, "original words");

    let reply_payload = core
        .encrypt_reply(
            &crate::EncryptReplyParams::new("conv-1", "the reply", orig_b64)
                .with_identity("4001", "61")
                .with_conversation_key(ckey.to_bytes(), "9001"),
        )
        .unwrap();

    let msg = decrypt_reply(&core, &ckey, &reply_payload, &signing_keys);
    assert_eq!(msg.text(), Some("the reply"));
    assert_eq!(
        msg.reply_preview_validation,
        Some(ReplyPreviewValidation::Valid)
    );
    match &msg.content {
        MessageContent::Text {
            replying_to_preview: Some(preview),
            ..
        } => {
            assert_eq!(preview.message_text.as_deref(), Some("original words"));
            assert_eq!(
                preview.replying_to_message_sequence_id.as_deref(),
                Some("seq-orig")
            );
        }
        other => panic!("expected Text with preview, got {:?}", other),
    }
}

#[test]
fn forged_preview_text_is_marked_invalid() {
    let (core, ckey, signing_keys) = reply_test_setup();
    let orig_b64 = original_event_b64(&core, &ckey, "what was actually said");

    let mut params = crate::EncryptReplyParams::new("conv-1", "the reply", orig_b64)
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    params.reply_to_text = Some("words never sent".into());
    let reply_payload = core.encrypt_reply(&params).unwrap();

    let msg = decrypt_reply(&core, &ckey, &reply_payload, &signing_keys);
    assert_eq!(
        msg.reply_preview_validation,
        Some(ReplyPreviewValidation::Invalid)
    );
}

#[test]
fn forged_preview_sender_is_marked_invalid() {
    let (core, ckey, signing_keys) = reply_test_setup();
    let orig_b64 = original_event_b64(&core, &ckey, "hello");

    let mut params = crate::EncryptReplyParams::new("conv-1", "the reply", orig_b64)
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    params.reply_to_sender_id = Some("424242".to_string());
    let reply_payload = core.encrypt_reply(&params).unwrap();

    let msg = decrypt_reply(&core, &ckey, &reply_payload, &signing_keys);
    assert_eq!(
        msg.reply_preview_validation,
        Some(ReplyPreviewValidation::Invalid)
    );
}

#[test]
fn tampered_raw_event_signature_is_marked_invalid() {
    let (core, ckey, signing_keys) = reply_test_setup();

    // Corrupt the original's signature before embedding it: the sender
    // path never verifies it, the receiver must.
    let payload = core
        .encrypt_message(
            &crate::EncryptMessageParams::new("conv-1", "genuine text")
                .with_identity("4002", "61")
                .with_conversation_key(ckey.to_bytes(), "9001"),
        )
        .unwrap();
    let mut tampered = payload.clone();
    let mut sig = base64_decode_or_empty(&tampered.signature);
    sig[0] ^= 0x01;
    tampered.signature = STANDARD_NO_PAD.encode(&sig);
    let orig_b64 = wrap_signed_payload_with_seq(&tampered, "4002", "conv-1", "seq-orig");

    let reply_payload = core
        .encrypt_reply(
            &crate::EncryptReplyParams::new("conv-1", "the reply", orig_b64)
                .with_identity("4001", "61")
                .with_conversation_key(ckey.to_bytes(), "9001"),
        )
        .unwrap();

    let msg = decrypt_reply(&core, &ckey, &reply_payload, &signing_keys);
    assert_eq!(
        msg.reply_preview_validation,
        Some(ReplyPreviewValidation::Invalid)
    );
}

/// How a reply quoting `original` with each preview text in `previews`
/// validates.
fn preview_text_validations(original: &str, previews: &[&str]) -> Vec<ReplyPreviewValidation> {
    let (core, ckey, signing_keys) = reply_test_setup();
    let orig_b64 = original_event_b64(&core, &ckey, original);
    previews
        .iter()
        .map(|preview| {
            let mut params = crate::EncryptReplyParams::new("conv-1", "the reply", &*orig_b64)
                .with_identity("4001", "61")
                .with_conversation_key(ckey.to_bytes(), "9001");
            params.reply_to_text = Some(preview.to_string());
            let reply_payload = core.encrypt_reply(&params).unwrap();
            decrypt_reply(&core, &ckey, &reply_payload, &signing_keys)
                .reply_preview_validation
                .unwrap()
        })
        .collect()
}

#[test]
fn a_preview_quotes_the_first_140_characters_exactly() {
    let original = format!("{} and more", "word ".repeat(30));
    let first_140: String = original.chars().take(140).collect();
    assert_eq!(
        preview_text_validations(
            &original,
            &[&original, &first_140, &first_140[..139], "word word"]
        ),
        [
            ReplyPreviewValidation::Valid,
            ReplyPreviewValidation::Valid,
            ReplyPreviewValidation::Invalid,
            ReplyPreviewValidation::Invalid,
        ]
    );
    // A short message is quoted whole.
    assert_eq!(
        preview_text_validations("I will not", &["I will not", "I will"]),
        [
            ReplyPreviewValidation::Valid,
            ReplyPreviewValidation::Invalid
        ]
    );
}

#[test]
fn preview_characters_are_counted_in_utf16_code_units() {
    // The emoji's two code units straddle the limit: the 140th is its first
    // half, so only that half is compared.
    let start = "a".repeat(139);
    let original = format!("{start}\u{1F600} and more");
    assert_eq!(
        preview_text_validations(
            &original,
            &[
                &format!("{start}\u{1F600}"),
                &format!("{start}\u{1F603}"),
                &start,
                &format!("{start}b"),
            ]
        ),
        [
            ReplyPreviewValidation::Valid,
            ReplyPreviewValidation::Valid,
            ReplyPreviewValidation::Invalid,
            ReplyPreviewValidation::Invalid,
        ]
    );
}

#[test]
fn text_override_still_derives_entities_from_the_original() {
    let (core, ckey, signing_keys) = reply_test_setup();

    let original = format!("#topic {}", "word ".repeat(40));
    let mut orig_params = crate::EncryptMessageParams::new("conv-1", &*original)
        .with_identity("4002", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    orig_params.entities = Some(vec![crate::EntityDescriptor::new(0, 6, "hashtag")]);
    let orig_payload = core.encrypt_message(&orig_params).unwrap();
    let orig_b64 = wrap_signed_payload_with_seq(&orig_payload, "4002", "conv-1", "seq-orig");

    // A text override must not suppress deriving the remaining preview
    // fields from the decrypted original.
    let first_140: String = original.chars().take(140).collect();
    let mut params = crate::EncryptReplyParams::new("conv-1", "the reply", orig_b64)
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    params.reply_to_text = Some(first_140.clone());
    let reply_payload = core.encrypt_reply(&params).unwrap();

    let msg = decrypt_reply(&core, &ckey, &reply_payload, &signing_keys);
    assert_eq!(
        msg.reply_preview_validation,
        Some(ReplyPreviewValidation::Valid)
    );
    match &msg.content {
        MessageContent::Text {
            replying_to_preview: Some(preview),
            ..
        } => {
            assert_eq!(preview.message_text.as_deref(), Some(first_140.as_str()));
            let entities = preview.entities.as_ref().expect("derived entities");
            assert_eq!(entities.len(), 1);
        }
        other => panic!("expected Text with preview, got {:?}", other),
    }
}

#[test]
fn a_preview_carries_the_quoted_entities_exactly() {
    let (core, ckey, signing_keys) = reply_test_setup();
    let text = "#topic and @someone";
    let quoted = vec![
        crate::EntityDescriptor::new(0, 6, "hashtag"),
        crate::EntityDescriptor::new(11, 19, "mention"),
    ];
    let mut orig_params = crate::EncryptMessageParams::new("conv-1", text)
        .with_identity("4002", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    orig_params.entities = Some(quoted.clone());
    let orig_payload = core.encrypt_message(&orig_params).unwrap();
    let orig_b64 = wrap_signed_payload_with_seq(&orig_payload, "4002", "conv-1", "seq-orig");
    let plain_b64 = original_event_b64(&core, &ckey, text);

    let validate = |original: &str, entities: Option<Vec<crate::EntityDescriptor>>| {
        let mut params = crate::EncryptReplyParams::new("conv-1", "the reply", original)
            .with_identity("4001", "61")
            .with_conversation_key(ckey.to_bytes(), "9001");
        params.reply_to_entities = entities;
        let reply_payload = core.encrypt_reply(&params).unwrap();
        decrypt_reply(&core, &ckey, &reply_payload, &signing_keys).reply_preview_validation
    };
    let valid = Some(ReplyPreviewValidation::Valid);
    let invalid = Some(ReplyPreviewValidation::Invalid);
    assert_eq!(validate(&orig_b64, None), valid, "derived");
    assert_eq!(validate(&orig_b64, Some(quoted.clone())), valid, "the same");
    assert_eq!(
        validate(&orig_b64, Some(quoted[..1].to_vec())),
        invalid,
        "a subset"
    );
    assert_eq!(validate(&orig_b64, Some(vec![])), invalid, "none of them");
    assert_eq!(
        validate(&plain_b64, None),
        valid,
        "a message without entities"
    );
    assert_eq!(
        validate(&plain_b64, Some(vec![])),
        invalid,
        "an empty list where the message carries none"
    );
}

#[test]
fn a_preview_without_text_quotes_only_a_message_without_text() {
    let (core, ckey, signing_keys) = reply_test_setup();
    let quote = |original: &str| {
        let orig_b64 = original_event_b64(&core, &ckey, original);
        let raw = ChatCore::parse_event_b64(&orig_b64).unwrap();
        let preview = crate::thrift::product::ReplyingToPreview {
            sender_id: Some(4002),
            replying_to_message_sequence_id: raw.sequence_id.clone(),
            replying_to_message_id: raw.message_id.clone(),
            raw_event_message_create: Some(raw),
            ..Default::default()
        };
        let content = crate::pipeline::build_message_content_with_preview(
            "the reply",
            preview,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let signing = core.get_signing_keypair_arc().unwrap();
        let payload =
            crate::pipeline::encrypt_and_sign(crate::pipeline::EncryptAndSignParams::new(
                &ckey,
                &signing.private,
                "reply-1",
                "4001",
                "conv-1",
                &content,
                "9001",
                "61",
            ))
            .unwrap();
        decrypt_reply(&core, &ckey, &payload, &signing_keys).reply_preview_validation
    };
    assert_eq!(quote("words"), Some(ReplyPreviewValidation::Invalid));
    assert_eq!(quote(""), Some(ReplyPreviewValidation::Valid));
}

#[test]
fn preview_without_raw_event_passes_through_unvalidated() {
    let (core, ckey, signing_keys) = reply_test_setup();

    let mut params = crate::EncryptReplyParams::new("conv-1", "the reply", "")
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    params.reply_to_sequence_id = Some("seq-orig".into());
    params.reply_to_text = Some("whatever".into());
    let reply_payload = core.encrypt_reply(&params).unwrap();

    let msg = decrypt_reply(&core, &ckey, &reply_payload, &signing_keys);
    assert_eq!(msg.reply_preview_validation, None);
}

/// Build a signed, encrypted edit event for `original_seq`, framed as the
/// backend delivers it.
fn edit_event_b64(
    core: &ChatCore,
    ckey: &XChatConversationKey,
    sender: &str,
    original_b64: &str,
    updated_text: &str,
    edit_seq: &str,
) -> String {
    let original = ChatCore::parse_event_b64(original_b64).unwrap();
    let edit = crate::thrift::product::MessageEdit::new(
        original.sequence_id,
        Some(updated_text.to_string()),
        None,
        original.message_id,
    );
    let holder = crate::thrift::product::MessageEntryHolder::new(Some(Box::new(
        crate::thrift::product::MessageEntryContents::MessageEdit(Box::new(edit)),
    )));
    let content_bytes = serialize_thrift(&holder).unwrap();
    let signing = core.get_signing_keypair_arc().unwrap();
    let message_id = ChatCore::generate_message_id();
    let payload = crate::pipeline::encrypt_and_sign(crate::pipeline::EncryptAndSignParams::new(
        ckey,
        &signing.private,
        &message_id,
        sender,
        "conv-1",
        &content_bytes,
        "9001",
        "61",
    ))
    .unwrap();
    wrap_signed_payload_with_seq(&payload, sender, "conv-1", edit_seq)
}

#[test]
fn reply_to_edited_original_derives_and_validates_the_edited_text() {
    let (core, ckey, signing_keys) = reply_test_setup();
    let orig_b64 = original_event_b64(&core, &ckey, "the first wording");
    let edit_b64 = edit_event_b64(
        &core,
        &ckey,
        "4002",
        &orig_b64,
        "the new wording",
        "seq-edit",
    );

    let mut params = crate::EncryptReplyParams::new("conv-1", "the reply", orig_b64)
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    params.reply_to_edit_event = Some(edit_b64);
    let reply_payload = core.encrypt_reply(&params).unwrap();

    let msg = decrypt_reply(&core, &ckey, &reply_payload, &signing_keys);
    assert_eq!(
        msg.reply_preview_validation,
        Some(ReplyPreviewValidation::Valid)
    );
    match &msg.content {
        MessageContent::Text {
            replying_to_preview: Some(preview),
            ..
        } => {
            // The preview quotes what the message says after the edit.
            assert_eq!(preview.message_text.as_deref(), Some("the new wording"));
        }
        other => panic!("expected Text with preview, got {:?}", other),
    }
}

#[test]
fn preview_claiming_pre_edit_text_is_marked_invalid() {
    let (core, ckey, signing_keys) = reply_test_setup();
    let orig_b64 = original_event_b64(&core, &ckey, "the first wording");
    let edit_b64 = edit_event_b64(
        &core,
        &ckey,
        "4002",
        &orig_b64,
        "the new wording",
        "seq-edit",
    );

    // A preview that embeds the edit but quotes the pre-edit text is
    // misattributing the message's current contents.
    let mut params = crate::EncryptReplyParams::new("conv-1", "the reply", orig_b64)
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    params.reply_to_edit_event = Some(edit_b64);
    params.reply_to_text = Some("the first wording".into());
    let reply_payload = core.encrypt_reply(&params).unwrap();

    let msg = decrypt_reply(&core, &ckey, &reply_payload, &signing_keys);
    assert_eq!(
        msg.reply_preview_validation,
        Some(ReplyPreviewValidation::Invalid)
    );
}

#[test]
fn edit_by_a_different_sender_is_marked_invalid() {
    let (core, ckey, signing_keys) = reply_test_setup();
    let orig_b64 = original_event_b64(&core, &ckey, "the first wording");
    // Same signing key, different claimed author than the original.
    let edit_b64 = edit_event_b64(
        &core,
        &ckey,
        "4001",
        &orig_b64,
        "the new wording",
        "seq-edit",
    );

    // Sender-side encrypt_reply rejects the contradiction directly.
    let mut rejected = crate::EncryptReplyParams::new("conv-1", "the reply", &*orig_b64)
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    rejected.reply_to_edit_event = Some(edit_b64.clone());
    let err = core.encrypt_reply(&rejected).unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err}");
    assert!(err.to_string().contains("sender"), "got: {err}");

    // Receiver-side validation also rejects a forged wire preview embedding that edit.
    let base_params = crate::EncryptReplyParams::new("conv-1", "the reply", &*orig_b64)
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    let (mut preview, _) = core
        .build_reply_preview(&base_params, &ckey, "9001")
        .unwrap();
    preview.message_text = Some("the new wording".into());
    preview.raw_event_edit_message = Some(ChatCore::parse_event_b64(&edit_b64).unwrap());
    let content = crate::pipeline::build_message_content_with_preview(
        "the reply",
        preview,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    let signing = core.get_signing_keypair_arc().unwrap();
    let reply_payload =
        crate::pipeline::encrypt_and_sign(crate::pipeline::EncryptAndSignParams::new(
            &ckey,
            &signing.private,
            "reply-forged-edit",
            "4001",
            "conv-1",
            &content,
            "9001",
            "61",
        ))
        .unwrap();

    let msg = decrypt_reply(&core, &ckey, &reply_payload, &signing_keys);
    assert_eq!(
        msg.reply_preview_validation,
        Some(ReplyPreviewValidation::Invalid)
    );
}

#[test]
fn encrypt_reaction_derives_target_from_event() {
    let (core, ckey, signing_keys) = reply_test_setup();
    let orig_b64 = original_event_b64(&core, &ckey, "react to me");

    let params = crate::EncryptReactionParams::new(orig_b64, "👍")
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    let payload = core.encrypt_add_reaction(&params).unwrap();

    let react_b64 = wrap_signed_payload_with_seq(&payload, "4001", "conv-1", "seq-react");
    let conv_keys = [("9001".to_string(), ckey)].into_iter().collect();
    match core
        .decrypt_event_with(&react_b64, &conv_keys, &signing_keys)
        .unwrap()
    {
        Event::Message(msg) => match &msg.content {
            MessageContent::Reaction {
                emoji,
                target_message_sequence_id,
                ..
            } => {
                assert_eq!(emoji, "👍");
                assert_eq!(target_message_sequence_id, "seq-orig");
            }
            other => panic!("expected Reaction, got {:?}", other),
        },
        other => panic!("expected Message, got {:?}", other),
    }
}

// Reactions and replies to one attachment

/// An original from 4002 carrying a media and a post attachment with ids,
/// the way the native clients send them.
fn original_with_attachments_b64(core: &ChatCore, ckey: &XChatConversationKey) -> String {
    let media = crate::thrift::product::MediaAttachment::new(
        Some("hash-1".to_string()),
        None,
        None,
        None,
        Some(10),
        Some("photo.jpg".to_string()),
        Some("att-media".to_string()),
        None::<String>,
        None::<String>,
        None::<String>,
        None::<Vec<u8>>,
    );
    let post = crate::thrift::product::PostAttachment::new(
        Some("123".to_string()),
        None::<String>,
        Some("att-post".to_string()),
    );
    let content = crate::pipeline::build_message_content(
        "look",
        None,
        Some(vec![
            Box::new(ThriftMessageAttachment::Media(Box::new(media))),
            Box::new(ThriftMessageAttachment::Post(Box::new(post))),
        ]),
        None,
        None,
    )
    .unwrap();
    let signing = core.get_signing_keypair_arc().unwrap();
    let payload = crate::pipeline::encrypt_and_sign(crate::pipeline::EncryptAndSignParams::new(
        ckey,
        &signing.private,
        "msg-orig",
        "4002",
        "conv-1",
        &content,
        "9001",
        "61",
    ))
    .unwrap();
    wrap_signed_payload_with_seq(&payload, "4002", "conv-1", "seq-orig")
}

fn decrypt_from_4001(
    core: &ChatCore,
    ckey: &XChatConversationKey,
    payload: &SendPayload,
    signing_keys: &[SigningKeyEntry],
) -> Message {
    let b64 = wrap_signed_payload_with_seq(payload, "4001", "conv-1", "seq-new");
    let conv_keys = [("9001".to_string(), ckey.clone())].into_iter().collect();
    match core
        .decrypt_event_with(&b64, &conv_keys, signing_keys)
        .unwrap()
    {
        Event::Message(msg) => *msg,
        other => panic!("expected Message, got {:?}", other),
    }
}

#[test]
fn reaction_to_one_attachment_round_trips() {
    let (core, ckey, signing_keys) = reply_test_setup();
    let orig_b64 = original_with_attachments_b64(&core, &ckey);
    let params = crate::EncryptReactionParams::new(orig_b64, "👍")
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001")
        .with_target_attachment_id("att-post");

    let added = decrypt_from_4001(
        &core,
        &ckey,
        &core.encrypt_add_reaction(&params).unwrap(),
        &signing_keys,
    );
    assert!(added.verified);
    match &added.content {
        MessageContent::Reaction {
            emoji,
            target_message_sequence_id,
            target_attachment_id,
        } => {
            assert_eq!(emoji, "👍");
            assert_eq!(target_message_sequence_id, "seq-orig");
            assert_eq!(target_attachment_id.as_deref(), Some("att-post"));
        }
        other => panic!("expected Reaction, got {:?}", other),
    }

    let removed = decrypt_from_4001(
        &core,
        &ckey,
        &core.encrypt_remove_reaction(&params).unwrap(),
        &signing_keys,
    );
    match &removed.content {
        MessageContent::ReactionRemoved {
            target_attachment_id,
            ..
        } => assert_eq!(target_attachment_id.as_deref(), Some("att-post")),
        other => panic!("expected ReactionRemoved, got {:?}", other),
    }
}

#[test]
fn reaction_attachment_id_is_checked_against_the_target() {
    let (core, ckey, _) = reply_test_setup();
    let orig_b64 = original_with_attachments_b64(&core, &ckey);
    let base = || {
        crate::EncryptReactionParams::new(orig_b64.clone(), "👍")
            .with_identity("4001", "61")
            .with_conversation_key(ckey.to_bytes(), "9001")
    };
    let invalid = |params: crate::EncryptReactionParams| -> String {
        match core.encrypt_add_reaction(&params) {
            Err(e @ SdkError::InvalidInput(_)) => e.to_string(),
            other => panic!("expected InvalidInput, got {:?}", other),
        }
    };

    let err = invalid(base().with_target_attachment_id("att-nope"));
    assert!(err.contains("pass one of att-media, att-post"), "{err}");

    let mut without_event = crate::EncryptReactionParams::new("", "👍")
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001")
        .with_target_attachment_id("att-post");
    without_event.conversation_id = Some("conv-1".into());
    without_event.target_message_sequence_id = Some("seq-orig".into());
    let err = invalid(without_event);
    assert!(
        err.contains("target_attachment_id needs target_event"),
        "{err}"
    );

    let err = invalid(
        base()
            .with_target_message_sequence_id("seq-other")
            .with_target_attachment_id("att-post"),
    );
    assert!(err.contains("does not match target_event"), "{err}");

    let err = invalid(
        base()
            .with_conversation_id("conv-2")
            .with_target_attachment_id("att-post"),
    );
    assert!(err.contains("does not match target_event"), "{err}");

    let plain_b64 = original_event_b64(&core, &ckey, "no attachments");
    let err = invalid(
        crate::EncryptReactionParams::new(plain_b64, "👍")
            .with_identity("4001", "61")
            .with_conversation_key(ckey.to_bytes(), "9001")
            .with_target_attachment_id("att-post"),
    );
    assert!(
        err.contains("has no attachments with an attachment_id"),
        "{err}"
    );
}

#[test]
fn reply_to_one_attachment_quotes_only_it_and_validates() {
    let (core, ckey, signing_keys) = reply_test_setup();
    let orig_b64 = original_with_attachments_b64(&core, &ckey);
    let payload = core
        .encrypt_reply(
            &crate::EncryptReplyParams::new("conv-1", "nice photo", orig_b64)
                .with_identity("4001", "61")
                .with_conversation_key(ckey.to_bytes(), "9001")
                .with_reply_to_attachment_id("att-media"),
        )
        .unwrap();

    let msg = decrypt_reply(&core, &ckey, &payload, &signing_keys);
    assert_eq!(
        msg.reply_preview_validation,
        Some(ReplyPreviewValidation::Valid)
    );
    match &msg.content {
        MessageContent::Text {
            replying_to_preview: Some(preview),
            ..
        } => {
            assert_eq!(
                preview.replying_to_attachment_id.as_deref(),
                Some("att-media")
            );
            let attachments = preview.attachments.as_deref().unwrap_or_default();
            assert_eq!(attachments.len(), 1, "{attachments:?}");
            assert!(
                matches!(&attachments[0], MessageAttachment::Media { media } if media.attachment_id.as_deref() == Some("att-media")),
                "{attachments:?}"
            );
        }
        other => panic!("expected Text with preview, got {:?}", other),
    }
}

#[test]
fn reply_attachment_id_needs_the_event_and_an_attachment_it_carries() {
    let (core, ckey, _) = reply_test_setup();
    let orig_b64 = original_with_attachments_b64(&core, &ckey);
    let invalid = |params: crate::EncryptReplyParams| -> String {
        match core.encrypt_reply(&params) {
            Err(e @ SdkError::InvalidInput(_)) => e.to_string(),
            other => panic!("expected InvalidInput, got {:?}", other),
        }
    };
    let base = |event: &str| {
        crate::EncryptReplyParams::new("conv-1", "the reply", event)
            .with_identity("4001", "61")
            .with_conversation_key(ckey.to_bytes(), "9001")
            .with_reply_to_attachment_id("att-media")
    };

    let err = invalid(base(&orig_b64).with_reply_to_attachment_id("att-nope"));
    assert!(err.contains("pass one of att-media, att-post"), "{err}");

    let mut both = base(&orig_b64);
    both.reply_to_attachments = Some(vec![]);
    let err = invalid(both);
    assert!(err.contains("cannot both be set"), "{err}");

    let mut without_event = base("");
    without_event.reply_to_sequence_id = Some("seq-orig".into());
    without_event.reply_to_message_id = Some("msg-orig".into());
    let err = invalid(without_event);
    assert!(
        err.contains("reply_to_attachment_id needs reply_to_event"),
        "{err}"
    );
}

#[test]
fn forged_preview_attachment_id_is_marked_invalid() {
    let (core, ckey, signing_keys) = reply_test_setup();
    let orig_b64 = original_with_attachments_b64(&core, &ckey);
    let params = crate::EncryptReplyParams::new("conv-1", "the reply", orig_b64)
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001")
        .with_reply_to_attachment_id("att-media");
    let validate = |claimed: &str| {
        let (mut preview, _) = core.build_reply_preview(&params, &ckey, "9001").unwrap();
        preview.replying_to_attachment_id = Some(claimed.to_string());
        let content = crate::pipeline::build_message_content_with_preview(
            "the reply",
            preview,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let signing = core.get_signing_keypair_arc().unwrap();
        let payload =
            crate::pipeline::encrypt_and_sign(crate::pipeline::EncryptAndSignParams::new(
                &ckey,
                &signing.private,
                "reply-1",
                "4001",
                "conv-1",
                &content,
                "9001",
                "61",
            ))
            .unwrap();
        decrypt_reply(&core, &ckey, &payload, &signing_keys).reply_preview_validation
    };
    assert_eq!(validate("att-media"), Some(ReplyPreviewValidation::Valid));
    assert_eq!(validate("att-nope"), Some(ReplyPreviewValidation::Invalid));
}

#[test]
fn reply_to_events_classifies_original_latest_edit_and_ignores_extras() {
    let (core, ckey, signing_keys) = reply_test_setup();
    let orig_b64 = original_event_b64(&core, &ckey, "initial @alice text");
    let edit_early = edit_event_b64(&core, &ckey, "4002", &orig_b64, "second draft", "9");
    let edit_latest_payload = core
        .encrypt_edit(
            &crate::EncryptEditParams::new(&*orig_b64, "final @bob https://x.com")
                .with_identity("4002", "61")
                .with_conversation_key(ckey.to_bytes(), "9001"),
        )
        .unwrap();
    let edit_latest = wrap_signed_payload_with_seq(&edit_latest_payload, "4002", "conv-1", "10");
    // Reaction event (extra event) and an edit by a different sender (ignored).
    let react_payload = core
        .encrypt_add_reaction(
            &crate::EncryptReactionParams::new(&*orig_b64, "👍")
                .with_identity("4001", "61")
                .with_conversation_key(ckey.to_bytes(), "9001"),
        )
        .unwrap();
    let react_b64 = wrap_signed_payload_with_seq(&react_payload, "4001", "conv-1", "11");
    let other_sender_edit = edit_event_b64(&core, &ckey, "4001", &orig_b64, "spoofed", "99");

    // Pass events in scrambled order: latest edit, extra reaction, other-sender
    // edit, early edit, original. Numeric order puts "10" > "9".
    let params = crate::EncryptReplyParams::new("conv-1", "replying to @bob", "")
        .with_reply_to_events(vec![
            edit_latest.clone(),
            react_b64,
            other_sender_edit,
            edit_early,
            orig_b64.clone(),
        ])
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    let reply_payload = core.encrypt_reply(&params).unwrap();

    let msg = decrypt_reply(&core, &ckey, &reply_payload, &signing_keys);
    assert_eq!(
        msg.reply_preview_validation,
        Some(ReplyPreviewValidation::Valid)
    );
    match &msg.content {
        MessageContent::Text {
            entities,
            replying_to_preview: Some(preview),
            ..
        } => {
            // Auto-extracted mention on the reply's own text.
            let ents = entities.as_ref().expect("auto entities on reply");
            assert_eq!(ents.len(), 1);
            assert_eq!(ents[0].start_index, Some(12));
            assert_eq!(ents[0].end_index, Some(16));
            // Preview quotes the latest edit (seq 10) and its auto-extracted entities.
            assert_eq!(
                preview.message_text.as_deref(),
                Some("final @bob https://x.com")
            );
            assert_eq!(preview.entities.as_ref().map(Vec::len), Some(2));
        }
        other => panic!("expected Text with preview, got {:?}", other),
    }

    // Original-only reply_to_events works as well.
    let orig_only = crate::EncryptReplyParams::new("conv-1", "plain reply", "")
        .with_reply_to_events(vec![orig_b64])
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    let payload = core.encrypt_reply(&orig_only).unwrap();
    let msg = decrypt_reply(&core, &ckey, &payload, &signing_keys);
    assert_eq!(
        msg.reply_preview_validation,
        Some(ReplyPreviewValidation::Valid)
    );
    if let MessageContent::Text {
        replying_to_preview: Some(preview),
        ..
    } = &msg.content
    {
        assert_eq!(preview.message_text.as_deref(), Some("initial @alice text"));
        assert_eq!(preview.entities.as_ref().map(Vec::len), Some(1));
    } else {
        panic!("expected Text with preview");
    }
}

#[test]
fn reply_to_events_disambiguates_multiple_messages_via_edits_or_errors() {
    let (core, ckey, signing_keys) = reply_test_setup();
    let msg_a = original_event_b64(&core, &ckey, "message A");
    let payload_b = core
        .encrypt_message(
            &crate::EncryptMessageParams::new("conv-1", "message B")
                .with_identity("4002", "61")
                .with_conversation_key(ckey.to_bytes(), "9001"),
        )
        .unwrap();
    let msg_b = wrap_signed_payload_with_seq(&payload_b, "4002", "conv-1", "seq-b");
    let edit_b = edit_event_b64(
        &core,
        &ckey,
        "4002",
        &msg_b,
        "message B edited",
        "seq-b-edit",
    );

    // Two originals + an edit targeting B -> resolves B + edit_b cleanly.
    let resolved = crate::EncryptReplyParams::new("conv-1", "reply", "")
        .with_reply_to_events(vec![msg_a.clone(), msg_b.clone(), edit_b.clone()])
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    let payload = core.encrypt_reply(&resolved).unwrap();
    let msg = decrypt_reply(&core, &ckey, &payload, &signing_keys);
    assert_eq!(
        msg.reply_preview_validation,
        Some(ReplyPreviewValidation::Valid)
    );
    if let MessageContent::Text {
        replying_to_preview: Some(preview),
        ..
    } = &msg.content
    {
        assert_eq!(preview.message_text.as_deref(), Some("message B edited"));
        assert_eq!(
            preview.replying_to_message_sequence_id.as_deref(),
            Some("seq-b")
        );
    } else {
        panic!("expected Text with preview");
    }

    // Two originals with no edits -> ambiguous -> InvalidInput.
    let ambiguous = crate::EncryptReplyParams::new("conv-1", "reply", "")
        .with_reply_to_events(vec![msg_a.clone(), msg_b.clone()])
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    let err = core.encrypt_reply(&ambiguous).unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err}");
    assert!(err.to_string().contains("ambiguous"), "got: {err}");

    // Edit only (no original) -> InvalidInput.
    let edit_only = crate::EncryptReplyParams::new("conv-1", "reply", "")
        .with_reply_to_events(vec![edit_b.clone()])
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    let err = core.encrypt_reply(&edit_only).unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err}");
    assert!(err.to_string().contains("no original"), "got: {err}");

    // Explicit reply_to_edit_event targeting a different message -> InvalidInput.
    let mismatched_edit = crate::EncryptReplyParams::new("conv-1", "reply", &*msg_a)
        .with_reply_to_edit_event(&*edit_b)
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    let err = core.encrypt_reply(&mismatched_edit).unwrap_err();
    assert!(matches!(err, SdkError::InvalidInput(_)), "got: {err}");
    assert!(err.to_string().contains("targets"), "got: {err}");

    // Explicit reply_to_event overrides what reply_to_events would pick.
    let override_orig = crate::EncryptReplyParams::new("conv-1", "reply", &*msg_a)
        .with_reply_to_events(vec![msg_a, msg_b, edit_b])
        .with_identity("4001", "61")
        .with_conversation_key(ckey.to_bytes(), "9001");
    let payload = core.encrypt_reply(&override_orig).unwrap();
    let msg = decrypt_reply(&core, &ckey, &payload, &signing_keys);
    assert_eq!(
        msg.reply_preview_validation,
        Some(ReplyPreviewValidation::Valid)
    );
    if let MessageContent::Text {
        replying_to_preview: Some(preview),
        ..
    } = &msg.content
    {
        assert_eq!(preview.message_text.as_deref(), Some("message A"));
    } else {
        panic!("expected Text with preview");
    }
}

#[test]
fn reply_to_events_uses_embedded_key_change_after_cache() {
    let (core, new_ckey, signing_keys) = reply_test_setup();
    let old_ckey = KeyFactory::generate_conversation_key().unwrap();
    let orig_payload = core
        .encrypt_message(
            &crate::EncryptMessageParams::new("conv-1", "from old key")
                .with_identity("4002", "61")
                .with_conversation_key(old_ckey.to_bytes(), "8000"),
        )
        .unwrap();
    let orig_b64 = wrap_signed_payload_with_seq(&orig_payload, "4002", "conv-1", "seq-old");

    // Build a key-change event carrying old_ckey encrypted to core's own identity key.
    let pub_keys = core.get_public_keys().unwrap();
    let identity_pub = KeyFactory::reconstruct_public_key(
        &crate::protocol::serialization::base64_decode(&pub_keys.identity).unwrap(),
        crate::crypto::keys::KeypairPurpose::Identity,
    )
    .unwrap();
    let encrypted_ckey =
        crate::keys::conversation_keys::encrypt_conversation_key(&old_ckey, &identity_pub).unwrap();
    let ckce_event = crate::thrift::event::MessageEvent {
        message_id: Some("kce-1".into()),
        sequence_id: Some("seq-kce".into()),
        conversation_id: Some("conv-1".into()),
        sender_id: Some("4001".into()),
        detail: Some(
            crate::thrift::event::MessageEventDetail::ConversationKeyChangeEvent(
                crate::thrift::event::ConversationKeyChangeEvent {
                    conversation_key_version: Some("8000".into()),
                    conversation_participant_keys: Some(vec![
                        crate::thrift::event::ConversationParticipantKey::new(
                            Some("4001".into()),
                            Some(crate::protocol::serialization::base64_encode(
                                &encrypted_ckey,
                            )),
                            None::<String>,
                        ),
                    ]),
                    ..Default::default()
                },
            ),
        ),
        ..Default::default()
    };
    let ckce_b64 = crate::protocol::serialization::base64_encode(
        &crate::pipeline::serialize_thrift(&ckce_event).unwrap(),
    );

    let params = crate::EncryptReplyParams::new("conv-1", "reply under new key", "")
        .with_reply_to_events(vec![ckce_b64, orig_b64])
        .with_identity("4001", "61")
        .with_conversation_key(new_ckey.to_bytes(), "9001");
    let reply_payload = core.encrypt_reply(&params).unwrap();

    // Verify with both keys in the receiver's map.
    let reply_b64 = wrap_signed_payload_with_seq(&reply_payload, "4001", "conv-1", "seq-reply");
    let conv_keys: HashMap<String, XChatConversationKey> = [
        ("8000".to_string(), old_ckey),
        ("9001".to_string(), new_ckey),
    ]
    .into_iter()
    .collect();
    let Event::Message(msg) = core
        .decrypt_event_with(&reply_b64, &conv_keys, &signing_keys)
        .unwrap()
    else {
        panic!("expected Message");
    };
    assert_eq!(
        msg.reply_preview_validation,
        Some(ReplyPreviewValidation::Valid)
    );
    if let MessageContent::Text {
        replying_to_preview: Some(preview),
        ..
    } = &msg.content
    {
        assert_eq!(preview.message_text.as_deref(), Some("from old key"));
    } else {
        panic!("expected Text with preview");
    }
}

#[test]
fn auto_entities_default_override_and_explicit_empty_across_encrypt_calls() {
    let (core, ckey, signing_keys) = reply_test_setup();
    let conv_keys: HashMap<String, XChatConversationKey> =
        [("9001".to_string(), ckey.clone())].into_iter().collect();

    let decrypt = |payload: &SendPayload, seq: &str| {
        let b64 = wrap_signed_payload_with_seq(payload, "4001", "conv-1", seq);
        match core
            .decrypt_event_with(&b64, &conv_keys, &signing_keys)
            .unwrap()
        {
            Event::Message(m) => m.content,
            other => panic!("expected Message, got {other:?}"),
        }
    };

    // 1. encrypt_message: unset -> auto-extracted; explicit empty -> none; explicit -> wins.
    let auto_msg = core
        .encrypt_message(
            &crate::EncryptMessageParams::new("conv-1", "hi @alice see https://x.com")
                .with_identity("4001", "61")
                .with_conversation_key(ckey.to_bytes(), "9001"),
        )
        .unwrap();
    if let MessageContent::Text { entities, .. } = decrypt(&auto_msg, "s1") {
        let ents = entities.expect("auto entities");
        assert_eq!(ents.len(), 2);
        assert_eq!((ents[0].start_index, ents[0].end_index), (Some(3), Some(9)));
        assert_eq!(
            (ents[1].start_index, ents[1].end_index),
            (Some(14), Some(27))
        );
    } else {
        panic!("expected Text");
    }

    let empty_msg = core
        .encrypt_message(
            &crate::EncryptMessageParams::new("conv-1", "hi @alice see https://x.com")
                .with_entities(vec![])
                .with_identity("4001", "61")
                .with_conversation_key(ckey.to_bytes(), "9001"),
        )
        .unwrap();
    if let MessageContent::Text { entities, .. } = decrypt(&empty_msg, "s2") {
        assert!(
            entities.is_none(),
            "explicit empty list must send no entities"
        );
    } else {
        panic!("expected Text");
    }

    let explicit_msg = core
        .encrypt_message(
            &crate::EncryptMessageParams::new("conv-1", "hi @alice see https://x.com")
                .with_entities(vec![crate::EntityDescriptor::new(3, 9, "mention")])
                .with_identity("4001", "61")
                .with_conversation_key(ckey.to_bytes(), "9001"),
        )
        .unwrap();
    if let MessageContent::Text { entities, .. } = decrypt(&explicit_msg, "s3") {
        assert_eq!(entities.as_ref().map(Vec::len), Some(1));
    } else {
        panic!("expected Text");
    }

    // 2. encrypt_forward: both forwarded_entities and comment entities auto-extract and allow [].
    let auto_fwd = core
        .encrypt_forward(
            &crate::EncryptForwardParams::new("conv-1", "check https://x.com")
                .with_text("cc @bob")
                .with_identity("4001", "61")
                .with_conversation_key(ckey.to_bytes(), "9001"),
        )
        .unwrap();
    if let MessageContent::Text {
        entities,
        forwarded_message: Some(fwd),
        ..
    } = decrypt(&auto_fwd, "s4")
    {
        assert_eq!(entities.as_ref().map(Vec::len), Some(1));
        assert_eq!(fwd.entities.as_ref().map(Vec::len), Some(1));
    } else {
        panic!("expected forwarded Text");
    }

    let empty_fwd = core
        .encrypt_forward(
            &crate::EncryptForwardParams::new("conv-1", "check https://x.com")
                .with_forwarded_entities(vec![])
                .with_text("cc @bob")
                .with_entities(vec![])
                .with_identity("4001", "61")
                .with_conversation_key(ckey.to_bytes(), "9001"),
        )
        .unwrap();
    if let MessageContent::Text {
        entities,
        forwarded_message: Some(fwd),
        ..
    } = decrypt(&empty_fwd, "s5")
    {
        assert!(entities.is_none());
        assert!(fwd.entities.is_none());
    } else {
        panic!("expected forwarded Text");
    }

    // 3. encrypt_edit: unset auto-extracts from updated_text; [] clears entities.
    let target_b64 = wrap_signed_payload_with_seq(&auto_msg, "4001", "conv-1", "s1");
    let auto_edit = core
        .encrypt_edit(
            &crate::EncryptEditParams::new(&*target_b64, "updated @bob #news")
                .with_identity("4001", "61")
                .with_conversation_key(ckey.to_bytes(), "9001"),
        )
        .unwrap();
    if let MessageContent::Edit { entities, .. } = decrypt(&auto_edit, "s6") {
        assert_eq!(entities.as_ref().map(Vec::len), Some(2));
    } else {
        panic!("expected Edit");
    }

    let empty_edit = core
        .encrypt_edit(
            &crate::EncryptEditParams::new(&*target_b64, "updated @bob #news")
                .with_entities(vec![])
                .with_identity("4001", "61")
                .with_conversation_key(ckey.to_bytes(), "9001"),
        )
        .unwrap();
    if let MessageContent::Edit { entities, .. } = decrypt(&empty_edit, "s7") {
        assert!(
            entities.is_none(),
            "explicit empty list on edit must clear entities"
        );
    } else {
        panic!("expected Edit");
    }
}
