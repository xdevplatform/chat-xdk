//! Two key changes of one conversation that carry different keys at one
//! key version, as two members rotating at once write them: each message
//! decrypts under the copy it was sealed with, each copy is verified over
//! its own key, and the version's key is the copy sequenced last.

use super::key_change_signers::{
    key_change, message_texts, sent_message, ENFORCED_SEQUENCE, GROUP,
};
use super::*;
use crate::core::test_support::{frame, keys, Party, SIGNING_KEY_VERSION};

const VERSION: &str = "3001";
/// A sequence id past the cut-over, after [`ENFORCED_SEQUENCE`].
const LATER_ENFORCED_SEQUENCE: &str = "2100000000000000005";
/// Sequence ids before the cut-over, where every decryptable key is kept.
const UNENFORCED_SEQUENCE: &str = "100";
const LATER_UNENFORCED_SEQUENCE: &str = "105";

const UNDER_FIRST: &str = "under the first copy";
const UNDER_LAST: &str = "under the last copy";

/// An admin and a member who each rotate the group's key to [`VERSION`],
/// a message under each one's key, and the bot that receives them all.
struct Race {
    admin: Party,
    member: Party,
    bot: Party,
    /// The admin's key change, sequenced first, and the key it carries.
    first: ThriftMessageEvent,
    first_key: XChatConversationKey,
    /// The member's key change, sequenced last, and the key it carries.
    last: ThriftMessageEvent,
    last_key: XChatConversationKey,
    /// The member's message under the first key.
    under_first: String,
    /// The admin's message under the last key.
    under_last: String,
}

impl Race {
    fn new(first_sequence: &str, last_sequence: &str) -> Self {
        let admin = Party::new("5001");
        let member = Party::new("5002");
        let bot = Party::new("5003");
        let members = [&admin, &member, &bot];
        let (first, first_key) = key_change(&admin, &members, GROUP, VERSION, first_sequence);
        let (last, last_key) = key_change(&member, &members, GROUP, VERSION, last_sequence);
        assert_ne!(first_key.to_bytes(), last_key.to_bytes());
        let under_first = sent_message(&member, GROUP, &first_key, VERSION, UNDER_FIRST);
        let under_last = sent_message(&admin, GROUP, &last_key, VERSION, UNDER_LAST);
        Self {
            admin,
            member,
            bot,
            first,
            first_key,
            last,
            last_key,
            under_first,
            under_last,
        }
    }

    fn enforced() -> Self {
        Self::new(ENFORCED_SEQUENCE, LATER_ENFORCED_SEQUENCE)
    }

    fn unenforced() -> Self {
        Self::new(UNENFORCED_SEQUENCE, LATER_UNENFORCED_SEQUENCE)
    }

    /// The race with a bot that has a session identity and its key cache on.
    fn with_caching_bot(self) -> Self {
        self.bot
            .core
            .set_identity(&SetIdentityParams::new(
                self.bot.user_id.as_str(),
                SIGNING_KEY_VERSION,
            ))
            .unwrap();
        self.bot.core.set_cache_keys(true);
        self
    }

    fn signing_keys(&self) -> Vec<SigningKeyEntry> {
        vec![self.admin.entry.clone(), self.member.entry.clone()]
    }

    /// What the bot decrypts of `events`.
    fn decrypt(&self, events: &[&str]) -> DecryptEventsResult {
        self.bot
            .core
            .decrypt_events_with(events, &self.signing_keys())
    }

    /// The text of `message` as the bot decrypts it on its own with the key
    /// map `conversation_keys`.
    fn read(
        &self,
        message: &str,
        conversation_keys: &HashMap<String, XChatConversationKey>,
    ) -> Result<String, SdkError> {
        match self
            .bot
            .core
            .decrypt_event_with(message, conversation_keys, &self.signing_keys())?
        {
            Event::Message(message) => Ok(message.text().unwrap_or_default().to_string()),
            other => panic!("expected a message, got {other:?}"),
        }
    }

    /// Whether the bot verifies `change` when it decrypts it on its own with
    /// the key map `conversation_keys`.
    fn verifies(
        &self,
        change: &ThriftMessageEvent,
        conversation_keys: &HashMap<String, XChatConversationKey>,
    ) -> bool {
        matches!(
            self.bot.core.decrypt_event_with(
                &frame(change),
                conversation_keys,
                &self.signing_keys()
            ),
            Ok(Event::KeyChange(KeyChangeEvent { verified: true, .. }))
        )
    }

    /// The key the bot's next message is sealed under when the call passes
    /// none, `None` when it has no key to send with.
    fn send_key(&self) -> Option<&XChatConversationKey> {
        let payload = self
            .bot
            .core
            .encrypt_message(&crate::EncryptMessageParams::new(GROUP, "hello"))
            .ok()?;
        assert_eq!(payload.conversation_key_version, VERSION);
        // A chat without a key cache opens the message with the key map
        // alone.
        let opens_under = |key: &XChatConversationKey| {
            ChatCore::new()
                .decrypt_event_with(
                    &payload.event_b64,
                    &keys(VERSION, key),
                    std::slice::from_ref(&self.bot.entry),
                )
                .is_ok()
        };
        [&self.first_key, &self.last_key]
            .into_iter()
            .find(|key| opens_under(key))
    }
}

/// `change` with a signature that does not verify.
fn forged(change: &ThriftMessageEvent) -> ThriftMessageEvent {
    let mut forged = change.clone();
    let signature = forged.message_event_signature.as_mut().unwrap();
    let mut raw = base64_decode(signature.signature.as_deref().unwrap()).unwrap();
    raw[5] ^= 0xff;
    signature.signature = Some(STANDARD_NO_PAD.encode(raw));
    forged
}

fn same(a: Option<&XChatConversationKey>, b: &XChatConversationKey) -> bool {
    a.is_some_and(|a| a.to_bytes() == b.to_bytes())
}

/// Both copies verify, so both messages decrypt whichever way the batch is
/// ordered, and the result holds one key for the version: the last copy's.
fn assert_both_copies_read(race: &Race) {
    let (first, last) = (frame(&race.first), frame(&race.last));
    let oldest_first = [
        first.as_str(),
        last.as_str(),
        race.under_first.as_str(),
        race.under_last.as_str(),
    ];
    let mut newest_first = oldest_first;
    newest_first.reverse();

    for events in [oldest_first, newest_first] {
        let result = race.decrypt(&events);
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        assert!(result.unverified_key_changes.is_empty());
        assert_eq!(result.events.len(), 4);
        let mut texts = message_texts(&result);
        texts.sort_unstable();
        assert_eq!(texts, [UNDER_FIRST, UNDER_LAST]);

        let conversation_keys = &result.conversation_keys;
        assert_eq!(conversation_keys.keys.len(), 1);
        assert!(same(conversation_keys.get(VERSION), &race.last_key));
        assert!(same(
            conversation_keys.get_for(GROUP, VERSION),
            &race.last_key
        ));
        assert_eq!(conversation_keys.latest_version.as_deref(), Some(VERSION));
        assert!(same(conversation_keys.latest_key(), &race.last_key));
    }
}

#[test]
fn both_copies_past_the_cut_over_decrypt_their_messages() {
    assert_both_copies_read(&Race::enforced());
}

#[test]
fn both_copies_before_the_cut_over_decrypt_their_messages() {
    assert_both_copies_read(&Race::unenforced());
}

#[test]
fn copy_that_does_not_verify_is_dropped_and_the_other_copy_kept() {
    // Whichever copy is forged, the other one's key is the version's.
    for forge_last in [false, true] {
        let race = Race::enforced();
        let (first, last) = if forge_last {
            (frame(&race.first), frame(&forged(&race.last)))
        } else {
            (frame(&forged(&race.first)), frame(&race.last))
        };
        let (forged_index, kept_key, kept_text, lost_index) = if forge_last {
            (1, &race.first_key, UNDER_FIRST, 3)
        } else {
            (0, &race.last_key, UNDER_LAST, 2)
        };
        let result = race.decrypt(&[&first, &last, &race.under_first, &race.under_last]);

        assert_eq!(result.unverified_key_changes.len(), 1);
        let unverified = &result.unverified_key_changes[&forged_index];
        assert_eq!(
            unverified.reason,
            UnverifiedKeyChangeReason::InvalidSignature
        );
        assert!(unverified.key_dropped);

        assert!(same(result.conversation_keys.get(VERSION), kept_key));
        assert_eq!(
            result.conversation_keys.latest_version.as_deref(),
            Some(VERSION)
        );
        assert_eq!(message_texts(&result), [kept_text]);
        // The forged key change is rejected, and the message under its key
        // has no key left to open it.
        let mut failed: Vec<usize> = result.errors.keys().copied().collect();
        failed.sort_unstable();
        assert_eq!(failed, [forged_index, lost_index]);
    }
}

#[test]
fn copies_that_all_fail_to_verify_leave_the_version_without_a_key() {
    let race = Race::enforced();
    let (first, last) = (frame(&forged(&race.first)), frame(&forged(&race.last)));
    let result = race.decrypt(&[&first, &last, &race.under_first, &race.under_last]);

    assert!(result.conversation_keys.keys.is_empty());
    assert_eq!(result.conversation_keys.latest_version, None);
    assert!(result.events.is_empty());
    for index in [0, 1] {
        assert!(result.unverified_key_changes[&index].key_dropped);
    }
    for index in [2, 3] {
        assert!(
            result.errors[&index].contains("event 0 of the batch, did not verify"),
            "{}",
            result.errors[&index]
        );
    }
}

#[test]
fn copy_of_a_kept_key_that_does_not_verify_does_not_drop_the_key() {
    // The same key change delivered twice, the second with a signature that
    // does not verify: its key is the one the first copy keeps.
    let race = Race::enforced();
    let mut replay = forged(&race.first);
    replay.sequence_id = Some(LATER_ENFORCED_SEQUENCE.to_string());
    let (first, replay) = (frame(&race.first), frame(&replay));
    let result = race.decrypt(&[&first, &replay, &race.under_first]);

    let unverified = &result.unverified_key_changes[&1];
    assert_eq!(
        unverified.reason,
        UnverifiedKeyChangeReason::InvalidSignature
    );
    assert!(!unverified.key_dropped);
    assert!(same(result.conversation_keys.get(VERSION), &race.first_key));
    assert_eq!(message_texts(&result), [UNDER_FIRST]);
}

#[test]
fn unverified_copy_before_the_cut_over_keeps_its_key_but_is_not_the_versions_key() {
    // The last copy does not verify. Before the cut-over it keeps its key,
    // which still decrypts, but the version's key, the one callers encrypt
    // with, is the copy that verified.
    let race = Race::unenforced();
    let (first, last) = (frame(&race.first), frame(&forged(&race.last)));
    let result = race.decrypt(&[&first, &last, &race.under_first, &race.under_last]);

    assert_eq!(result.unverified_key_changes.len(), 1);
    let unverified = &result.unverified_key_changes[&1];
    assert_eq!(
        unverified.reason,
        UnverifiedKeyChangeReason::InvalidSignature
    );
    assert!(!unverified.key_dropped);

    assert_eq!(
        result.conversation_keys.latest_version.as_deref(),
        Some(VERSION)
    );
    assert!(same(result.conversation_keys.latest_key(), &race.first_key));
    assert_eq!(message_texts(&result), [UNDER_FIRST, UNDER_LAST]);
    // Only the forged key change itself is rejected.
    assert_eq!(result.errors.keys().copied().collect::<Vec<_>>(), [1]);
}

#[test]
fn versions_key_is_the_copy_sequenced_last_whichever_way_the_batch_is_ordered() {
    let race = Race::enforced();
    let (first, last) = (frame(&race.first), frame(&race.last));
    for events in [[first.as_str(), last.as_str()], [&last, &first]] {
        let extracted = race.bot.core.extract_conversation_keys(&events);
        assert_eq!(extracted.keys.len(), 1);
        assert!(same(extracted.get(VERSION), &race.last_key));
        assert!(same(extracted.get_for(GROUP, VERSION), &race.last_key));
        assert_eq!(extracted.latest_version.as_deref(), Some(VERSION));

        let decrypted = race.decrypt(&events).conversation_keys;
        assert_eq!(decrypted.keys.len(), 1);
        assert!(same(decrypted.latest_key(), &race.last_key));
    }
}

#[test]
fn sends_use_the_copy_sequenced_last_however_the_copies_arrive() {
    let batches = |race: &Race| {
        let (first, last) = (frame(&race.first), frame(&race.last));
        [
            vec![vec![first.clone(), last.clone()]],
            vec![vec![last.clone(), first.clone()]],
            // One page per copy, oldest first and newest first.
            vec![vec![first.clone()], vec![last.clone()]],
            vec![vec![last], vec![first]],
        ]
    };
    for index in 0..4 {
        let race = Race::enforced().with_caching_bot();
        assert!(race.send_key().is_none());
        for batch in &batches(&race)[index] {
            let events: Vec<&str> = batch.iter().map(String::as_str).collect();
            assert!(race.decrypt(&events).errors.is_empty());
        }
        assert!(same(race.send_key(), &race.last_key), "arrival {index}");
    }
}

#[test]
fn single_events_fall_back_to_the_cached_copies() {
    let race = Race::enforced().with_caching_bot();
    let none = HashMap::new();

    // Each key change verifies on its own and is cached.
    assert!(race.verifies(&race.first, &none));
    assert!(race.verifies(&race.last, &none));

    // With no key map, and with the one-key-per-version map a batch
    // returns, a message under either copy decrypts.
    let versions_key = keys(VERSION, &race.last_key);
    for conversation_keys in [&none, &versions_key] {
        assert_eq!(
            race.read(&race.under_first, conversation_keys).unwrap(),
            UNDER_FIRST
        );
        assert_eq!(
            race.read(&race.under_last, conversation_keys).unwrap(),
            UNDER_LAST
        );
    }
}

#[test]
fn single_events_fall_back_to_the_copies_an_earlier_batch_cached() {
    let race = Race::enforced().with_caching_bot();
    let (first, last) = (frame(&race.first), frame(&race.last));
    let conversation_keys = race.decrypt(&[&last, &first]).conversation_keys.keys;

    assert_eq!(
        race.read(&race.under_first, &conversation_keys).unwrap(),
        UNDER_FIRST
    );
    assert_eq!(
        race.read(&race.under_last, &conversation_keys).unwrap(),
        UNDER_LAST
    );
}

#[test]
fn single_event_without_the_cache_decrypts_under_its_key_map_alone() {
    let race = Race::enforced();
    let (first, last) = (frame(&race.first), frame(&race.last));
    let conversation_keys = race.decrypt(&[&first, &last]).conversation_keys.keys;

    assert_eq!(
        race.read(&race.under_last, &conversation_keys).unwrap(),
        UNDER_LAST
    );
    assert!(race.read(&race.under_first, &conversation_keys).is_err());
    assert_eq!(
        race.read(&race.under_first, &keys(VERSION, &race.first_key))
            .unwrap(),
        UNDER_FIRST
    );
}

#[test]
fn key_change_verifies_over_its_own_key_when_the_key_map_holds_the_other_copys() {
    let race = Race::enforced();
    assert!(race.verifies(&race.first, &keys(VERSION, &race.last_key)));
    assert!(race.verifies(&race.last, &keys(VERSION, &race.first_key)));
    // A forged one verifies over neither.
    assert!(!race.verifies(&forged(&race.first), &keys(VERSION, &race.last_key)));
}

#[test]
fn group_title_under_either_copy_decrypts() {
    let race = Race::enforced();
    let title_change = |author: &Party, key: &XChatConversationKey, title: &str| {
        let prepared = author
            .core
            .prepare_group_title_change(
                &crate::GroupTitleChangeParams::new(GROUP, title)
                    .with_identity(author.user_id.as_str(), SIGNING_KEY_VERSION)
                    .with_conversation_key(key.to_bytes(), VERSION),
            )
            .unwrap();
        let action = &prepared.action_signatures[0];
        let mut raw = TBinaryInputProtocol::new(
            Cursor::new(base64_decode(&action.encoded_message_event_detail).unwrap()),
            true,
        );
        let mut protocol = BoundedProtocol::new(&mut raw);
        let signed = &action.message_event_signature;
        frame(&ThriftMessageEvent {
            sequence_id: Some("2100000000000000009".to_string()),
            message_id: Some(action.message_id.clone()),
            sender_id: Some(author.user_id.clone()),
            conversation_id: Some(GROUP.to_string()),
            detail: Some(ThriftDetail::read_from_in_protocol(&mut protocol).unwrap()),
            message_event_signature: Some(crate::thrift::event::MessageEventSignature {
                signature: Some(signed.signature.clone()),
                public_key_version: Some(signed.public_key_version.clone()),
                signature_version: Some(signed.signature_version.clone()),
                ..Default::default()
            }),
            ..Default::default()
        })
    };
    let under_first = title_change(&race.member, &race.first_key, "Under the first copy");
    let under_last = title_change(&race.admin, &race.last_key, "Under the last copy");
    let (first, last) = (frame(&race.first), frame(&race.last));
    let result = race.decrypt(&[&first, &last, &under_first, &under_last]);

    assert!(result.errors.is_empty(), "{:?}", result.errors);
    let titles: Vec<&GroupText> = result
        .events
        .iter()
        .filter_map(|decrypted| match &decrypted.event {
            Event::GroupChange(GroupChangeEvent {
                change: GroupChange::TitleChanged { new_title },
                ..
            }) => Some(new_title),
            _ => None,
        })
        .collect();
    assert_eq!(
        titles,
        [&text("Under the first copy"), &text("Under the last copy")]
    );
}
