# frozen_string_literal: true

require_relative "test_helper"

class ConversationKeysTest < Minitest::Test
  include TestHelpers

  def make_party(user_id, version = "1")
    chat = ChatXdk::Chat.new
    reg = chat.generate_keypairs.public_key
    chat.set_identity(ChatXdk::SetIdentityParams.new(user_id: user_id, signing_key_version: version))
    rec = ChatXdk::PublicKeyRecord.new(
      public_key_version: version,
      public_key: reg.public_key,
      signing_public_key: reg.signing_public_key,
      identity_public_key_signature: reg.identity_public_key_signature
    )
    pk = ChatXdk::PublicKeyInput.new(
      user_id: user_id,
      identity_public_key: reg.public_key,
      public_key_version: version
    )
    { chat: chat, user_id: user_id, version: version, record: rec, public_key: pk }
  end

  def pk_map(*parties)
    parties.each_with_object({}) { |p, h| h[p[:user_id]] = [p[:record]] }
  end

  def make_key_record(signer, members, conversation_id)
    prepared = signer[:chat].prepare_conversation_key_change(
      ChatXdk::ConversationKeyChangeParams.new(
        public_keys: members.map { |m| m[:public_key] },
        sender_id: signer[:user_id],
        signing_key_version: signer[:version],
        conversation_id: conversation_id
      )
    )
    ev = TestHelpers.delivered_action(
      prepared.action_signatures.first,
      signer[:user_id],
      conversation_id,
      ENFORCED_SEQUENCE
    )
    [
      ChatXdk::ConversationKeyRecord.new(
        key_version: prepared.conversation_key_version,
        conversation_id: conversation_id.tr(":", "-"),
        encoded_event: ev
      ),
      prepared.conversation_key_version
    ]
  end

  def test_happy_path_cold_cache_send_and_decrypt
    alice = make_party("100")
    bob = make_party("200")
    bob[:chat].set_cache_keys(true)
    rec, ver = make_key_record(bob, [alice, bob], "100:200")

    calls = []
    alice[:chat].set_resolve_public_keys { |_ids| pk_map(bob) }
    alice[:chat].set_resolve_conversation_keys do |conv_id, versions|
      calls << [conv_id, versions]
      { "data" => [rec], "meta" => { "result_count" => 1 } }
    end

    sent1 = alice[:chat].encrypt_message(
      ChatXdk::EncryptMessageParams.new(conversation_id: "100:200", text: "hello from ruby")
    )
    assert_equal ver, sent1.conversation_key_version
    assert_equal [["100-200", []]], calls

    sent2 = alice[:chat].encrypt_message(
      ChatXdk::EncryptMessageParams.new(conversation_id: "100-200", text: "cached")
    )
    assert_equal ver, sent2.conversation_key_version
    assert_equal 1, calls.length

    bob[:chat].add_public_keys(pk_map(alice))
    dec = bob[:chat].decrypt_events(ChatXdk::DecryptEventsParams.new(events: [sent1.event_b64]))
    assert_empty dec.errors
    assert_equal 1, dec.events.length
  ensure
    alice[:chat]&.close if alice
    bob[:chat]&.close if bob
  end

  def test_key_versions_chunking_and_200_with_errors
    alice = make_party("100")
    batches = []
    alice[:chat].set_resolve_conversation_keys do |conv_id, versions|
      assert_equal "100-200", conv_id
      batches << versions.length
      { "errors" => [{ "type" => "https://api.x.com/2/problems/resource-not-found" }] }
    end

    versions = (1001..1022).map(&:to_s)
    res = alice[:chat].refresh_conversation_keys("100:200", versions)
    assert_empty res.errors
    assert_nil res.conversation_keys.latest_version
    assert_equal [20, 2], batches

    assert_raises(ChatXdk::InvalidInputError) do
      alice[:chat].refresh_conversation_keys("100-200", ["0"])
    end

    empty = alice[:chat].add_conversation_keys(
      { "errors" => [{ "type" => "https://api.x.com/2/problems/resource-not-found" }] }
    )
    assert_empty empty.errors
    assert_nil empty.conversation_keys.latest_version
  ensure
    alice[:chat]&.close if alice
  end

  def test_tampered_or_mismatched_encoded_event_rejected
    alice = make_party("100")
    bob = make_party("200")
    alice[:chat].add_public_keys(pk_map(bob))
    rec, _ver = make_key_record(bob, [alice, bob], "100:200")

    raw = TestHelpers.b64_decode(rec.encoded_event).bytes
    raw[-5] ^= 0xFF
    tampered = ChatXdk::ConversationKeyRecord.new(
      key_version: rec.key_version,
      conversation_id: rec.conversation_id,
      encoded_event: TestHelpers.b64_encode(raw.pack("C*"))
    )
    wrong_ver = ChatXdk::ConversationKeyRecord.new(
      key_version: "999999",
      conversation_id: rec.conversation_id,
      encoded_event: rec.encoded_event
    )
    wrong_conv = ChatXdk::ConversationKeyRecord.new(
      key_version: rec.key_version,
      conversation_id: "100-300",
      encoded_event: rec.encoded_event
    )

    added = alice[:chat].add_conversation_keys([tampered, wrong_ver, wrong_conv])
    assert_equal 3, added.errors.length
    assert_nil added.conversation_keys.latest_version

    assert_raises(ChatXdk::InvalidStateError) do
      alice[:chat].encrypt_message(
        ChatXdk::EncryptMessageParams.new(conversation_id: "100-200", text: "blocked")
      )
    end
  ensure
    alice[:chat]&.close if alice
    bob[:chat]&.close if bob
  end

  def test_recover_send_both_problems_and_decrypt_missing_key_hook
    alice = make_party("100", "1")
    bob_v1 = make_party("200", "1")
    bob_v2 = make_party("200", "2")
    alice[:chat].add_public_keys(pk_map(bob_v1))

    rec1, _ver1 = make_key_record(bob_v1, [alice, bob_v1], "100:200")
    sleep(0.005)
    rec2, ver2 = make_key_record(bob_v1, [alice, bob_v1], "100:200")

    alice[:chat].add_conversation_keys([rec1])
    alice[:chat].set_resolve_conversation_keys { |_cid, _vers| { "data" => [rec2] } }

    recov1 = alice[:chat].recover_send(
      ChatXdk::RecoverSendParams.new(
        conversation_id: "100-200",
        problem: "https://api.x.com/2/problems/conversation-key-out-of-date"
      )
    )
    assert_equal ChatXdk::SendRecoveryAction::REENCRYPT, recov1.action
    assert_equal ver2, recov1.conversation_key_version

    retried = alice[:chat].encrypt_message(
      ChatXdk::EncryptMessageParams.new(conversation_id: "100-200", text: "retried")
    )
    assert_equal ver2, retried.conversation_key_version

    alice[:chat].set_resolve_public_keys { |_ids| pk_map(alice, bob_v2) }
    recov2 = alice[:chat].recover_send(
      ChatXdk::RecoverSendParams.new(
        conversation_id: "100-200",
        problem: "https://api.x.com/2/problems/recipient-key-changed",
        conversation_key_version: "9000000000002"
      )
    )
    assert_equal ChatXdk::SendRecoveryAction::ROTATE_KEY, recov2.action
    refute_nil recov2.key_change
    assert_equal "9000000000002", recov2.conversation_key_version
    assert_equal 32, recov2.key_change.conversation_key.bytesize

    after = alice[:chat].encrypt_message(
      ChatXdk::EncryptMessageParams.new(conversation_id: "100-200", text: "after rotate")
    )
    assert_equal "9000000000002", after.conversation_key_version

    bob_v2[:chat].add_public_keys(pk_map(alice))
    kc_event = TestHelpers.delivered_action(
      recov2.key_change.action_signatures.first,
      "100",
      "100:200",
      ENFORCED_SEQUENCE
    )
    bob_v2[:chat].set_resolve_conversation_keys do |cid, vers|
      if vers == ["9000000000002"]
        [
          ChatXdk::ConversationKeyRecord.new(
            key_version: "9000000000002",
            conversation_id: cid,
            encoded_event: kc_event
          )
        ]
      else
        []
      end
    end
    dec = bob_v2[:chat].decrypt_events(ChatXdk::DecryptEventsParams.new(events: [after.event_b64]))
    assert_empty dec.errors
    assert_equal 1, dec.events.length
  ensure
    alice[:chat]&.close if alice
    bob_v1[:chat]&.close if bob_v1
    bob_v2[:chat]&.close if bob_v2
  end
end
