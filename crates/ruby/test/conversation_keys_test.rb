# frozen_string_literal: true

require "base64"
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
        conversation_id: conversation_id,
        encoded_event: ev
      ),
      prepared.conversation_key_version
    ]
  end

  def test_cold_cache_hook_rest_id_and_decrypt_auto_fetch
    alice = make_party("100")
    bob = make_party("200")
    rec, ver = make_key_record(bob, [alice, bob], "100:200")

    alice_calls = []
    alice[:chat].set_resolve_public_keys { |_ids| pk_map(bob) }
    alice[:chat].set_resolve_conversation_keys do |conv_id, versions|
      alice_calls << [conv_id, versions]
      [rec]
    end

    sent1 = alice[:chat].encrypt_message(
      ChatXdk::EncryptMessageParams.new(conversation_id: "100:200", text: "hello from ruby")
    )
    assert_equal ver, sent1.conversation_key_version
    assert_equal [["100-200", []]], alice_calls

    sent2 = alice[:chat].encrypt_message(
      ChatXdk::EncryptMessageParams.new(conversation_id: "100:200", text: "cached")
    )
    assert_equal ver, sent2.conversation_key_version
    assert_equal 1, alice_calls.length

    bob_calls = []
    bob[:chat].set_resolve_public_keys { |_ids| pk_map(alice, bob) }
    bob[:chat].set_resolve_conversation_keys do |conv_id, versions|
      bob_calls << [conv_id, versions]
      [rec]
    end
    dec = bob[:chat].decrypt_events(ChatXdk::DecryptEventsParams.new(events: [sent1.event_b64]))
    assert_empty dec.errors
    assert_equal 1, dec.events.length
    assert_equal "100:200", dec.events.first.event["conversation_id"]
    assert_equal "hello from ruby", dec.events.first.event.dig("content", "text")
    assert_equal [["100-200", [ver]]], bob_calls
  ensure
    alice[:chat]&.close if alice
    bob[:chat]&.close if bob
  end

  def test_rejects_tampered_conversation_key_event
    alice = make_party("100")
    bob = make_party("200")
    bob[:chat].set_cache_keys(true)
    bob[:chat].add_public_keys(pk_map(alice))

    rec, ver = make_key_record(alice, [alice, bob], "100:200")
    raw = Base64.strict_decode64(rec.encoded_event).bytes
    raw[-1] ^= 0xff
    tampered = ChatXdk::ConversationKeyRecord.new(
      key_version: ver,
      conversation_id: "100:200",
      encoded_event: Base64.strict_encode64(raw.pack("C*"))
    )

    assert_raises(ChatXdk::Error) { bob[:chat].add_conversation_keys([tampered]) }
    assert_raises(ChatXdk::Error) do
      bob[:chat].encrypt_message(
        ChatXdk::EncryptMessageParams.new(conversation_id: "100:200", text: "must not use tampered")
      )
    end
  ensure
    alice[:chat]&.close if alice
    bob[:chat]&.close if bob
  end

  def test_recover_send_out_of_date_and_downgrade_rejection
    alice = make_party("100")
    bob = make_party("200")
    alice[:chat].set_cache_keys(true)
    alice[:chat].add_public_keys(pk_map(alice, bob))

    rec1, _ver1 = make_key_record(alice, [alice, bob], "100:200")
    sleep(0.005)
    rec2, ver2 = make_key_record(bob, [alice, bob], "100:200")
    alice[:chat].add_conversation_keys([rec1])

    latest = rec1
    recovery_calls = []
    alice[:chat].set_resolve_conversation_keys do |cid, vers|
      recovery_calls << [cid, vers]
      [latest]
    end

    assert_raises(ChatXdk::Error) do
      alice[:chat].recover_send(
        ChatXdk::RecoverSendParams.new(
          conversation_id: "100:200",
          problem: ChatXdk::SendProblem::CONVERSATION_KEY_OUT_OF_DATE
        )
      )
    end

    recovery_calls.clear
    latest = rec2
    recovery = alice[:chat].recover_send(
      ChatXdk::RecoverSendParams.new(
        conversation_id: "100:200",
        problem: ChatXdk::SendProblem::CONVERSATION_KEY_OUT_OF_DATE
      )
    )
    assert_equal ChatXdk::SendRecoveryAction::REENCRYPT, recovery.action
    assert_equal ver2, recovery.conversation_key_version
    assert_nil recovery.key_change
    assert_equal [["100-200", []]], recovery_calls

    resent = alice[:chat].encrypt_message(
      ChatXdk::EncryptMessageParams.new(conversation_id: "100:200", text: "reencrypted")
    )
    assert_equal ver2, resent.conversation_key_version
  ensure
    alice[:chat]&.close if alice
    bob[:chat]&.close if bob
  end

  def test_recover_send_recipient_key_changed
    alice = make_party("100")
    bob_v1 = make_party("200", "1")
    bob_v2 = make_party("200", "2")
    alice[:chat].set_cache_keys(true)
    alice[:chat].add_public_keys(pk_map(alice, bob_v1))

    rec1, _ver1 = make_key_record(alice, [alice, bob_v1], "100:200")
    alice[:chat].add_conversation_keys([rec1])

    pk_calls = 0
    alice[:chat].set_resolve_public_keys do |_ids|
      pk_calls += 1
      pk_map(alice, bob_v2)
    end

    recovery = alice[:chat].recover_send(
      ChatXdk::RecoverSendParams.new(
        conversation_id: "100:200",
        problem: ChatXdk::SendProblem::RECIPIENT_KEY_CHANGED,
        member_ids: ["100", "200"]
      )
    )
    assert_equal ChatXdk::SendRecoveryAction::ROTATE_KEY, recovery.action
    refute_nil recovery.key_change
    assert_equal 1, pk_calls

    after_rotation = alice[:chat].encrypt_message(
      ChatXdk::EncryptMessageParams.new(conversation_id: "100:200", text: "after rotation")
    )
    assert_equal recovery.conversation_key_version, after_rotation.conversation_key_version

    bob_v2[:chat].set_cache_keys(true)
    bob_v2[:chat].add_public_keys(pk_map(alice))
    change_ev = TestHelpers.delivered_action(
      recovery.key_change.action_signatures.first,
      alice[:user_id],
      "100:200",
      ENFORCED_SEQUENCE
    )
    dec = bob_v2[:chat].decrypt_events(
      ChatXdk::DecryptEventsParams.new(events: [change_ev, after_rotation.event_b64])
    )
    assert_equal 2, dec.events.length
    assert_equal "after rotation", dec.events[1].event.dig("content", "text")

    app_owner = make_party("9200", "1")
    app_entry = ChatXdk::ConnectedApp.new(
      client_app_id: "app-recover",
      owner_id: app_owner[:user_id],
      public_key_version: app_owner[:record].public_key_version,
      public_key: app_owner[:record].public_key,
      signing_public_key: app_owner[:record].signing_public_key,
      identity_public_key_signature: app_owner[:record].identity_public_key_signature
    )
    bob_with_app = ChatXdk::PublicKeyRecord.new(
      public_key_version: bob_v2[:record].public_key_version,
      public_key: bob_v2[:record].public_key,
      signing_public_key: bob_v2[:record].signing_public_key,
      identity_public_key_signature: bob_v2[:record].identity_public_key_signature,
      connected_apps: [app_entry]
    )
    alice[:chat].set_resolve_public_keys do |_ids|
      { alice[:user_id] => [alice[:record]], bob_v2[:user_id] => [bob_with_app] }
    end
    app_recovery = alice[:chat].recover_send(
      ChatXdk::RecoverSendParams.new(
        conversation_id: "100:200",
        problem: ChatXdk::SendProblem::CONNECTED_APP_KEYS_CHANGED
      )
    )
    assert_equal ChatXdk::SendRecoveryAction::ROTATE_KEY, app_recovery.action
    refute_nil app_recovery.key_change
    assert_equal 1, app_recovery.key_change.connected_app_conversation_keys.length
    assert_equal app_owner[:user_id], app_recovery.key_change.connected_app_conversation_keys.first.user_id
    unwrapped = app_owner[:chat].decrypt_conversation_key(
      app_recovery.key_change.connected_app_conversation_keys.first.encrypted_conversation_key
    )
    assert_equal app_recovery.key_change.conversation_key, unwrapped
  ensure
    app_owner[:chat]&.close if app_owner
    alice[:chat]&.close if alice
    bob_v1[:chat]&.close if bob_v1
    bob_v2[:chat]&.close if bob_v2
  end

  def test_group_conversation_id_unchanged_in_hook
    alice = make_party("100")
    bob = make_party("200")
    group_rec, ver = make_key_record(bob, [alice, bob], "g900")
    alice[:chat].add_public_keys(pk_map(bob))

    calls = []
    alice[:chat].set_resolve_conversation_keys do |conv_id, versions|
      calls << [conv_id, versions]
      [group_rec]
    end

    reply = alice[:chat].encrypt_reply(
      ChatXdk::EncryptReplyParams.new(
        conversation_id: "g900",
        text: "group reply",
        reply_to_sequence_id: "seq-1"
      )
    )
    assert_equal ver, reply.conversation_key_version
    assert_equal [["g900", []]], calls

    calls.clear
    alice[:chat].set_cache_keys(false)
    alice[:chat].set_cache_keys(true)
    title = alice[:chat].prepare_group_title_change(
      ChatXdk::GroupTitleChangeParams.new(conversation_id: "g900", new_title: "New Group Title")
    )
    refute_empty title.encrypted_value
    assert_equal [["g900", []]], calls

    bob_calls = []
    bob[:chat].add_public_keys(pk_map(alice, bob))
    bob[:chat].set_resolve_conversation_keys do |conv_id, versions|
      bob_calls << [conv_id, versions]
      [group_rec]
    end
    dec = bob[:chat].decrypt_events(ChatXdk::DecryptEventsParams.new(events: [reply.event_b64]))
    assert_empty dec.errors
    assert_equal 1, dec.events.length
    assert_equal "g900", dec.events.first.event["conversation_id"]
    assert_equal [["g900", [ver]]], bob_calls
  ensure
    alice[:chat]&.close if alice
    bob[:chat]&.close if bob
  end

  def test_sender_override_target_event_and_multi_conversation_isolation
    alice = make_party("100")
    bob = make_party("200")
    dm_rec, dm_ver = make_key_record(bob, [alice, bob], "100:200")
    grp_rec, _grp_ver = make_key_record(bob, [alice, bob], "g900")

    # Bare recipient id + explicit sender_id override (without set_identity) passes "100-200".
    exported = alice[:chat].export_keys
    anon = ChatXdk::Chat.new
    anon.import_keys(ChatXdk::ImportKeysParams.new(keys: exported, signing_key_version: "1"))
    anon.add_public_keys(pk_map(alice, bob))
    anon_calls = []
    anon.set_resolve_conversation_keys do |conv_id, _versions|
      anon_calls << conv_id
      conv_id == "100-200" ? [dm_rec] : []
    end
    sent_override = anon.encrypt_message(
      ChatXdk::EncryptMessageParams.new(conversation_id: "200", text: "override", sender_id: "100")
    )
    assert_equal dm_ver, sent_override.conversation_key_version
    assert_equal ["100-200"], anon_calls

    # Cold-cache reaction and edit targeting target_event without conversation_id.
    alice[:chat].add_public_keys(pk_map(alice, bob))
    alice_calls = []
    alice[:chat].set_resolve_conversation_keys do |conv_id, _versions|
      alice_calls << conv_id
      if conv_id == "100-200"
        [dm_rec]
      elsif conv_id == "g900"
        [grp_rec]
      else
        []
      end
    end
    grp_msg = alice[:chat].encrypt_message(
      ChatXdk::EncryptMessageParams.new(conversation_id: "g900", text: "group")
    )
    seq_bytes = "2100000000000000001".b
    delivered_target = Base64.strict_encode64(
      [11, 1, seq_bytes.bytesize].pack("CnN") + seq_bytes + Base64.decode64(sent_override.event_b64)
    )

    alice_calls.clear
    alice[:chat].set_cache_keys(false)
    alice[:chat].set_cache_keys(true)
    react = alice[:chat].encrypt_add_reaction(
      ChatXdk::EncryptReactionParams.new(emoji: "👍", target_event: delivered_target)
    )
    assert_equal dm_ver, react.conversation_key_version
    assert_equal ["100-200"], alice_calls

    alice_calls.clear
    alice[:chat].set_cache_keys(false)
    alice[:chat].set_cache_keys(true)
    edit = alice[:chat].encrypt_edit(
      ChatXdk::EncryptEditParams.new(updated_text: "edited", target_event: delivered_target)
    )
    assert_equal dm_ver, edit.conversation_key_version
    assert_equal ["100-200"], alice_calls

    # Multi-conversation batch: tampered g900 record must not poison 100-200.
    bad_grp = ChatXdk::ConversationKeyRecord.new(
      key_version: grp_rec.key_version,
      conversation_id: grp_rec.conversation_id,
      encoded_event: "AAAA"
    )
    bob[:chat].add_public_keys(pk_map(alice, bob))
    bob[:chat].set_resolve_conversation_keys do |conv_id, _versions|
      if conv_id == "100-200"
        [dm_rec]
      elsif conv_id == "g900"
        [bad_grp]
      else
        []
      end
    end
    isolated = bob[:chat].decrypt_events(
      ChatXdk::DecryptEventsParams.new(events: [sent_override.event_b64, grp_msg.event_b64])
    )
    assert_equal 1, isolated.events.length
    assert_equal "100:200", isolated.events.first.event["conversation_id"]
    assert isolated.errors.key?("1")
  ensure
    anon&.close
    alice[:chat]&.close if alice
    bob[:chat]&.close if bob
  end
end
