# frozen_string_literal: true

require_relative "test_helper"

class KeyChangeSignerTest < Minitest::Test
  include TestHelpers

  def test_missing_key_change_signer_drops_enforced_key_and_reports_diagnostics
    admin = Party.new("7001", set_identity: true)
    member = Party.new("7002", set_identity: true)
    bot = Party.new("7003", set_identity: true)
    begin
      kc = KeyChange.new(admin, [admin, member, bot], GROUP, sequence_id: ENFORCED_SEQUENCE)
      msg = TestHelpers.sent_message(member, GROUP, kc, "secret", sequence_id: "2100000000000000001")

      # Pass only member's key (missing admin's key who signed the key change).
      result = bot.chat.decrypt_events(
        ChatXdk::DecryptEventsParams.new(events: [kc.event_b64, msg], signing_keys: [member.signing_key])
      )
      assert_empty result.events
      assert_equal ["0"], result.unverified_key_changes.keys
      uv = result.unverified_key_changes["0"]
      assert_equal ChatXdk::UnverifiedKeyChangeReason::MISSING_SIGNING_KEY, uv.reason
      assert_equal true, uv.key_dropped
      assert_equal GROUP, uv.conversation_id
      assert_equal kc.version, uv.conversation_key_version
      assert_equal "7001", uv.sender_id
      assert_equal KEY_VERSION, uv.public_key_version
      assert_includes result.errors["1"], "did not verify"
      assert_nil result.conversation_keys.latest_version

      # Pre-cutover sequence keeps the key (messages decrypt) but does not set latest_version.
      old_kc = kc.at_sequence(UNENFORCED_SEQUENCE)
      result_old = bot.chat.decrypt_events(
        ChatXdk::DecryptEventsParams.new(events: [old_kc.event_b64, msg], signing_keys: [member.signing_key])
      )
      assert_equal false, result_old.unverified_key_changes["0"].key_dropped
      assert_nil result_old.conversation_keys.latest_version
      msgs = result_old.events.select { |e| e.event["type"] == "Message" }
      assert_equal 1, msgs.size
      assert_equal "secret", msgs.first.event.dig("content", "text")
    ensure
      admin.close
      member.close
      bot.close
    end
  end

  def test_rejected_signing_key_and_undecryptable_key_change_diagnostics
    admin = Party.new("7001", set_identity: true)
    member = Party.new("7002", set_identity: true)
    outsider = Party.new("7003", set_identity: true)
    begin
      kc = KeyChange.new(admin, [admin, member], GROUP)

      # Outsider is not a recipient of kc.
      out_res = outsider.chat.decrypt_events(
        ChatXdk::DecryptEventsParams.new(events: [kc.event_b64], signing_keys: [admin.signing_key])
      )
      assert_equal ["0"], out_res.undecryptable_key_changes.keys
      ud = out_res.undecryptable_key_changes["0"]
      assert_equal ChatXdk::UndecryptableKeyChangeReason::NOT_A_RECIPIENT, ud.reason
      assert_equal GROUP, ud.conversation_id
      assert_equal kc.version, ud.conversation_key_version
      assert_equal "7001", ud.sender_id

      # Member with a forged signing-key binding sees rejected_signing_keys.
      bad_key = ChatXdk::SigningKeyEntry.new(
        user_id: admin.user_id,
        public_key_version: KEY_VERSION,
        public_key: admin.signing_key.public_key,
        identity_public_key: admin.signing_key.identity_public_key,
        identity_public_key_signature: TestHelpers.b64_encode(("\x01" * 64).b)
      )
      rej_res = member.chat.decrypt_events(
        ChatXdk::DecryptEventsParams.new(events: [kc.event_b64], signing_keys: [bad_key])
      )
      assert_equal ["0"], rej_res.rejected_signing_keys.keys
      assert_equal "7001", rej_res.rejected_signing_keys["0"].user_id
      assert_equal KEY_VERSION, rej_res.rejected_signing_keys["0"].public_key_version
      assert_equal ChatXdk::UnverifiedKeyChangeReason::REJECTED_SIGNING_KEY, rej_res.unverified_key_changes["0"].reason
    ensure
      admin.close
      member.close
      outsider.close
    end
  end

  def test_multi_conversation_batch_separates_keys_and_latest_versions
    admin = Party.new("7001", set_identity: true)
    member = Party.new("7002", set_identity: true)
    begin
      kc_a = KeyChange.new(admin, [admin, member], GROUP)
      kc_b = KeyChange.new(admin, [admin, member], OTHER_GROUP)
      msg_a = TestHelpers.sent_message(admin, GROUP, kc_a, "in A", sequence_id: "1")
      msg_b = TestHelpers.sent_message(admin, OTHER_GROUP, kc_b, "in B", sequence_id: "2")

      result = member.chat.decrypt_events(
        ChatXdk::DecryptEventsParams.new(
          events: [kc_a.event_b64, kc_b.event_b64, msg_a, msg_b],
          signing_keys: [admin.signing_key]
        )
      )
      assert_empty result.errors
      assert_nil result.conversation_keys.latest_version
      assert_equal kc_a.version, result.conversation_keys.latest_versions[GROUP]
      assert_equal kc_b.version, result.conversation_keys.latest_versions[OTHER_GROUP]
      assert_equal kc_a.key, result.conversation_keys.keys_by_conversation[GROUP][kc_a.version]
      assert_equal kc_b.key, result.conversation_keys.keys_by_conversation[OTHER_GROUP][kc_b.version]
    ensure
      admin.close
      member.close
    end
  end
end
