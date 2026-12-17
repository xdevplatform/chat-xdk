# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift File.expand_path("../../../crates/ruby/lib", __dir__)

require "minitest/autorun"
require "chat_core"
require "multi_user"

class ChatCoreExampleTest < Minitest::Test
  def create_user(user_id)
    raw_chat = ChatXdk::Chat.new
    reg = raw_chat.generate_keypairs.public_key
    keys_b64 = ChatXdk.bytes_to_base64(raw_chat.export_keys)
    raw_chat.close

    record = {
      "public_key_version" => "1",
      "public_key" => reg.public_key,
      "signing_public_key" => reg.signing_public_key,
      "identity_public_key_signature" => reg.identity_public_key_signature
    }
    pk = ChatXdk::PublicKeyInput.new(
      user_id: user_id,
      identity_public_key: reg.public_key,
      public_key_version: "1"
    )
    { user_id: user_id, keys_b64: keys_b64, record: record, public_key: pk }
  end

  def delivered_event(event_b64, sequence_id)
    buf = +"".b
    write_str(buf, 1, sequence_id)
    buf << b64_decode(event_b64)
    ChatXdk.bytes_to_base64(buf)
  end

  def delivered_action(action, sender_id, conversation_id, sequence_id)
    sig = action.message_event_signature
    sig_buf = +"".b
    write_str(sig_buf, 1, sig.signature)
    write_str(sig_buf, 2, sig.public_key_version)
    write_str(sig_buf, 3, sig.signature_version)
    sig_buf << "\x00".b

    evt = +"".b
    write_str(evt, 1, sequence_id)
    write_str(evt, 2, action.message_id)
    write_str(evt, 3, sender_id)
    write_str(evt, 4, conversation_id)
    evt << [12, 7].pack("Cn") << b64_decode(action.encoded_message_event_detail)
    evt << [12, 9].pack("Cn") << sig_buf
    evt << "\x00".b
    ChatXdk.bytes_to_base64(evt)
  end

  def write_str(buf, field_id, val)
    data = val.encode(Encoding::UTF_8).b
    buf << [11, field_id, data.bytesize].pack("CnN") << data
  end

  def b64_decode(str)
    pad = (4 - (str.bytesize % 4)) % 4
    (pad == 0 ? str : "#{str}#{'=' * pad}").unpack1("m0").force_encoding(Encoding::BINARY)
  end

  def test_round_trip_batch_single_reply_and_archive_signatures
    alice = create_user("1001")
    bob = create_user("2002")
    directory = { "1001" => [alice[:record]], "2002" => [bob[:record]] }

    alice_core = ChatBot::ChatCore.new
    bob_core = ChatBot::ChatCore.new
    begin
      alice_core.load_keys(alice[:keys_b64], "1")
      alice_core.set_identity("1001")
      alice_core.fetch_public_keys_with(->(uid) { directory[uid] })

      bob_core.load_keys(bob[:keys_b64], "1")
      bob_core.set_identity("2002")
      bob_core.fetch_public_keys_with(->(uid) { directory[uid] })

      # 1:1 key change + message + batch decrypt with automatic key resolution.
      kc = alice_core.prepare_conversation_key_change(conversation_id: "2002")
      assert_equal "1001:2002", kc.conversation_id
      kc_event = delivered_action(kc.action_signatures.first, "1001", kc.conversation_id, "2100000000000000000")

      sent = alice_core.encrypt_message(kc.conversation_id, "hello bob")
      sent_delivered = delivered_event(sent.event_b64, "2100000000000000001")
      batch = bob_core.decrypt_events([kc_event, sent_delivered])
      assert_empty batch.errors
      msgs = batch.events.select { |e| e.event["type"] == "Message" }
      assert_equal ["hello bob"], msgs.map { |m| m.event.dig("content", "text") }

      # Bob replies using cached keys; Alice decrypts via single-event decrypt_event.
      reply = bob_core.encrypt_reply(kc.conversation_id, "hi alice", sent_delivered)
      alice_batch = alice_core.decrypt_events([reply.event_b64])
      assert_empty alice_batch.errors
      single = alice_core.decrypt_event(reply.event_b64)
      assert_equal "hi alice", single.dig("content", "text")
      assert_equal true, single["verified"]

      # Archive and unarchive signatures verify against the expected payload.
      arch = alice_core.prepare_conversation_archive(kc.conversation_id, true).action_signatures.first
      arch_payload = "ConversationMetadataChangeEvent.ArchiveConversation,#{arch.message_id},1001,#{kc.conversation_id},signature_version=10"
      assert alice_core.verify(
        arch.message_event_signature.signing_public_key,
        b64_decode(arch.message_event_signature.signature),
        arch_payload.b
      )

      unarch = alice_core.prepare_conversation_archive(kc.conversation_id, false).action_signatures.first
      unarch_payload = "ConversationMetadataChangeEvent.UnarchiveConversation,#{unarch.message_id},1001,#{kc.conversation_id},signature_version=10"
      assert alice_core.verify(
        unarch.message_event_signature.signing_public_key,
        b64_decode(unarch.message_event_signature.signature),
        unarch_payload.b
      )
    ensure
      alice_core.close
      bob_core.close
    end
  end

  def test_shared_public_keys_caches_dedups_drops_failures_and_expires
    now = 100.0
    calls = 0
    fail_next = false
    mutex = Mutex.new

    fetcher = lambda do |uid|
      mutex.synchronize { calls += 1 }
      raise "transient error" if fail_next

      [{ "public_key_version" => "1", "user_id" => uid }]
    end

    shared = ChatBot::SharedPublicKeys.new(fetcher, ttl_seconds: 60.0, clock: -> { now })

    # First call fetches; second within TTL reuses cache.
    r1 = shared.resolve(["1001"])
    r2 = shared.resolve(["1001"])
    assert_equal r1, r2
    assert_equal 1, calls

    # After TTL expires, fetches again.
    now += 61.0
    shared.resolve(["1001"])
    assert_equal 2, calls

    # Failed fetch is dropped so next call retries.
    fail_next = true
    assert_empty shared.resolve(["2002"])
    assert_equal 3, calls
    fail_next = false
    refute_empty shared.resolve(["2002"])
    assert_equal 4, calls
  end

  def test_user_chats_shares_one_chat_per_user_and_one_resolver
    alice = create_user("1001")
    bob = create_user("2002")
    fetch_count = 0
    directory = { "1001" => [alice[:record]], "2002" => [bob[:record]] }
    shared = ChatBot::SharedPublicKeys.new(lambda do |uid|
      fetch_count += 1
      directory[uid]
    end)

    chats = ChatBot::UserChats.new(shared.method(:resolve))
    begin
      c1 = chats.chat_for("1001", alice[:keys_b64], "1")
      c2 = chats.chat_for("1001", alice[:keys_b64], "1")
      assert_same c1, c2

      c_bob = chats.chat_for("2002", bob[:keys_b64], "1")
      kc = c1.prepare_conversation_key_change(conversation_id: "2002")
      assert_equal 2, fetch_count

      # Bob decrypts Alice's key change — Alice's key is already cached in SharedPublicKeys.
      kc_ev = delivered_action(kc.action_signatures.first, "1001", kc.conversation_id, "2100000000000000000")
      batch = c_bob.decrypt_events([kc_ev])
      assert_empty batch.errors
      assert_equal 2, fetch_count

      chats.close("1001")
      c3 = chats.chat_for("1001", alice[:keys_b64], "1")
      refute_same c1, c3
    ensure
      chats.close_all
    end
  end

  def test_sender_only_cold_cache_and_recovery_pass_rest_and_group_ids
    alice = create_user("100")
    bob = create_user("200")
    alice_core = ChatBot::ChatCore.new
    bob_core = ChatBot::ChatCore.new
    alice_core.load_keys(alice[:keys_b64], "1")
    alice_core.set_identity("100")
    bob_core.load_keys(bob[:keys_b64], "1")
    bob_core.set_identity("200")

    make_record = lambda do |signer_core, signer_id, members, conversation_id|
      prep = signer_core.prepare_conversation_key_change(
        conversation_id: conversation_id,
        public_keys: members.map { |m| m[:public_key] }
      )
      encoded = delivered_action(
        prep.action_signatures.first,
        signer_id,
        conversation_id,
        "2100000000000000000"
      )
      [
        prep.conversation_key_version,
        ChatXdk::ConversationKeyRecord.new(
          key_version: prep.conversation_key_version,
          conversation_id: conversation_id,
          encoded_event: encoded
        )
      ]
    end

    _dm1_ver, dm1 = make_record.call(bob_core, "200", [alice, bob], "100:200")
    sleep(0.01)
    dm2_ver, dm2 = make_record.call(bob_core, "200", [alice, bob], "100:200")
    _grp_ver, group1 = make_record.call(bob_core, "200", [alice, bob], "g900")

    directory = { "100" => [alice[:record]], "200" => [bob[:record]] }
    latest_dm = dm1
    asked = []
    alice_core.fetch_public_keys_with(->(uid) { directory[uid] || [] })
    alice_core.fetch_conversation_keys_with do |conv_id, versions|
      asked << [conv_id, versions]
      if conv_id == "100-200"
        [latest_dm]
      elsif conv_id == "g900"
        [group1]
      else
        []
      end
    end

    sent = alice_core.encrypt_message("100:200", "sender-only hello")
    assert_equal [["100-200", []]], asked

    bob_core.fetch_public_keys_with(->(uid) { directory[uid] || [] })
    bob_core.fetch_conversation_keys_with { |conv_id, _v| conv_id == "100-200" ? [dm1] : [] }
    bob_dec = bob_core.decrypt_events([delivered_event(sent.event_b64, "2100000000000000001")])
    assert_empty bob_dec.errors
    assert_equal 1, bob_dec.events.length
    assert_equal "100:200", bob_dec.events.first.event["conversation_id"]
    assert_equal "sender-only hello", bob_dec.events.first.event.dig("content", "text")

    asked.clear
    alice_core.set_cache_keys(false)
    alice_core.set_cache_keys(true)
    group_sent = alice_core.encrypt_message("g900", "group hello")
    refute_empty group_sent.event_b64
    assert_equal [["g900", []]], asked

    asked.clear
    latest_dm = dm2
    recovery = alice_core.recover_send("100:200", ChatXdk::SendProblem::CONVERSATION_KEY_OUT_OF_DATE)
    assert_equal ChatXdk::SendRecoveryAction::REENCRYPT, recovery.action
    assert_equal dm2_ver, recovery.conversation_key_version
    assert_equal [["100-200", []]], asked
  ensure
    alice_core&.close
    bob_core&.close
  end
end
