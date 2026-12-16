# frozen_string_literal: true

require "digest"
require_relative "test_helper"

class ChatTest < Minitest::Test
  include TestHelpers

  def vectors
    TestHelpers.load_vectors
  end

  def v_bytes(field)
    TestHelpers.b64_decode(vectors.fetch(field))
  end

  def signing_keys_for(v, *user_ids)
    user_ids.uniq.map do |uid|
      ChatXdk::SigningKeyEntry.new(
        user_id: uid,
        public_key_version: v["event_signing_key_version"],
        public_key: v["signing_public_b64"],
        identity_public_key: v["identity_public_b64"],
        identity_public_key_signature: v["identity_public_key_signature_b64"]
      )
    end
  end

  def event_signing_keys(v = vectors)
    signing_keys_for(v, v["event_sender_id"])
  end

  def conversation_keys_map(v = vectors)
    { v["event_conversation_key_version"] => v_bytes("conversation_key_b64") }
  end

  def with_fixture_chat
    ChatXdk::Chat.open do |chat|
      chat.import_keys(
        ChatXdk::ImportKeysParams.new(
          keys: v_bytes("private_keys_concat_b64"),
          signing_key_version: vectors["event_signing_key_version"]
        )
      )
      chat.set_identity(
        ChatXdk::SetIdentityParams.new(
          user_id: vectors["event_sender_id"],
          signing_key_version: vectors["event_signing_key_version"]
        )
      )
      yield(chat)
    end
  end

  # Lifecycle & Juicebox config

  def test_lifecycle_close_and_juicebox_errors
    chat = ChatXdk::Chat.new
    refute chat.closed?
    refute chat.unlocked?
    refute chat.has_identity_key?

    # Without Juicebox config, Juicebox calls fail with InvalidStateError.
    %i[delete].each do |method|
      err = assert_raises(ChatXdk::InvalidStateError) { chat.public_send(method) }
      assert_equal :invalid_state, err.kind
      assert_includes err.message, "no Juicebox config"
    end
    err = assert_raises(ChatXdk::InvalidStateError) { chat.unlock("2580") }
    assert_equal :invalid_state, err.kind
    err = assert_raises(ChatXdk::InvalidStateError) { chat.setup("2580") }
    assert_equal :invalid_state, err.kind
    err = assert_raises(ChatXdk::InvalidStateError) { chat.change_pin("2580", "3691") }
    assert_equal :invalid_state, err.kind

    # Blank config is InvalidStateError; malformed JSON is InvalidInputError.
    assert_raises(ChatXdk::InvalidStateError) { ChatXdk::Chat.new("   ") }
    assert_raises(ChatXdk::InvalidStateError) { chat.update_config("") }
    assert_raises(ChatXdk::InvalidInputError) { ChatXdk::Chat.new("{bad") }
    assert_raises(ChatXdk::InvalidInputError) { chat.update_config("{bad") }

    chat.close
    assert chat.closed?
    chat.close # idempotent
    assert_raises(ChatXdk::InvalidStateError) { chat.unlocked? }
  end

  # Keys, signing, verification, redaction

  def test_key_generation_export_import_lock_and_signing
    ChatXdk::Chat.open do |chat|
      assert_raises(ChatXdk::InvalidStateError) { chat.export_keys }

      reg = chat.generate_keypairs
      assert chat.unlocked?
      assert chat.has_identity_key?
      refute_empty reg.public_key.public_key
      refute_empty reg.public_key.signing_public_key
      refute_empty reg.public_key.identity_public_key_signature

      pks = chat.get_public_keys
      refute_empty pks.identity
      refute_empty pks.signing
      assert chat.verify_key_binding(
        reg.public_key.public_key,
        reg.public_key.signing_public_key,
        reg.public_key.identity_public_key_signature
      )
      assert chat.matches_registered_key?(reg.public_key.public_key)
      assert chat.matches_registered_key?(pks.identity)

      fp = chat.get_public_key_fingerprint
      refute_empty fp

      exported = chat.export_keys
      assert_equal Encoding::BINARY, exported.encoding
      assert_equal 64, exported.bytesize

      # Application sign & verify.
      msg = "hello application data".b
      sig = chat.sign(msg)
      assert_equal Encoding::BINARY, sig.encoding
      assert_equal 64, sig.bytesize
      assert chat.verify(pks.signing, sig, msg)
      refute chat.verify(pks.signing, sig, "tampered".b)

      # sign refuses protocol event payloads.
      assert_raises(ChatXdk::InvalidInputError) { chat.sign("MessageCreateEvent,1,2,3") }

      # Lock clears keys.
      chat.lock
      refute chat.unlocked?
      refute chat.has_identity_key?

      # Identity-only 32-byte import sets has_identity_key? without unlocked?.
      import_params = ChatXdk::ImportKeysParams.new(keys: exported.byteslice(0, 32), signing_key_version: "1")
      assert_includes import_params.inspect, "[REDACTED]"
      refute_includes import_params.inspect, exported.byteslice(0, 8)
      chat.import_keys(import_params)
      assert chat.has_identity_key?
      refute chat.unlocked?
    end
  end

  # Deterministic cross-binding vectors (sdk_vectors.json)

  def test_sdk_vectors_keys_and_events
    v = vectors
    with_fixture_chat do |chat|
      pks = chat.get_public_keys
      assert_equal v["identity_public_b64"], pks.identity
      assert_equal v["signing_public_b64"], pks.signing
      assert chat.verify(v["signing_public_b64"], v_bytes("signature_b64"), v["message_utf8"].b)

      # Extract conversation keys.
      extracted = chat.extract_conversation_keys([v["event_key_change_b64"]])
      assert_equal v_bytes("conversation_key_b64"), extracted.keys[v["event_conversation_key_version"]]
      assert_equal v["event_conversation_key_version"], extracted.latest_version

      # Decrypt a single participant's encrypted conversation key directly.
      kc_ev = chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(
          event_b64: v["event_key_change_b64"],
          conversation_keys: {},
          signing_keys: event_signing_keys(v)
        )
      )
      enc_key = kc_ev["conversation_participant_keys"].first["encrypted_conversation_key"]
      assert_equal v_bytes("conversation_key_b64"), chat.decrypt_conversation_key(enc_key)

      # Batch decrypt_events on key change + v0 message + v1 message-key message + reply.
      batch = chat.decrypt_events(
        ChatXdk::DecryptEventsParams.new(
          events: [
            v["event_key_change_b64"],
            v["event_message_b64"],
            v["event_key_change_message_key_b64"],
            v["event_message_key_b64"],
            v["event_reply_valid_b64"],
            v["event_reply_message_key_b64"],
            v["event_reply_named_b64"],
            v["event_link_card_b64"]
          ],
          signing_keys: signing_keys_for(
            v,
            v["event_sender_id"],
            v["message_key_sender_id"]
          )
        )
      )
      assert_empty batch.errors
      texts = batch.events.select { |e| e.event["type"] == "Message" }.map { |e| e.event.dig("content", "text") }
      assert_includes texts, v["event_message_text"]
      assert_includes texts, v["event_message_key_text"]
      assert_includes texts, v["event_reply_text"]
      assert_includes texts, v["event_reply_message_key_text"]
      assert_includes texts, v["event_reply_named_text"]

      # Short-sender-id v1 message decrypted via explicit key map.
      short_ev = chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(
          event_b64: v["event_message_key_short_b64"],
          conversation_keys: {
            v["message_key_short_conversation_key_version"] => [v["message_key_short_conversation_key_hex"]].pack("H*")
          },
          signing_keys: signing_keys_for(v, v["message_key_short_sender_id"])
        )
      )
      assert_equal v["event_message_key_short_text"], short_ev.dig("content", "text")
      assert_equal true, short_ev["verified"]

      # Single event decrypt_event on message.
      single = chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(
          event_b64: v["event_message_b64"],
          conversation_keys: conversation_keys_map(v),
          signing_keys: event_signing_keys(v)
        )
      )
      assert_equal "Message", single["type"]
      assert_equal v["event_message_text"], single.dig("content", "text")
      assert_equal true, single["verified"]

      # Unencrypted event for an already-encrypted conversation is rejected by
      # default (downgrade protection), and allowed when reject_unverified is false.
      err = assert_raises(ChatXdk::VerificationError) do
        chat.decrypt_event(
          ChatXdk::DecryptEventParams.new(event_b64: v["event_unencrypted_b64"], conversation_keys: {})
        )
      end
      assert_includes err.message, "known to be encrypted"

      # An unencrypted message in a different conversation still succeeds by default.
      other_plain = chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(
          event_b64: v["event_unencrypted_other_conversation_b64"],
          conversation_keys: {}
        )
      )
      assert_equal "Message", other_plain["type"]
      assert_equal v["event_unencrypted_other_conversation_text"], other_plain.dig("content", "text")
      assert_nil other_plain["conversation_key_version"]
      assert_equal false, other_plain["verified"]

      chat.set_reject_unverified(false)
      unenc = chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(event_b64: v["event_unencrypted_b64"], conversation_keys: {})
      )
      assert_equal v["event_unencrypted_text"], unenc.dig("content", "text")
      assert_equal false, unenc["verified"]
      chat.set_reject_unverified(true)

      # Fresh chat allows unencrypted messages by default, still rejects unsigned
      # non-message signed events, and rejects mixed encrypted+unencrypted batches
      # for the same conversation in either order.
      ChatXdk::Chat.open do |fresh|
        plain = fresh.decrypt_event(
          ChatXdk::DecryptEventParams.new(event_b64: v["event_unencrypted_b64"], conversation_keys: {})
        )
        assert_equal "Message", plain["type"]
        assert_equal v["event_unencrypted_text"], plain.dig("content", "text")
        assert_nil plain["conversation_key_version"]
        assert_equal false, plain["verified"]

        assert_raises(ChatXdk::VerificationError) do
          fresh.decrypt_event(
            ChatXdk::DecryptEventParams.new(
              event_b64: v["event_unsigned_read_receipt_b64"],
              conversation_keys: {}
            )
          )
        end

        [v["event_unencrypted_before_encryption_b64"], v["event_unencrypted_b64"]].each do |ev_b64|
          supplied_err = assert_raises(ChatXdk::VerificationError) do
            fresh.decrypt_event(
              ChatXdk::DecryptEventParams.new(
                event_b64: ev_b64,
                conversation_keys: conversation_keys_map(v)
              )
            )
          end
          assert_includes supplied_err.message, "known to be encrypted"
        end

        ts_keys = { "1700000000000" => v_bytes("conversation_key_b64") }
        before_ts = fresh.decrypt_event(
          ChatXdk::DecryptEventParams.new(
            event_b64: v["event_unencrypted_before_encryption_b64"],
            conversation_keys: ts_keys
          )
        )
        assert_equal v["event_unencrypted_before_encryption_text"], before_ts.dig("content", "text")
        assert_equal false, before_ts["verified"]
        assert_raises(ChatXdk::VerificationError) do
          fresh.decrypt_event(
            ChatXdk::DecryptEventParams.new(
              event_b64: v["event_unencrypted_b64"],
              conversation_keys: ts_keys
            )
          )
        end
      end

      [false, true].each do |newest_first|
        ChatXdk::Chat.open do |mixed|
          mixed.import_keys(
            ChatXdk::ImportKeysParams.new(
              keys: v_bytes("private_keys_concat_b64"),
              signing_key_version: v["event_recipient_key_version"]
            )
          )
          events = [
            v["event_unencrypted_before_encryption_b64"],
            v["event_key_change_b64"],
            v["event_message_b64"],
            v["event_unencrypted_b64"],
            v["event_unencrypted_other_conversation_b64"]
          ]
          events.reverse! if newest_first
          plain_idx = newest_first ? "1" : "3"
          mixed_batch = mixed.decrypt_events(
            ChatXdk::DecryptEventsParams.new(events: events, signing_keys: event_signing_keys(v))
          )
          assert_equal [plain_idx], mixed_batch.errors.keys
          assert_includes mixed_batch.errors[plain_idx], "known to be encrypted"
          msgs = mixed_batch.events.map(&:event).select { |e| e["type"] == "Message" }
                            .each_with_object({}) { |m, h| h[m.dig("content", "text")] = m }
          assert_equal 3, msgs.length
          assert_equal true, msgs[v["event_message_text"]]["verified"]
          assert_equal false, msgs[v["event_unencrypted_before_encryption_text"]]["verified"]
          assert_equal false, msgs[v["event_unencrypted_other_conversation_text"]]["verified"]

          prior = mixed.decrypt_event(
            ChatXdk::DecryptEventParams.new(
              event_b64: v["event_unencrypted_before_encryption_b64"],
              conversation_keys: {}
            )
          )
          assert_equal v["event_unencrypted_before_encryption_text"], prior.dig("content", "text")
          assert_equal false, prior["verified"]
        end
      end

      # Garbage event fails with ParseError.
      assert_raises(ChatXdk::ParseError) do
        chat.decrypt_event(
          ChatXdk::DecryptEventParams.new(event_b64: v["event_garbage_b64"], conversation_keys: {})
        )
      end

      # Group create + description + avatar vectors.
      gc_keys = { v["event_group_create_conversation_key_version"] => v_bytes("event_group_create_conversation_key_b64") }
      gc = chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(
          event_b64: v["event_group_create_b64"],
          conversation_keys: gc_keys,
          signing_keys: event_signing_keys(v)
        )
      )
      assert_equal "GroupChange", gc["type"]
      gt = ChatXdk::GroupText.from_h(gc.dig("change", "title"))
      assert_equal "Text", gt.kind
      assert_equal v["event_group_title"], gt.text
      assert_equal v["event_group_title"], chat.decrypt(v["event_group_create_encrypted_title"], v_bytes("event_group_create_conversation_key_b64"))

      # Group removal flow drops rotation re-encryptions in batch and raises InvalidInput on single decrypt.
      removal_flow = v["event_group_removal_flow_b64"]
      dropped_indices = v["event_group_removal_dropped_indices"].map(&:to_s)
      rem_batch = chat.decrypt_events(
        ChatXdk::DecryptEventsParams.new(events: removal_flow, signing_keys: event_signing_keys(v))
      )
      dropped_indices.each do |idx|
        assert rem_batch.errors.key?(idx), "expected dropped index #{idx} in errors"
        assert_raises(ChatXdk::InvalidInputError) do
          chat.decrypt_event(
            ChatXdk::DecryptEventParams.new(
              event_b64: removal_flow[idx.to_i],
              conversation_keys: rem_batch.conversation_keys.keys,
              signing_keys: event_signing_keys(v)
            )
          )
        end
      end
    end
  end

  def test_sdk_vectors_media_decryption
    v = vectors
    with_fixture_chat do |chat|
      ck_v1_keys = {
        v["message_key_conversation_key_version"] => [v["message_key_conversation_key_hex"]].pack("H*")
      }
      dec1 = chat.decrypt_file(
        ChatXdk::DecryptFileParams.new(
          encrypted: v_bytes("media_first_encrypted_b64"),
          event_b64: v["event_message_key_b64"],
          conversation_keys: ck_v1_keys,
          media_hash_key: v["media_first_hash_key"]
        )
      )
      assert_equal v_bytes("media_first_plaintext_b64"), dec1

      dec2 = chat.decrypt_file(
        ChatXdk::DecryptFileParams.new(
          encrypted: v_bytes("media_second_encrypted_b64"),
          event_b64: v["event_message_key_b64"],
          conversation_keys: ck_v1_keys,
          media_hash_key: v["media_second_hash_key"]
        )
      )
      assert_equal v_bytes("media_second_plaintext_b64"), dec2

      # Incremental decryptor chunk-by-chunk.
      enc_bytes = v_bytes("media_first_encrypted_b64")
      out = +"".b
      chat.file_decryptor(
        ChatXdk::FileDecryptorParams.new(
          event_b64: v["event_message_key_b64"],
          conversation_keys: ck_v1_keys,
          media_hash_key: v["media_first_hash_key"]
        )
      ) do |dec|
        offset = 0
        while offset < enc_bytes.bytesize
          out << dec.push(enc_bytes.byteslice(offset, 137))
          offset += 137
        end
        out << dec.finish
      end
      assert_equal v_bytes("media_first_plaintext_b64"), out

      # Truncation detection.
      assert_raises(ChatXdk::DecryptionError) do
        chat.file_decryptor(
          ChatXdk::FileDecryptorParams.new(
            event_b64: v["event_message_key_b64"],
            conversation_keys: ck_v1_keys,
            media_hash_key: v["media_first_hash_key"]
          )
        ) do |dec|
          dec.push(enc_bytes.byteslice(0, enc_bytes.bytesize - 5))
          dec.finish
        end
      end

      # Conversation-key media & link-card banner/favicon.
      ck_map = conversation_keys_map(v)
      assert_equal v_bytes("media_conversation_key_plaintext_b64"), chat.decrypt_file(
        ChatXdk::DecryptFileParams.new(
          encrypted: v_bytes("media_conversation_key_encrypted_b64"),
          event_b64: v["event_conversation_key_media_b64"],
          conversation_keys: ck_map,
          media_hash_key: v["media_conversation_key_hash_key"]
        )
      )
      assert_equal v_bytes("media_banner_plaintext_b64"), chat.decrypt_file(
        ChatXdk::DecryptFileParams.new(
          encrypted: v_bytes("media_banner_encrypted_b64"),
          event_b64: v["event_link_card_b64"],
          conversation_keys: ck_v1_keys,
          media_hash_key: v["media_banner_hash_key"]
        )
      )
      assert_equal v_bytes("media_favicon_plaintext_b64"), chat.decrypt_file(
        ChatXdk::DecryptFileParams.new(
          encrypted: v_bytes("media_favicon_encrypted_b64"),
          event_b64: v["event_link_card_b64"],
          conversation_keys: ck_v1_keys,
          media_hash_key: v["media_favicon_hash_key"]
        )
      )
    end
  end

  # Message encrypt, forward, reply, reaction, edit, quick reply, files

  def test_encrypt_message_entities_attachments_quick_reply_round_trip
    alice = Party.new("1001", set_identity: true, cache_keys: true)
    bob = Party.new("2002", set_identity: true, cache_keys: true)
    begin
      kc = alice.chat.prepare_conversation_key_change(
        ChatXdk::ConversationKeyChangeParams.new(public_keys: [alice.public_key, bob.public_key])
      )
      assert_equal "1001:2002", kc.conversation_id
      assert_equal 32, kc.conversation_key.bytesize
      refute kc.to_h.key?("conversation_key")
      refute_includes kc.to_json, TestHelpers.b64_encode(kc.conversation_key)
      assert_includes kc.inspect, "[REDACTED]"

      ck_map = { kc.conversation_key_version => kc.conversation_key }

      # Plain + entities + quick reply request.
      qr_req = ChatXdk::QuickReply.request(
        ChatXdk::QuickReplyOptionsRequest.new(
          id: "req-1",
          options: [
            ChatXdk::QuickReplyOption.new(id: "opt-1", label: "Yes", metadata: "m1", description: "Confirm"),
            ChatXdk::QuickReplyOption.new(id: "opt-2", label: "No")
          ]
        )
      )
      sent = alice.chat.encrypt_message(
        ChatXdk::EncryptMessageParams.new(
          conversation_id: "1001-2002",
          text: "Check https://x.com now",
          entities: [ChatXdk::EntityDescriptor.new(6, 19, "url")],
          quick_reply: qr_req,
          should_notify: false,
          ttl_msec: 60_000
        )
      )
      refute_empty sent.message_id
      refute_empty sent.xdk_version
      assert_equal false, sent.should_notify

      dec = bob.chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(
          event_b64: sent.event_b64,
          conversation_keys: ck_map,
          signing_keys: [alice.signing_key]
        )
      )
      assert_equal "Message", dec["type"]
      assert_equal "Check https://x.com now", dec.dig("content", "text")
      assert_equal true, dec["verified"]

      # Resend the decrypted quick_reply unchanged (AGENTS.md §4 symmetry check).
      echoed_qr = ChatXdk::QuickReply.from_h(dec.dig("content", "quick_reply"))
      resent = alice.chat.encrypt_message(
        ChatXdk::EncryptMessageParams.new(conversation_id: kc.conversation_id, text: "again", quick_reply: echoed_qr)
      )
      dec_resent = bob.chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(
          event_b64: resent.event_b64,
          conversation_keys: ck_map,
          signing_keys: [alice.signing_key]
        )
      )
      assert_equal dec.dig("content", "quick_reply"), dec_resent.dig("content", "quick_reply")

      # Call-to-action buttons round-trip on messages and replies, plus symmetry check and validation.
      ctas = [
        ChatXdk::CallToAction.new(label: "Visit us", url: "https://example.com/"),
        ChatXdk::CallToAction.new(label: "Help", url: "https://example.com/help")
      ]
      sent_cta = alice.chat.encrypt_message(
        ChatXdk::EncryptMessageParams.new(conversation_id: kc.conversation_id, text: "Links", ctas: ctas)
      )
      dec_cta = bob.chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(
          event_b64: sent_cta.event_b64,
          conversation_keys: ck_map,
          signing_keys: [alice.signing_key]
        )
      )
      expected_ctas = [
        { "label" => "Visit us", "url" => "https://example.com/" },
        { "label" => "Help", "url" => "https://example.com/help" }
      ]
      assert_equal expected_ctas, dec_cta.dig("content", "ctas")

      echoed_ctas = dec_cta.dig("content", "ctas").map { |h| ChatXdk::CallToAction.from_h(h) }
      resent_cta = alice.chat.encrypt_message(
        ChatXdk::EncryptMessageParams.new(conversation_id: kc.conversation_id, text: "again", ctas: echoed_ctas)
      )
      dec_resent_cta = bob.chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(
          event_b64: resent_cta.event_b64,
          conversation_keys: ck_map,
          signing_keys: [alice.signing_key]
        )
      )
      assert_equal expected_ctas, dec_resent_cta.dig("content", "ctas")

      delivered_cta = TestHelpers.delivered_event(sent_cta.event_b64, "5554")
      reply_cta = alice.chat.encrypt_reply(
        ChatXdk::EncryptReplyParams.new(
          conversation_id: kc.conversation_id,
          text: "Reply with CTA",
          reply_to_event: delivered_cta,
          ctas: ctas
        )
      )
      dec_reply_cta = bob.chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(
          event_b64: reply_cta.event_b64,
          conversation_keys: ck_map,
          signing_keys: [alice.signing_key]
        )
      )
      assert_equal expected_ctas, dec_reply_cta.dig("content", "ctas")

      err = assert_raises(ChatXdk::InvalidInputError) do
        alice.chat.encrypt_message(
          ChatXdk::EncryptMessageParams.new(
            conversation_id: kc.conversation_id,
            text: "bad",
            ctas: [ChatXdk::CallToAction.new(label: "", url: "https://example.com/")]
          )
        )
      end
      assert_equal :invalid_input, err.kind
      assert_includes err.message, "Invalid CTA"

      # Quick reply response round-trip.
      qr_res = ChatXdk::QuickReply.response(
        ChatXdk::QuickReplyOptionsResponse.new(request_id: "req-1", selected_option_id: "opt-1", metadata: "m1")
      )
      resp_payload = alice.chat.encrypt_message(
        ChatXdk::EncryptMessageParams.new(conversation_id: kc.conversation_id, text: "Yes", quick_reply: qr_res)
      )
      dec_resp = bob.chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(
          event_b64: resp_payload.event_b64,
          conversation_keys: ck_map,
          signing_keys: [alice.signing_key]
        )
      )
      assert_equal "opt-1", dec_resp.dig("content", "quick_reply", "response", "options", "selected_option_id")

      # Invalid quick reply (both request and response set) raises InvalidInputError.
      bad_qr = ChatXdk::QuickReply.new(request: qr_req.request, response: qr_res.response)
      assert_raises(ChatXdk::InvalidInputError) do
        alice.chat.encrypt_message(
          ChatXdk::EncryptMessageParams.new(conversation_id: kc.conversation_id, text: "bad", quick_reply: bad_qr)
        )
      end

      # Forward round-trip.
      fwd = alice.chat.encrypt_forward(
        ChatXdk::EncryptForwardParams.new(
          conversation_id: kc.conversation_id,
          forwarded_text: "Original post",
          text: "Look at this"
        )
      )
      dec_fwd = bob.chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(
          event_b64: fwd.event_b64,
          conversation_keys: ck_map,
          signing_keys: [alice.signing_key]
        )
      )
      assert_equal "Look at this", dec_fwd.dig("content", "text")
      assert_equal "Original post", dec_fwd.dig("content", "forwarded_message", "message_text")

      # Empty forward without attachments is rejected.
      assert_raises(ChatXdk::InvalidInputError) do
        alice.chat.encrypt_forward(
          ChatXdk::EncryptForwardParams.new(conversation_id: kc.conversation_id, forwarded_text: "")
        )
      end

      # Reply, reaction add/remove, edit round-trips.
      delivered_orig = TestHelpers.delivered_event(sent.event_b64, "5555")
      reply = alice.chat.encrypt_reply(
        ChatXdk::EncryptReplyParams.new(
          conversation_id: kc.conversation_id,
          text: "Replying!",
          reply_to_event: delivered_orig
        )
      )
      dec_reply = bob.chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(
          event_b64: reply.event_b64,
          conversation_keys: ck_map,
          signing_keys: [alice.signing_key]
        )
      )
      assert_equal "Replying!", dec_reply.dig("content", "text")
      assert_equal "5555", dec_reply.dig("content", "replying_to_preview", "replying_to_message_sequence_id")

      react_params = ChatXdk::EncryptReactionParams.new(emoji: "👍", target_event: delivered_orig)
      added_r = alice.chat.encrypt_add_reaction(react_params)
      removed_r = alice.chat.encrypt_remove_reaction(react_params)
      assert_equal "Reaction", bob.chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(event_b64: added_r.event_b64, conversation_keys: ck_map, signing_keys: [alice.signing_key])
      ).dig("content", "content_type")
      assert_equal "ReactionRemoved", bob.chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(event_b64: removed_r.event_b64, conversation_keys: ck_map, signing_keys: [alice.signing_key])
      ).dig("content", "content_type")

      edited = alice.chat.encrypt_edit(
        ChatXdk::EncryptEditParams.new(updated_text: "Edited text", target_event: delivered_orig)
      )
      dec_edit = bob.chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(event_b64: edited.event_b64, conversation_keys: ck_map, signing_keys: [alice.signing_key])
      )
      assert_equal "Edit", dec_edit.dig("content", "content_type")
      assert_equal "Edited text", dec_edit.dig("content", "updated_text")

      # Media attachment + incremental encryptor/decryptor + URL card + Post attachment.
      file_bytes = ("Hello encrypted file! " * 200).b
      enc_len = ChatXdk.encrypted_file_size(file_bytes.bytesize)
      sha = TestHelpers.b64_encode(Digest::SHA256.digest(file_bytes))
      media_msg = alice.chat.encrypt_message(
        ChatXdk::EncryptMessageParams.new(
          conversation_id: kc.conversation_id,
          text: "photo",
          attachments: [
            ChatXdk::AttachmentDescriptor.media(
              media_hash_key: "mhk-1",
              width: 100,
              height: 200,
              filesize_bytes: enc_len,
              filename: "pic.jpg",
              media_type: 1,
              plaintext_sha256: sha
            )
          ]
        )
      )
      enc_whole = alice.chat.encrypt_file(
        ChatXdk::EncryptFileParams.new(
          file: file_bytes,
          event_b64: media_msg.event_b64,
          media_hash_key: "mhk-1",
          conversation_key: kc.conversation_key,
          conversation_key_version: kc.conversation_key_version
        )
      )
      assert_equal enc_len, enc_whole.bytesize

      enc_inc = +"".b
      alice.chat.file_encryptor(
        ChatXdk::FileEncryptorParams.new(
          event_b64: media_msg.event_b64,
          media_hash_key: "mhk-1",
          conversation_key: kc.conversation_key,
          conversation_key_version: kc.conversation_key_version
        )
      ) do |enc|
        enc_inc << enc.push(file_bytes.byteslice(0, 777))
        enc_inc << enc.push(file_bytes.byteslice(777..))
        enc_inc << enc.finish
      end
      assert_equal enc_len, enc_inc.bytesize

      dec_from_inc = bob.chat.decrypt_file(
        ChatXdk::DecryptFileParams.new(
          encrypted: enc_inc,
          event_b64: media_msg.event_b64,
          conversation_keys: ck_map,
          media_hash_key: "mhk-1"
        )
      )
      assert_equal file_bytes, dec_from_inc

      # URL card with banner image + Post attachment.
      banner = ChatXdk::UrlAttachmentImageDescriptor.new(
        media_hash_key: "mhk-banner",
        filesize_bytes: ChatXdk.encrypted_file_size(16),
        filename: "banner.png",
        width: 300,
        height: 150
      )
      url_msg = alice.chat.encrypt_message(
        ChatXdk::EncryptMessageParams.new(
          conversation_id: kc.conversation_id,
          text: "https://x.com",
          attachments: [ChatXdk::AttachmentDescriptor.url_card(url: "https://x.com", display_title: "X", banner_image: banner)]
        )
      )
      refute_empty url_msg.message_id

      post_msg = alice.chat.encrypt_message(
        ChatXdk::EncryptMessageParams.new(
          conversation_id: kc.conversation_id,
          text: "",
          attachments: [ChatXdk::AttachmentDescriptor.post(rest_id: "1234567890", post_url: "https://x.com/i/status/1234567890")]
        )
      )
      refute_empty post_msg.message_id

      # Standalone encrypt_file_with_key / decrypt_file_with_key.
      avatar_bytes = "raw avatar image bytes".b
      enc_avatar = alice.chat.encrypt_file_with_key(
        ChatXdk::EncryptFileWithKeyParams.new(file: avatar_bytes, key: kc.conversation_key)
      )
      assert_equal avatar_bytes, bob.chat.decrypt_file_with_key(
        ChatXdk::DecryptFileWithKeyParams.new(encrypted: enc_avatar, key: kc.conversation_key)
      )
      assert_raises(ChatXdk::DecryptionError) do
        bob.chat.decrypt_file_with_key(
          ChatXdk::DecryptFileWithKeyParams.new(encrypted: enc_avatar, key: ("\x01" * 32).b)
        )
      end
      assert_raises(ChatXdk::InvalidInputError) do
        alice.chat.encrypt_file_with_key(
          ChatXdk::EncryptFileWithKeyParams.new(file: avatar_bytes, key: "short".b)
        )
      end
    ensure
      alice.close
      bob.close
    end
  end

  # All prepare_* action signatures

  def test_all_prepare_methods
    alice = Party.new("1001", set_identity: true, cache_keys: true)
    bob = Party.new("2002", set_identity: true)
    charlie = Party.new("3003", set_identity: true)
    begin
      both = [alice.public_key, bob.public_key]

      # Group create (2 signatures: key change + create, encrypted_title).
      created = alice.chat.prepare_group_create(
        ChatXdk::GroupCreateParams.new(
          public_keys: both,
          conversation_id: GROUP,
          member_ids: %w[1001 2002],
          admin_ids: ["1001"],
          title: "Launch Team",
          ttl_msec: 3_600_000
        )
      )
      assert_equal 2, created.action_signatures.size
      assert_equal "Launch Team", alice.chat.decrypt(created.encrypted_title, created.conversation_key)

      # Group members change (with title, description, avatar, ttl, screen capture blocking).
      added = alice.chat.prepare_group_members_change(
        ChatXdk::GroupMembersChangeParams.new(
          public_keys: [alice.public_key, bob.public_key, charlie.public_key],
          conversation_id: GROUP,
          new_member_ids: ["3003"],
          current_member_ids: %w[1001 2002],
          current_admin_ids: ["1001"],
          current_pending_member_ids: [],
          current_title: "Launch Team",
          current_description: "Core group",
          current_avatar_url: "https://ton.x.com/avatar.jpg",
          current_ttl_msec: 3_600_000,
          current_screen_capture_blocking_enabled: true
        )
      )
      assert_equal 2, added.action_signatures.size
      assert_equal "Launch Team", alice.chat.decrypt(added.encrypted_title, added.conversation_key)
      assert_equal "Core group", alice.chat.decrypt(added.encrypted_description, added.conversation_key)

      # Group members remove (with title & description -> 4 action signatures).
      removed = alice.chat.prepare_group_members_remove(
        ChatXdk::GroupMembersRemoveParams.new(
          public_keys: both,
          conversation_id: GROUP,
          user_ids: ["3003"],
          title: "Launch Team",
          description: "Core group"
        )
      )
      assert_equal 4, removed.action_signatures.size

      # Leave (with & without promote_admin_id).
      leave1 = alice.chat.prepare_group_leave(ChatXdk::GroupLeaveParams.new(conversation_id: GROUP))
      assert_equal 2, leave1.action_signatures.size
      leave2 = alice.chat.prepare_group_leave(
        ChatXdk::GroupLeaveParams.new(conversation_id: GROUP, promote_admin_id: "2002", conversation_key_version: removed.conversation_key_version)
      )
      assert_equal 3, leave2.action_signatures.size

      # Title, description, avatar changes.
      t_chg = alice.chat.prepare_group_title_change(
        ChatXdk::GroupTitleChangeParams.new(conversation_id: GROUP, new_title: "New Title")
      )
      assert_equal 1, t_chg.action_signatures.size
      d_chg = alice.chat.prepare_group_description_change(
        ChatXdk::GroupDescriptionChangeParams.new(conversation_id: GROUP, new_description: "New Desc")
      )
      assert_equal 1, d_chg.action_signatures.size
      a_chg = alice.chat.prepare_group_avatar_change(
        ChatXdk::GroupAvatarChangeParams.new(conversation_id: GROUP, new_avatar_url: "https://ton.x.com/new.jpg")
      )
      assert_equal 1, a_chg.action_signatures.size

      # Admins add / remove.
      assert_equal 1, alice.chat.prepare_group_admins_add(
        ChatXdk::GroupAdminsAddParams.new(conversation_id: GROUP, user_ids: ["2002"])
      ).action_signatures.size
      assert_equal 1, alice.chat.prepare_group_admins_remove(
        ChatXdk::GroupAdminsRemoveParams.new(conversation_id: GROUP, user_ids: ["2002"])
      ).action_signatures.size

      # Invite enable / disable, join request / reject.
      assert_equal 1, alice.chat.prepare_group_invite_enable(
        ChatXdk::GroupInviteEnableParams.new(
          conversation_id: GROUP,
          invite_url: "https://x.com/i/chat/join/abc",
          expires_at_msec: 1_900_000_000_000,
          affiliate_id: "aff-1"
        )
      ).action_signatures.size
      assert_equal 1, alice.chat.prepare_group_invite_disable(
        ChatXdk::GroupInviteDisableParams.new(conversation_id: GROUP, disabled_by: "1001")
      ).action_signatures.size
      assert_equal 1, alice.chat.prepare_group_join_request(
        ChatXdk::GroupJoinRequestParams.new(conversation_id: GROUP)
      ).action_signatures.size
      assert_equal 1, alice.chat.prepare_group_join_reject(
        ChatXdk::GroupJoinRejectParams.new(conversation_id: GROUP, user_ids: ["3003"])
      ).action_signatures.size

      # Message TTL change / remove.
      assert_equal 1, alice.chat.prepare_message_ttl_change(
        ChatXdk::MessageTtlChangeParams.new(conversation_id: GROUP, ttl_msec: 86_400_000)
      ).action_signatures.size
      assert_equal 1, alice.chat.prepare_message_ttl_remove(
        ChatXdk::MessageTtlRemoveParams.new(conversation_id: GROUP)
      ).action_signatures.size

      # Mute / unmute.
      mute = alice.chat.prepare_conversation_mute(
        ChatXdk::ConversationMuteParams.new(conversation_id: "2002-1001", muted: true)
      ).action_signatures.first
      assert TestHelpers.signs?(
        alice.chat,
        mute,
        "ConversationMetadataChangeEvent.MuteConversation,#{mute.message_id},1001,1001:1001,1001:2002"
      )
      unmute = alice.chat.prepare_conversation_mute(
        ChatXdk::ConversationMuteParams.new(conversation_id: "2002-1001", muted: false)
      ).action_signatures.first
      assert TestHelpers.signs?(
        alice.chat,
        unmute,
        "ConversationMetadataChangeEvent.UnmuteConversation,#{unmute.message_id},1001,1001:1001,1001:2002"
      )

      # Archive / unarchive.
      arch = alice.chat.prepare_conversation_archive(
        ChatXdk::ConversationArchiveParams.new(conversation_id: GROUP, archived: true)
      ).action_signatures.first
      assert TestHelpers.signs?(
        alice.chat,
        arch,
        "ConversationMetadataChangeEvent.ArchiveConversation,#{arch.message_id},1001,#{GROUP}"
      )
      unarch = alice.chat.prepare_conversation_archive(
        ChatXdk::ConversationArchiveParams.new(conversation_id: GROUP, archived: false)
      ).action_signatures.first
      assert TestHelpers.signs?(
        alice.chat,
        unarch,
        "ConversationMetadataChangeEvent.UnarchiveConversation,#{unarch.message_id},1001,#{GROUP}"
      )

      # Screen capture (all 4 enum variants).
      [
        ChatXdk::ScreenCaptureChange::BLOCKING_ENABLED,
        ChatXdk::ScreenCaptureChange::BLOCKING_DISABLED,
        ChatXdk::ScreenCaptureChange::DETECTION_ENABLED,
        ChatXdk::ScreenCaptureChange::DETECTION_DISABLED
      ].each do |chg|
        sc = alice.chat.prepare_screen_capture(
          ChatXdk::ScreenCaptureParams.new(conversation_id: GROUP, change: chg)
        )
        assert_equal 1, sc.action_signatures.size
      end

      # Message delete & mark read.
      del = alice.chat.prepare_message_delete(
        ChatXdk::MessageDeleteParams.new(conversation_id: GROUP, sequence_ids: %w[100 101], delete_for_all: true)
      )
      assert_equal 1, del.action_signatures.size

      read = alice.chat.prepare_mark_conversation_read(
        ChatXdk::MarkConversationReadParams.new(
          conversation_id: GROUP,
          seen_until_sequence_id: "101",
          seen_at_msec: 1_700_000_000_000
        )
      )
      assert_equal 1, read.action_signatures.size
    ensure
      alice.close
      bob.close
      charlie.close
    end
  end

  # Utilities

  def test_utilities
    assert_equal 24, ChatXdk.encrypted_file_size(0)
    assert_equal 42, ChatXdk.encrypted_file_size(1)
    assert_equal 1065, ChatXdk.encrypted_file_size(1024)
    assert_equal 1083, ChatXdk.encrypted_file_size(1025)
    assert_raises(ArgumentError) { ChatXdk.encrypted_file_size(-1) }
    assert_raises(ChatXdk::InvalidInputError) { ChatXdk.encrypted_file_size(1 << 64) }

    raw = "\x01\x02\x03\xfe\xff".b
    b64 = ChatXdk.bytes_to_base64(raw)
    assert_equal raw, ChatXdk.base64_to_bytes(b64)
    assert_raises(ChatXdk::InvalidInputError) { ChatXdk.base64_to_bytes("!!!not-b64!!!") }

    hex = ChatXdk.bytes_to_hex(raw)
    assert_equal "010203feff", hex
    assert_equal raw, ChatXdk.hex_to_bytes(hex)
    assert_raises(ChatXdk::InvalidInputError) { ChatXdk.hex_to_bytes("zz") }

    # Minimal 1x1 PNG header for MIME and dimension sniffing.
    png = "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x20\x00\x00\x00\x10\x08\x02\x00\x00\x00".b
    assert_equal "image/png", ChatXdk.detect_mime_type(png)
    dims = ChatXdk.detect_image_dimensions(png)
    assert_equal ChatXdk::ImageDimensions.new(width: 32, height: 16), dims

    assert_nil ChatXdk.detect_mime_type("plain text".b)
    assert_nil ChatXdk.detect_image_dimensions("plain text".b)

    text = "こんにちは https://x.com 😀 https://www.amazon.com"
    cp1 = text.index("https://x.com")
    cp2 = text.index("https://www.amazon.com")
    assert_equal 6, ChatXdk.code_point_offset_to_utf16(text, cp1)
    assert_equal 19, ChatXdk.code_point_offset_to_utf16(text, cp1 + "https://x.com".length)
    assert_equal 23, ChatXdk.code_point_offset_to_utf16(text, cp2)
    assert_equal 45, ChatXdk.code_point_offset_to_utf16(text, cp2 + "https://www.amazon.com".length)

    b1 = text.b.index("https://x.com".b)
    b2 = text.b.index("https://www.amazon.com".b)
    assert_equal 6, ChatXdk.utf8_byte_offset_to_utf16(text, b1)
    assert_equal 19, ChatXdk.utf8_byte_offset_to_utf16(text, b1 + "https://x.com".bytesize)
    assert_equal 23, ChatXdk.utf8_byte_offset_to_utf16(text, b2)
    assert_equal 45, ChatXdk.utf8_byte_offset_to_utf16(text, b2 + "https://www.amazon.com".bytesize)

    assert_raises(ChatXdk::InvalidInputError) { ChatXdk.code_point_offset_to_utf16(text, -1) }
    assert_raises(ChatXdk::InvalidInputError) { ChatXdk.code_point_offset_to_utf16(text, text.length + 1) }
    assert_raises(ChatXdk::InvalidInputError) { ChatXdk.utf8_byte_offset_to_utf16(text, -1) }
    assert_raises(ChatXdk::InvalidInputError) { ChatXdk.utf8_byte_offset_to_utf16(text, 1) }
    assert_raises(ChatXdk::InvalidInputError) { ChatXdk.utf8_byte_offset_to_utf16(text, text.bytesize + 1) }
  end

  def test_utf16_entity_offset_validation
    alice = Party.new("1001", set_identity: true, cache_keys: true)
    bob = Party.new("2002", set_identity: true, cache_keys: true)
    begin
      kc = alice.chat.prepare_conversation_key_change(
        ChatXdk::ConversationKeyChangeParams.new(public_keys: [alice.public_key, bob.public_key])
      )
      ck_map = { kc.conversation_key_version => kc.conversation_key }

      repro = "こんにちは https://x.com 😀 https://www.amazon.com"
      u1_start = ChatXdk.code_point_offset_to_utf16(repro, repro.index("https://x.com"))
      u1_end = ChatXdk.code_point_offset_to_utf16(repro, repro.index("https://x.com") + "https://x.com".length)
      u2_start = ChatXdk.code_point_offset_to_utf16(repro, repro.index("https://www.amazon.com"))
      u2_end = ChatXdk.code_point_offset_to_utf16(
        repro,
        repro.index("https://www.amazon.com") + "https://www.amazon.com".length
      )

      sent = alice.chat.encrypt_message(
        ChatXdk::EncryptMessageParams.new(
          conversation_id: "1001:2002",
          text: repro,
          conversation_key: kc.conversation_key,
          conversation_key_version: kc.conversation_key_version,
          entities: [
            ChatXdk::EntityDescriptor.new(u1_start, u1_end, "url"),
            ChatXdk::EntityDescriptor.new(u2_start, u2_end, "url")
          ]
        )
      )
      dec = bob.chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(
          event_b64: sent.event_b64,
          conversation_keys: ck_map,
          signing_keys: [alice.signing_key]
        )
      )
      entities = dec.dig("content", "entities")
      assert_equal 2, entities.length
      assert_equal [6, 19], [entities[0]["start_index"], entities[0]["end_index"]]
      assert_equal [23, 45], [entities[1]["start_index"], entities[1]["end_index"]]

      [
        [-1, 4, "Invalid entity offsets -1..4: offsets count UTF-16 code units of the text, from 0"],
        [5, 3, "Invalid entity offsets 5..3: end is before start"],
        [3, 3, "Invalid entity offsets 3..3: range is empty (start must be less than end)"],
        [20, 21, "Invalid entity offsets 20..21: end (21) splits a UTF-16 surrogate pair"],
        [21, 22, "Invalid entity offsets 21..22: start (21) splits a UTF-16 surrogate pair"],
        [35, 57, "Invalid entity offsets 35..57: end is past the end of the text, which is 45 UTF-16 code units"]
      ].each do |start_i, end_i, expected|
        err = assert_raises(ChatXdk::InvalidInputError) do
          alice.chat.encrypt_message(
            ChatXdk::EncryptMessageParams.new(
              conversation_id: "1001:2002",
              text: repro,
              conversation_key: kc.conversation_key,
              conversation_key_version: kc.conversation_key_version,
              entities: [ChatXdk::EntityDescriptor.new(start_i, end_i, "url")]
            )
          )
        end
        assert_equal expected, err.message
      end
    ensure
      alice.close
      bob.close
    end
  end

  def test_error_document_parsing_and_guesses_remaining
    pin_err = ChatXdk::Error.from_document('{"kind":"invalid_pin","message":"Juicebox error: Invalid PIN: guesses_remaining=4","guesses_remaining":4}')
    assert_instance_of ChatXdk::InvalidPinError, pin_err
    assert_equal :invalid_pin, pin_err.kind
    assert_equal 4, pin_err.guesses_remaining

    jb_err = ChatXdk::Error.from_document('{"kind":"juicebox","message":"realm error"}')
    assert_instance_of ChatXdk::JuiceboxError, jb_err
    assert_equal :juicebox, jb_err.kind
    assert_nil jb_err.guesses_remaining

    int_err = ChatXdk::Error.from_document('{"kind":"internal","message":"boom"}')
    assert_instance_of ChatXdk::Error, int_err
    assert_equal :internal, int_err.kind
  end

  def test_reply_and_reaction_targeting_single_attachment_in_v1
    FeatureServer.open do |server|
      alice_chat = ChatXdk::Chat.send(:new_with_features, nil, server.endpoint, 2000, 300_000)
      bob = Party.new("2002", set_identity: true, cache_keys: true)
      begin
        reg = alice_chat.generate_keypairs.public_key
        alice_chat.set_identity(ChatXdk::SetIdentityParams.new(user_id: "1001", signing_key_version: KEY_VERSION))
        alice_chat.set_cache_keys(true)
        alice_pk = ChatXdk::PublicKeyInput.new(user_id: "1001", identity_public_key: reg.public_key, public_key_version: KEY_VERSION)
        alice_sk = ChatXdk::SigningKeyEntry.new(
          user_id: "1001",
          public_key_version: KEY_VERSION,
          public_key: reg.signing_public_key,
          identity_public_key: reg.public_key,
          identity_public_key_signature: reg.identity_public_key_signature
        )

        kc = alice_chat.prepare_conversation_key_change(
          ChatXdk::ConversationKeyChangeParams.new(public_keys: [alice_pk, bob.public_key])
        )
        ck_map = { kc.conversation_key_version => kc.conversation_key }

        # Wait for v1_send to turn on.
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5.0
        loop do
          probe = alice_chat.encrypt_message(ChatXdk::EncryptMessageParams.new(conversation_id: kc.conversation_id, text: "probe"))
          break if probe.signature_info.signature_version == "10"
          raise "timed out waiting for v1" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

          sleep 0.02
        end

        album = alice_chat.encrypt_message(
          ChatXdk::EncryptMessageParams.new(
            conversation_id: kc.conversation_id,
            text: "album",
            attachments: [
              ChatXdk::AttachmentDescriptor.media(media_hash_key: "mhk-a", width: 10, height: 10, filesize_bytes: 100, filename: "a.jpg", media_type: 1),
              ChatXdk::AttachmentDescriptor.media(media_hash_key: "mhk-b", width: 20, height: 20, filesize_bytes: 200, filename: "b.jpg", media_type: 1)
            ]
          )
        )
        delivered = TestHelpers.delivered_event(album.event_b64, "7777")
        dec_album = bob.chat.decrypt_event(
          ChatXdk::DecryptEventParams.new(event_b64: delivered, conversation_keys: ck_map, signing_keys: [alice_sk])
        )
        att_id = dec_album["attachments"][1]["attachment_id"]
        refute_nil att_id

        rep = alice_chat.encrypt_reply(
          ChatXdk::EncryptReplyParams.new(
            conversation_id: kc.conversation_id,
            text: "second photo",
            reply_to_event: delivered,
            reply_to_attachment_id: att_id
          )
        )
        dec_rep = bob.chat.decrypt_event(
          ChatXdk::DecryptEventParams.new(event_b64: rep.event_b64, conversation_keys: ck_map, signing_keys: [alice_sk])
        )
        assert_equal att_id, dec_rep.dig("content", "replying_to_preview", "replying_to_attachment_id")

        react = alice_chat.encrypt_add_reaction(
          ChatXdk::EncryptReactionParams.new(emoji: "🔥", target_event: delivered, target_attachment_id: att_id)
        )
        dec_react = bob.chat.decrypt_event(
          ChatXdk::DecryptEventParams.new(event_b64: react.event_b64, conversation_keys: ck_map, signing_keys: [alice_sk])
        )
        assert_equal att_id, dec_react.dig("content", "target_attachment_id")
      ensure
        alice_chat.close
        bob.close
      end
    end
  end

  def test_concurrent_calls_on_one_chat_instance
    alice = Party.new("1001", set_identity: true, cache_keys: true)
    bob = Party.new("2002", set_identity: true, cache_keys: true)
    begin
      kc = alice.chat.prepare_conversation_key_change(
        ChatXdk::ConversationKeyChangeParams.new(public_keys: [alice.public_key, bob.public_key])
      )
      ck_map = { kc.conversation_key_version => kc.conversation_key }

      threads = 8.times.map do |i|
        Thread.new do
          5.times do |j|
            text = "msg-#{i}-#{j}"
            p = alice.chat.encrypt_message(ChatXdk::EncryptMessageParams.new(conversation_id: kc.conversation_id, text: text))
            ev = bob.chat.decrypt_event(
              ChatXdk::DecryptEventParams.new(event_b64: p.event_b64, conversation_keys: ck_map, signing_keys: [alice.signing_key])
            )
            assert_equal text, ev.dig("content", "text")
          end
        end
      end
      threads.each(&:join)
    ensure
      alice.close
      bob.close
    end
  end

  def test_extract_entities_auto_entities_and_reply_to_events
    extracted = ChatXdk.extract_entities("😂 @alice see https://x.com #news $AAPL bob@x.com")
    assert_equal 5, extracted.length
    assert_equal [3, 9, "mention"], [extracted[0].start, extracted[0].end, extracted[0].entity_type]
    assert_equal [14, 27, "url"], [extracted[1].start, extracted[1].end, extracted[1].entity_type]
    assert_equal [28, 33, "hashtag"], [extracted[2].start, extracted[2].end, extracted[2].entity_type]
    assert_equal [34, 39, "cashtag"], [extracted[3].start, extracted[3].end, extracted[3].entity_type]
    assert_equal [40, 49, "email"], [extracted[4].start, extracted[4].end, extracted[4].entity_type]

    alice = Party.new("1001", set_identity: true, cache_keys: true)
    bob = Party.new("2002", set_identity: true, cache_keys: true)
    begin
      kc = alice.chat.prepare_conversation_key_change(
        ChatXdk::ConversationKeyChangeParams.new(public_keys: [alice.public_key, bob.public_key])
      )
      ck_map = { kc.conversation_key_version => kc.conversation_key }
      skeys = [alice.signing_key, bob.signing_key]

      # Unset entities auto-extracts; explicit [] sends none.
      auto_msg = alice.chat.encrypt_message(
        ChatXdk::EncryptMessageParams.new(conversation_id: kc.conversation_id, text: "hi @bob visit https://x.com")
      )
      dec_auto = bob.chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(event_b64: auto_msg.event_b64, conversation_keys: ck_map, signing_keys: skeys)
      )
      assert_equal 2, dec_auto.dig("content", "entities").length

      empty_msg = alice.chat.encrypt_message(
        ChatXdk::EncryptMessageParams.new(
          conversation_id: kc.conversation_id,
          text: "hi @bob visit https://x.com",
          entities: []
        )
      )
      dec_empty = bob.chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(event_b64: empty_msg.event_b64, conversation_keys: ck_map, signing_keys: skeys)
      )
      assert_nil dec_empty.dig("content", "entities")

      # Edit auto-extracts when unset and clears when []; reply_to_events picks latest edit.
      prepend_seq = lambda do |b64, seq|
        raw = Base64.strict_decode64(b64)
        header = [11, 1, seq.bytesize].pack("CnN") + seq.b
        Base64.strict_encode64(header + raw)
      end
      orig_seq = prepend_seq.call(auto_msg.event_b64, "100")
      edit1 = alice.chat.encrypt_edit(
        ChatXdk::EncryptEditParams.new(target_event: orig_seq, updated_text: "first edit")
      )
      edit2 = alice.chat.encrypt_edit(
        ChatXdk::EncryptEditParams.new(target_event: orig_seq, updated_text: "final @alice https://x.com")
      )
      dec_edit2 = bob.chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(event_b64: edit2.event_b64, conversation_keys: ck_map, signing_keys: skeys)
      )
      assert_equal 2, dec_edit2.dig("content", "entities").length

      clear_edit = alice.chat.encrypt_edit(
        ChatXdk::EncryptEditParams.new(target_event: orig_seq, updated_text: "cleared @alice", entities: [])
      )
      dec_clear = bob.chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(event_b64: clear_edit.event_b64, conversation_keys: ck_map, signing_keys: skeys)
      )
      assert_nil dec_clear.dig("content", "entities")

      reply = bob.chat.encrypt_reply(
        ChatXdk::EncryptReplyParams.new(
          conversation_id: kc.conversation_id,
          text: "replying @alice",
          reply_to_events: [prepend_seq.call(edit2.event_b64, "102"), orig_seq, prepend_seq.call(edit1.event_b64, "101")],
          conversation_key: kc.conversation_key,
          conversation_key_version: kc.conversation_key_version
        )
      )
      dec_reply = alice.chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(event_b64: reply.event_b64, conversation_keys: ck_map, signing_keys: skeys)
      )
      assert_equal "Valid", dec_reply["reply_preview_validation"]
      assert_equal 1, dec_reply.dig("content", "entities").length
      assert_equal "final @alice https://x.com", dec_reply.dig("content", "replying_to_preview", "message_text")
    ensure
      alice.close
      bob.close
    end
  end
end
