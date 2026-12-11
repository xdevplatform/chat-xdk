# frozen_string_literal: true

require_relative "test_helper"

class KeyCacheTest < Minitest::Test
  include TestHelpers

  AVATAR_URL = "https://ton.x.com/xchat_media/g900/avatar"

  def send_version(party)
    party.chat.encrypt_message(
      ChatXdk::EncryptMessageParams.new(conversation_id: GROUP, text: "hello")
    ).conversation_key_version
  end

  def assert_no_cached_key(party)
    err = assert_raises(ChatXdk::InvalidStateError) { send_version(party) }
    assert_equal :invalid_state, err.kind
    assert_includes err.message, "no cached conversation key for '#{GROUP}'"
  end

  def newer_key_change(signer, members, older)
    change = KeyChange.new(signer, members, GROUP)
    change = KeyChange.new(signer, members, GROUP) while change.version.to_i <= older.version.to_i
    change
  end

  def test_decrypt_events_and_decrypt_event_populate_key_cache_when_enabled
    admin = Party.new("6001", set_identity: true, cache_keys: true)
    member = Party.new("6002", set_identity: true, cache_keys: true)
    begin
      kc1 = KeyChange.new(admin, [admin, member], GROUP)
      msg1 = TestHelpers.sent_message(admin, GROUP, kc1, "first", sequence_id: "1001")

      member.chat.set_signing_keys([admin.signing_key])
      batch = member.chat.decrypt_events(ChatXdk::DecryptEventsParams.new(events: [kc1.event_b64, msg1]))
      assert_empty batch.errors
      assert_equal kc1.version, send_version(member)

      # Decrypt a single follow-up message using only cached keys and stored signing keys.
      msg2 = TestHelpers.sent_message(admin, GROUP, kc1, "second", sequence_id: "1002")
      ev2 = member.chat.decrypt_event(ChatXdk::DecryptEventParams.new(event_b64: msg2))
      assert_equal "Message", ev2["type"]
      assert_equal "second", ev2.dig("content", "text")
      assert_equal true, ev2["verified"]

      # Single-event KeyChange also updates the cache while preserving older versions.
      kc2 = newer_key_change(admin, [admin, member], kc1)
      kc2_ev = member.chat.decrypt_event(ChatXdk::DecryptEventParams.new(event_b64: kc2.event_b64))
      assert_equal "KeyChange", kc2_ev["type"]
      assert_equal true, kc2_ev["verified"]
      assert_equal kc2.version, send_version(member)

      # Message under older kc1 still decrypts from cache.
      ev1_again = member.chat.decrypt_event(ChatXdk::DecryptEventParams.new(event_b64: msg1))
      assert_equal "first", ev1_again.dig("content", "text")

      # Disabling key cache clears it.
      member.chat.set_cache_keys(false)
      assert_no_cached_key(member)
    ensure
      admin.close
      member.close
    end
  end

  def test_prepare_calls_cache_their_key_and_avatar_title_description_and_files_use_it
    admin = Party.new("6001", set_identity: true, cache_keys: true)
    member = Party.new("6002", set_identity: true, cache_keys: true)
    joiner = Party.new("6003", set_identity: true)
    begin
      both = [admin.public_key, member.public_key]

      # Group create caches key.
      created = admin.chat.prepare_group_create(
        ChatXdk::GroupCreateParams.new(public_keys: both, conversation_id: GROUP, member_ids: %w[6001 6002], admin_ids: ["6001"])
      )
      assert_equal created.conversation_key_version, send_version(admin)

      # Group title, description, and avatar changes read the cached key when omitted.
      title_res = admin.chat.prepare_group_title_change(
        ChatXdk::GroupTitleChangeParams.new(conversation_id: GROUP, new_title: "Cached Title")
      )
      assert_equal created.conversation_key_version, title_res.conversation_key_version
      assert_equal "Cached Title", admin.chat.decrypt(title_res.encrypted_value, created.conversation_key)

      desc_res = admin.chat.prepare_group_description_change(
        ChatXdk::GroupDescriptionChangeParams.new(conversation_id: GROUP, new_description: "Cached Desc")
      )
      assert_equal created.conversation_key_version, desc_res.conversation_key_version
      assert_equal "Cached Desc", admin.chat.decrypt(desc_res.encrypted_value, created.conversation_key)

      avatar_res = admin.chat.prepare_group_avatar_change(
        ChatXdk::GroupAvatarChangeParams.new(conversation_id: GROUP, new_avatar_url: AVATAR_URL)
      )
      sig = avatar_res.action_signatures.first
      expected_payload = "GroupChangeEvent.GroupAvatarUrlChange,#{sig.message_id},6001,#{GROUP},#{created.conversation_key_version},#{AVATAR_URL},signature_version=10"
      assert TestHelpers.signs?(admin.chat, sig, expected_payload)

      # Encrypt/decrypt file + incremental file_encryptor/file_decryptor using cache.
      plaintext = "cached file bytes".b
      enc_size = ChatXdk.encrypted_file_size(plaintext.bytesize)
      msg = admin.chat.encrypt_message(
        ChatXdk::EncryptMessageParams.new(
          conversation_id: GROUP,
          text: "photo",
          attachments: [
            ChatXdk::AttachmentDescriptor.media(
              media_hash_key: "mhk-cache-1",
              width: 10,
              height: 10,
              filesize_bytes: enc_size,
              filename: "pic.png",
              media_type: 1
            )
          ]
        )
      )
      encrypted = admin.chat.encrypt_file(
        ChatXdk::EncryptFileParams.new(file: plaintext, event_b64: msg.event_b64, media_hash_key: "mhk-cache-1")
      )
      decrypted = admin.chat.decrypt_file(
        ChatXdk::DecryptFileParams.new(encrypted: encrypted, event_b64: msg.event_b64, media_hash_key: "mhk-cache-1")
      )
      assert_equal plaintext, decrypted

      streamed = admin.chat.file_decryptor(
        ChatXdk::FileDecryptorParams.new(event_b64: msg.event_b64, media_hash_key: "mhk-cache-1")
      ) { |d| d.push(encrypted) + d.finish }
      assert_equal plaintext, streamed

      # Members add & members remove also update the cached key.
      added = admin.chat.prepare_group_members_change(
        ChatXdk::GroupMembersChangeParams.new(
          public_keys: [admin.public_key, member.public_key, joiner.public_key],
          conversation_id: GROUP,
          new_member_ids: ["6003"],
          current_member_ids: %w[6001 6002],
          current_admin_ids: ["6001"],
          current_pending_member_ids: []
        )
      )
      assert_equal added.conversation_key_version, send_version(admin)

      removed = admin.chat.prepare_group_members_remove(
        ChatXdk::GroupMembersRemoveParams.new(public_keys: both, conversation_id: GROUP, user_ids: ["6003"])
      )
      assert_equal removed.conversation_key_version, send_version(admin)
    ensure
      admin.close
      member.close
      joiner.close
    end
  end

  def test_add_signing_keys_keeps_existing_keys_while_set_replaces_them
    alice = Party.new("6011", set_identity: true)
    bob = Party.new("6012", set_identity: true)
    reader = Party.new("6013", set_identity: true, cache_keys: true)
    begin
      kc = KeyChange.new(alice, [alice, bob, reader], GROUP)
      m_alice = TestHelpers.sent_message(alice, GROUP, kc, "from alice", sequence_id: "1")
      m_bob = TestHelpers.sent_message(bob, GROUP, kc, "from bob", sequence_id: "2")

      reader.chat.set_signing_keys([alice.signing_key])
      reader.chat.add_signing_keys([bob.signing_key])

      batch = reader.chat.decrypt_events(ChatXdk::DecryptEventsParams.new(events: [kc.event_b64, m_alice, m_bob]))
      assert_empty batch.errors
      texts = batch.events.select { |e| e.event["type"] == "Message" }.map { |e| e.event.dig("content", "text") }
      assert_equal ["from alice", "from bob"], texts

      # set_signing_keys replaces the store (drops alice's key).
      reader.chat.set_signing_keys([bob.signing_key])
      assert_raises(ChatXdk::VerificationError) do
        reader.chat.decrypt_event(ChatXdk::DecryptEventParams.new(event_b64: m_alice))
      end
    ensure
      alice.close
      bob.close
      reader.close
    end
  end
end
