# frozen_string_literal: true

require_relative "test_helper"

class PublicKeyTest < Minitest::Test
  include TestHelpers

  def records_of(*parties)
    parties.each_with_object({}) { |p, h| h[p.user_id] = [p.record] }
  end

  def make_directory(*parties)
    known = records_of(*parties)
    calls = []
    resolver = lambda do |user_ids|
      calls << user_ids.dup
      user_ids.each_with_object({}) { |id, out| out[id] = known[id] if known.key?(id) }
    end
    [resolver, calls]
  end

  def with_page
    admin = Party.new("5001")
    member = Party.new("5002")
    bot = Party.new("5003", set_identity: true)
    change = KeyChange.new(admin, [admin, member, bot], GROUP)
    events = [change.event_b64, TestHelpers.sent_message(member, GROUP, change, "hello group")]
    yield(admin, member, bot, change, events)
  ensure
    admin&.close
    member&.close
    bot&.close
  end

  def texts_of(result)
    result.events.select { |d| d.event["type"] == "Message" }.map { |d| d.event.dig("content", "text") }
  end

  def recipients(prepared)
    prepared.conversation_participant_keys.map(&:user_id).sort
  end

  def keyless_prepares
    both = %w[5001 5002]
    [
      [
        "group create",
        GROUP,
        both,
        ->(c) { c.prepare_group_create(ChatXdk::GroupCreateParams.new(conversation_id: GROUP, member_ids: both, admin_ids: ["5001"])) }
      ],
      [
        "group members change",
        GROUP,
        %w[5001 5002 5004],
        lambda do |c|
          c.prepare_group_members_change(
            ChatXdk::GroupMembersChangeParams.new(
              conversation_id: GROUP,
              new_member_ids: ["5004"],
              current_member_ids: both,
              current_admin_ids: ["5001"],
              current_pending_member_ids: []
            )
          )
        end
      ],
      [
        "group members remove",
        GROUP,
        both,
        lambda do |c|
          c.prepare_group_members_remove(
            ChatXdk::GroupMembersRemoveParams.new(
              conversation_id: GROUP,
              user_ids: ["5004"],
              remaining_member_ids: both
            )
          )
        end
      ],
      [
        "key change",
        GROUP,
        both,
        ->(c) { c.prepare_conversation_key_change(ChatXdk::ConversationKeyChangeParams.new(conversation_id: GROUP, member_ids: both)) }
      ],
      [
        "one-to-one key change",
        "5001:5002",
        both,
        ->(c) { c.prepare_conversation_key_change(ChatXdk::ConversationKeyChangeParams.new(conversation_id: "5002")) }
      ]
    ]
  end

  def test_decrypt_events_reports_missing_signing_keys
    with_page do |_admin, member, bot, _change, events|
      result = bot.chat.decrypt_events(ChatXdk::DecryptEventsParams.new(events: events))
      assert_empty result.events
      assert_equal %w[0 1], result.missing_signing_keys.keys.sort
      assert_equal "5001", result.missing_signing_keys["0"].user_id
      assert_equal KEY_VERSION, result.missing_signing_keys["0"].public_key_version
      assert_equal "5002", result.missing_signing_keys["1"].user_id
      assert_equal %w[5001 5002], bot.chat.missing_public_keys(result)

      # Not repeated immediately while still missing.
      assert_empty bot.chat.missing_public_keys(result)

      # With member's key passed, only admin's is missing.
      result = bot.chat.decrypt_events(
        ChatXdk::DecryptEventsParams.new(events: events, signing_keys: [member.signing_key])
      )
      assert_equal ["0"], result.missing_signing_keys.keys
      assert_equal "5001", result.missing_signing_keys["0"].user_id
    end
  end

  def test_add_public_keys_stores_api_records
    with_page do |admin, member, bot, _change, events|
      # Numeric public_key_version + extra X API fields are accepted.
      admin_rec = ChatXdk::PublicKeyRecord.from_h(
        "public_key_version" => KEY_VERSION,
        "public_key" => admin.signing_key.identity_public_key,
        "signing_public_key" => admin.signing_key.public_key,
        "identity_public_key_signature" => admin.signing_key.identity_public_key_signature,
        "juicebox_config" => { "max_guess_count" => 20, "token_map" => [] }
      )
      member_raw = {
        "public_key_version" => KEY_VERSION.to_i,
        "public_key" => member.signing_key.identity_public_key,
        "signing_public_key" => member.signing_key.public_key,
        "identity_public_key_signature" => member.signing_key.identity_public_key_signature
      }

      bot.chat.add_public_keys(nil)
      bot.chat.add_public_keys({})
      assert_empty bot.chat.decrypt_events(ChatXdk::DecryptEventsParams.new(events: events)).events

      # Incomplete record is ignored.
      partial = ChatXdk::PublicKeyRecord.new(
        public_key_version: KEY_VERSION,
        public_key: admin.signing_key.identity_public_key,
        signing_public_key: "",
        identity_public_key_signature: admin.signing_key.identity_public_key_signature
      )
      bot.chat.add_public_keys("5001" => [partial])
      assert_empty bot.chat.decrypt_events(ChatXdk::DecryptEventsParams.new(events: events)).events

      bot.chat.add_public_keys("5001" => [admin_rec], "5002" => [member_raw])
      result = bot.chat.decrypt_events(ChatXdk::DecryptEventsParams.new(events: events))
      assert_empty result.errors
      assert_empty result.missing_signing_keys
      assert_equal ["hello group"], texts_of(result)
    end
  end

  def test_decrypt_events_fetches_missing_keys_through_resolver
    with_page do |admin, member, bot, change, events|
      resolver, calls = make_directory(admin, member)
      bot.chat.set_resolve_public_keys(resolver)

      # Explicit signing_keys bypass the resolver.
      passed = bot.chat.decrypt_events(
        ChatXdk::DecryptEventsParams.new(events: events, signing_keys: [member.signing_key])
      )
      assert_equal ["0"], passed.missing_signing_keys.keys
      assert_empty calls

      # Without signing_keys, resolver runs once and decrypt succeeds.
      result = bot.chat.decrypt_events(ChatXdk::DecryptEventsParams.new(events: events))
      assert_empty result.errors
      assert_equal ["hello group"], texts_of(result)
      assert_equal [%w[5001 5002]], calls

      # Setting a resolver turned the key cache on.
      send_ver = bot.chat.encrypt_message(
        ChatXdk::EncryptMessageParams.new(conversation_id: GROUP, text: "hi")
      ).conversation_key_version
      assert_equal change.version, send_ver

      # Second call uses stored keys without calling resolver again.
      result2 = bot.chat.decrypt_events(ChatXdk::DecryptEventsParams.new(events: events))
      assert_equal ["hello group"], texts_of(result2)
      assert_equal 1, calls.size

      # Removing resolver leaves key cache on.
      bot.chat.set_resolve_public_keys(nil)
      send_ver2 = bot.chat.encrypt_message(
        ChatXdk::EncryptMessageParams.new(conversation_id: GROUP, text: "hi again")
      ).conversation_key_version
      assert_equal change.version, send_ver2
    end
  end

  def test_resolver_is_not_called_again_for_unfound_key
    with_page do |admin, _member, bot, _change, events|
      resolver, calls = make_directory(admin)
      bot.chat.set_resolve_public_keys(resolver)

      result = bot.chat.decrypt_events(ChatXdk::DecryptEventsParams.new(events: events))
      assert_equal ["1"], result.missing_signing_keys.keys
      assert_equal "5002", result.missing_signing_keys["1"].user_id
      assert_equal [%w[5001 5002]], calls

      result2 = bot.chat.decrypt_events(ChatXdk::DecryptEventsParams.new(events: events))
      assert_equal ["1"], result2.missing_signing_keys.keys
      assert_equal 1, calls.size
    end
  end

  def test_resolver_returning_nil_leaves_keys_missing
    with_page do |_admin, _member, bot, _change, events|
      bot.chat.set_resolve_public_keys { |_ids| nil }
      result = bot.chat.decrypt_events(ChatXdk::DecryptEventsParams.new(events: events))
      assert_empty result.events
      assert_equal %w[0 1], result.missing_signing_keys.keys.sort
    end
  end

  def test_invalid_resolver_raises_type_error
    ChatXdk::Chat.open do |chat|
      assert_raises(TypeError) { chat.set_resolve_public_keys("not-callable") }
    end
  end

  def test_resolver_exception_propagates_to_caller
    failure = RuntimeError.new("the directory is down")
    failing = ->(_ids) { raise failure }

    with_page do |_admin, _member, bot, _change, events|
      bot.chat.set_resolve_public_keys(failing)
      err = assert_raises(RuntimeError) do
        bot.chat.decrypt_events(ChatXdk::DecryptEventsParams.new(events: events))
      end
      assert_same failure, err
    end

    keyless_prepares.each do |name, _cid, _members, fn|
      admin = Party.new("5001", set_identity: true)
      begin
        admin.chat.set_resolve_public_keys(failing)
        err = assert_raises(RuntimeError, name) { fn.call(admin.chat) }
        assert_same failure, err, name
      ensure
        admin.close
      end
    end
  end

  def test_prepare_calls_take_public_keys_from_store_and_report_missing
    admin = Party.new("5001", set_identity: true)
    member = Party.new("5002")
    joiner = Party.new("5004")
    begin
      admin.chat.add_public_keys(records_of(admin))
      keyless_prepares.each do |name, _cid, _members, fn|
        err = assert_raises(ChatXdk::InvalidInputError, name) { fn.call(admin.chat) }
        assert_equal :invalid_input, err.kind
        assert_includes err.message, "no public keys are stored for user(s) 5002", name
      end

      admin.chat.add_public_keys(records_of(admin, member, joiner))
      keyless_prepares.each do |name, cid, members, fn|
        prepared = fn.call(admin.chat)
        assert_equal cid, prepared.conversation_id, name
        assert_equal members, recipients(prepared), name
      end
    ensure
      admin.close
      member.close
      joiner.close
    end
  end

  def test_resolver_supplies_public_keys_for_keyless_prepares
    member = Party.new("5002")
    joiner = Party.new("5004")
    begin
      keyless_prepares.each do |name, _cid, members, fn|
        admin = Party.new("5001", set_identity: true)
        begin
          resolver, calls = make_directory(admin, member, joiner)
          admin.chat.set_resolve_public_keys(resolver)

          prepared = fn.call(admin.chat)
          assert_equal members, recipients(prepared), name
          assert_equal [members], calls, name

          # Cached now — no second lookup.
          fn.call(admin.chat)
          assert_equal 1, calls.size, name
        ensure
          admin.close
        end
      end
    ensure
      member.close
      joiner.close
    end
  end

  def test_resolver_is_not_called_when_prepare_passes_public_keys
    admin = Party.new("5001", set_identity: true)
    member = Party.new("5002")
    joiner = Party.new("5004")
    begin
      resolver, calls = make_directory(admin, member, joiner)
      admin.chat.set_resolve_public_keys(resolver)
      both = [admin.public_key, member.public_key]

      created = admin.chat.prepare_group_create(
        ChatXdk::GroupCreateParams.new(public_keys: both, conversation_id: GROUP, member_ids: %w[5001 5002], admin_ids: ["5001"])
      )
      assert_equal %w[5001 5002], recipients(created)
      admin.chat.prepare_group_members_change(
        ChatXdk::GroupMembersChangeParams.new(
          public_keys: [admin.public_key, member.public_key, joiner.public_key],
          conversation_id: GROUP,
          new_member_ids: ["5004"],
          current_member_ids: %w[5001 5002],
          current_admin_ids: ["5001"],
          current_pending_member_ids: []
        )
      )
      admin.chat.prepare_group_members_remove(
        ChatXdk::GroupMembersRemoveParams.new(public_keys: both, conversation_id: GROUP, user_ids: ["5004"])
      )
      admin.chat.prepare_conversation_key_change(
        ChatXdk::ConversationKeyChangeParams.new(public_keys: both, conversation_id: GROUP)
      )

      assert_empty calls
    ensure
      admin.close
      member.close
      joiner.close
    end
  end

  def test_connected_apps_are_kept_and_encrypted_on_conversation_key_change
    admin = Party.new("5001", set_identity: true)
    member = Party.new("5002")
    app_owner = Party.new("9001")
    fresh = Party.new("5001", set_identity: true)
    begin
      app = ChatXdk::ConnectedApp.new(
        client_app_id: "app-1",
        owner_id: app_owner.user_id,
        public_key: app_owner.signing_key.identity_public_key,
        public_key_version: KEY_VERSION,
        signing_public_key: app_owner.signing_key.public_key,
        identity_public_key_signature: app_owner.signing_key.identity_public_key_signature
      )
      member_record = ChatXdk::PublicKeyRecord.new(
        public_key_version: member.signing_key.public_key_version,
        public_key: member.signing_key.identity_public_key,
        signing_public_key: member.signing_key.public_key,
        identity_public_key_signature: member.signing_key.identity_public_key_signature,
        connected_apps: [app],
        connected_apps_version: "3",
        connected_apps_binding_signature: "apps-sig"
      )
      admin.chat.add_public_keys(admin.user_id => [admin.record], member.user_id => [member_record])

      created = admin.chat.prepare_group_create(
        ChatXdk::GroupCreateParams.new(conversation_id: GROUP, member_ids: %w[5001 5002], admin_ids: ["5001"])
      )
      assert_empty created.connected_app_conversation_keys

      rotated = admin.chat.prepare_conversation_key_change(
        ChatXdk::ConversationKeyChangeParams.new(public_keys: [admin.public_key, member.public_key])
      )
      assert_equal ["9001"], rotated.connected_app_conversation_keys.map(&:user_id)
      ckey = app_owner.chat.decrypt_conversation_key(
        rotated.connected_app_conversation_keys.first.encrypted_conversation_key
      )
      assert_equal rotated.conversation_key, ckey

      member_opted_out = ChatXdk::PublicKeyInput.new(
        user_id: member.public_key.user_id,
        identity_public_key: member.public_key.identity_public_key,
        public_key_version: member.public_key.public_key_version,
        connected_apps: []
      )
      opted_out = admin.chat.prepare_conversation_key_change(
        ChatXdk::ConversationKeyChangeParams.new(public_keys: [admin.public_key, member_opted_out])
      )
      assert_empty opted_out.connected_app_conversation_keys

      member_with_apps = ChatXdk::PublicKeyInput.new(
        user_id: member.public_key.user_id,
        identity_public_key: member.public_key.identity_public_key,
        public_key_version: member.public_key.public_key_version,
        connected_apps: [app]
      )
      direct = fresh.chat.prepare_conversation_key_change(
        ChatXdk::ConversationKeyChangeParams.new(public_keys: [admin.public_key, member_with_apps])
      )
      assert_equal ["9001"], direct.connected_app_conversation_keys.map(&:user_id)

      assert_equal "5001-5002", rotated.rest_conversation_id
      refute rotated.request_body.key?("conversation_key")
      assert_equal "9001", rotated.request_body.dig("connected_app_conversation_keys", 0, "user_id")

      bad_app = ChatXdk::ConnectedApp.new(
        client_app_id: "app-1",
        owner_id: app_owner.user_id,
        public_key: app_owner.signing_key.identity_public_key,
        public_key_version: KEY_VERSION,
        signing_public_key: app_owner.signing_key.public_key,
        identity_public_key_signature: "AAAA"
      )
      member_with_bad_app = ChatXdk::PublicKeyInput.new(
        user_id: member.public_key.user_id,
        identity_public_key: member.public_key.identity_public_key,
        public_key_version: member.public_key.public_key_version,
        connected_apps: [bad_app]
      )
      skipped = fresh.chat.prepare_conversation_key_change(
        ChatXdk::ConversationKeyChangeParams.new(public_keys: [admin.public_key, member_with_bad_app])
      )
      assert_empty skipped.connected_app_conversation_keys
      assert_equal 1, skipped.skipped_connected_apps.length
      assert_equal "app-1", skipped.skipped_connected_apps.first.client_app_id
      refute_empty skipped.skipped_connected_apps.first.reason

      app_owner.chat.set_identity(
        ChatXdk::SetIdentityParams.new(
          user_id: app_owner.user_id,
          signing_key_version: KEY_VERSION,
          client_app_id: "app-1"
        )
      )
      missing_err = assert_raises(ChatXdk::InvalidInputError) do
        app_owner.chat.encrypt_message(
          ChatXdk::EncryptMessageParams.new(
            conversation_id: rotated.conversation_id,
            text: "missing keys",
            conversation_key: ckey,
            conversation_key_version: rotated.conversation_key_version
          )
        )
      end
      assert_equal :invalid_input, missing_err.kind

      directory = { admin.user_id => [admin.record], member.user_id => [member_record] }
      app_owner.chat.set_resolve_public_keys do |ids|
        ids.each_with_object({}) { |id, out| out[id] = directory[id] if directory.key?(id) }
      end
      sent = app_owner.chat.encrypt_message(
        ChatXdk::EncryptMessageParams.new(
          conversation_id: rotated.conversation_id,
          text: "hello from connected app",
          conversation_key: ckey,
          conversation_key_version: rotated.conversation_key_version
        )
      )
      assert_equal "5001-5002", sent.rest_conversation_id
      assert_equal sent.message_id, sent.request_body["message_id"]
      decrypted = admin.chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(
          event_b64: sent.event_b64,
          conversation_keys: { rotated.conversation_key_version => ckey }
        )
      )
      assert_equal true, decrypted["verified"]
      assert_equal member.user_id, decrypted["sender_id"]
      assert_equal "hello from connected app", decrypted.dig("content", "text")

      read_action = app_owner.chat.prepare_mark_conversation_read(
        ChatXdk::MarkConversationReadParams.new(
          conversation_id: rotated.conversation_id,
          seen_until_sequence_id: "2011626338877079553"
        )
      )
      assert_equal "5001-5002", read_action.rest_conversation_id
      assert_equal 1, read_action.request_body["action_signatures"].length
      sig = read_action.action_signatures.first.message_event_signature
      refute_nil sig.third_party_app_signature
      assert_equal "app-1", sig.third_party_app_signature.client_application_id
      assert_equal app_owner.user_id, sig.third_party_app_signature.owner_user_id
      refute_empty sig.third_party_app_signature.signature
      refute_empty sig.third_party_app_signature.signature_version
      refute_empty sig.third_party_app_signature.public_key_version
      assert_empty sig.signature
      assert_empty sig.signature_version
      assert_empty sig.public_key_version
      assert_empty sig.signing_public_key
      assert_equal ["third_party_app_signature"], sig.to_h.keys
      body_sig = read_action.request_body["action_signatures"].first["message_event_signature"]
      assert_equal ["third_party_app_signature"], body_sig.keys
      refute body_sig["third_party_app_signature"].key?("signing_public_key")

      unauth_err = assert_raises(ChatXdk::InvalidInputError) do
        app_owner.chat.encrypt_message(
          ChatXdk::EncryptMessageParams.new(
            conversation_id: rotated.conversation_id,
            text: "bad",
            sender_id: admin.user_id,
            conversation_key: ckey,
            conversation_key_version: rotated.conversation_key_version
          )
        )
      end
      assert_equal :invalid_input, unauth_err.kind

      group_err = assert_raises(ChatXdk::InvalidInputError) do
        app_owner.chat.encrypt_message(
          ChatXdk::EncryptMessageParams.new(
            conversation_id: GROUP,
            text: "bad",
            conversation_key: ckey,
            conversation_key_version: rotated.conversation_key_version
          )
        )
      end
      assert_equal :invalid_input, group_err.kind

      app_kc = app_owner.chat.prepare_conversation_key_change(
        ChatXdk::ConversationKeyChangeParams.new(public_keys: [admin.public_key, member.public_key])
      )
      assert_equal "5001:5002", app_kc.conversation_id
      refute_nil app_kc.action_signatures.first.message_event_signature.third_party_app_signature

      [
        app_owner.chat.prepare_message_delete(
          ChatXdk::MessageDeleteParams.new(conversation_id: rotated.conversation_id, sequence_ids: ["10"], delete_for_all: true)
        ),
        app_owner.chat.prepare_message_ttl_change(
          ChatXdk::MessageTtlChangeParams.new(conversation_id: rotated.conversation_id, ttl_msec: 86_400_000)
        ),
        app_owner.chat.prepare_message_ttl_remove(
          ChatXdk::MessageTtlRemoveParams.new(conversation_id: rotated.conversation_id)
        ),
        app_owner.chat.prepare_conversation_mute(
          ChatXdk::ConversationMuteParams.new(conversation_id: rotated.conversation_id, muted: true)
        ),
        app_owner.chat.prepare_screen_capture(
          ChatXdk::ScreenCaptureParams.new(conversation_id: rotated.conversation_id, change: ChatXdk::ScreenCaptureChange::BLOCKING_ENABLED)
        ),
        app_owner.chat.prepare_conversation_archive(
          ChatXdk::ConversationArchiveParams.new(conversation_id: rotated.conversation_id, archived: true)
        ),
        app_owner.chat.prepare_conversation_delete(
          ChatXdk::ConversationDeleteParams.new(conversation_id: rotated.conversation_id)
        )
      ].each do |action|
        assert_equal "5001-5002", action.rest_conversation_id
        refute_nil action.action_signatures.first.message_event_signature.third_party_app_signature
      end

      direct_conv_del = admin.chat.prepare_conversation_delete(
        ChatXdk::ConversationDeleteParams.new(conversation_id: rotated.conversation_id)
      )
      assert_equal "5001-5002", direct_conv_del.rest_conversation_id
      assert_nil direct_conv_del.action_signatures.first.message_event_signature.third_party_app_signature

      group_kc = app_owner.chat.prepare_conversation_key_change(
        ChatXdk::ConversationKeyChangeParams.new(conversation_id: GROUP, public_keys: [admin.public_key, member.public_key])
      )
      assert_equal GROUP, group_kc.conversation_id
      assert_empty(group_kc.connected_app_conversation_keys || [])
      refute_nil group_kc.action_signatures.first.message_event_signature.third_party_app_signature

      group_leave = app_owner.chat.prepare_group_leave(
        ChatXdk::GroupLeaveParams.new(conversation_id: GROUP, sender_id: member.user_id)
      )
      assert_equal GROUP, group_leave.rest_conversation_id
      refute_nil group_leave.action_signatures.first.message_event_signature.third_party_app_signature

      [
        -> { app_owner.chat.prepare_message_delete(ChatXdk::MessageDeleteParams.new(conversation_id: GROUP, sequence_ids: ["10"], delete_for_all: true)) },
        -> { app_owner.chat.prepare_conversation_archive(ChatXdk::ConversationArchiveParams.new(conversation_id: GROUP, archived: true)) },
        -> { app_owner.chat.prepare_conversation_delete(ChatXdk::ConversationDeleteParams.new(conversation_id: GROUP)) }
      ].each do |call|
        err = assert_raises(ChatXdk::InvalidInputError, &call)
        assert_equal :invalid_input, err.kind
      end

      join_action = admin.chat.prepare_group_join_request(
        ChatXdk::GroupJoinRequestParams.new(conversation_id: GROUP, token: "AbCdEf1234")
      )
      assert_equal "AbCdEf1234", join_action.request_body["token"]

      wrong_business = assert_raises(ChatXdk::InvalidInputError) do
        admin.chat.encrypt_message(
          ChatXdk::EncryptMessageParams.new(
            conversation_id: "5002:5003",
            text: "not my chat",
            conversation_key: ckey,
            conversation_key_version: rotated.conversation_key_version
          )
        )
      end
      assert_equal :invalid_input, wrong_business.kind
    ensure
      admin.close
      member.close
      app_owner.close
      fresh.close
    end
  end
end
