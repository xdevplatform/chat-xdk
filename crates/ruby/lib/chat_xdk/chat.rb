# frozen_string_literal: true

require "json"

module ChatXdk
  # The main X Chat encryption SDK (Ruby FFI -> chat_xdk_ffi).
  #
  # Wraps chat-xdk-core for key generation, Juicebox key storage, conversation
  # key management, event decryption, message/file encryption, and signed group
  # actions. Always {#close} an instance when finished (or use {Chat.open}) to
  # release native resources and wipe private keys from memory.
  #
  # Methods on one Chat instance are thread-safe and may be called concurrently.
  class Chat
    # Internal refcounted handle state shared with the GC finalizer so an
    # explicit {#close} never races an in-flight call or double-frees.
    HandleState = Struct.new(:handle, :closed, :in_flight, :mutex)
    private_constant :HandleState

    # Create a Chat instance, yield it to the block, and ensure {#close}.
    # Without a block, returns the new Chat instance.
    #
    # @param juicebox_config_json [String, nil]
    # @return [Chat, Object]
    def self.open(juicebox_config_json = nil)
      chat = new(juicebox_config_json)
      return chat unless block_given?

      begin
        yield(chat)
      ensure
        chat.close
      end
    end

    # @api private
    def self.finalizer_for(state)
      proc do
        h = nil
        state.mutex.synchronize do
          if !state.closed && state.in_flight == 0
            state.closed = true
            h = state.handle
            state.handle = nil
          else
            state.closed = true
          end
        end
        Native.chat_xdk_free(h) if h && !h.null?
      end
    end
    private_class_method :finalizer_for

    # Internal factory for feature-switch tests; not public API.
    def self.new_with_features(juicebox_config_json, endpoint, timeout_ms, refresh_ms)
      chat = allocate
      chat.send(:initialize_internal, juicebox_config_json, endpoint, timeout_ms, refresh_ms)
      chat
    end
    private_class_method :new_with_features

    # Create a Chat SDK instance.
    #
    # Pass no argument (or nil) for a chat without a Juicebox config, which
    # manages its keys via {#import_keys} and {#generate_keypairs} or receives
    # its config later via {#update_config}. Pass the Juicebox configuration
    # JSON returned by the X API to use {#setup}, {#unlock}, {#change_pin}, and
    # {#delete}.
    #
    # @param juicebox_config_json [String, nil]
    def initialize(juicebox_config_json = nil)
      initialize_internal(juicebox_config_json, nil, nil, nil)
    end

    # @return [Boolean] whether this Chat instance has been closed
    def closed?
      @state.mutex.synchronize { @state.closed }
    end

    # Free the native handle and zeroize keys in memory. Idempotent.
    def close
      h = nil
      @state.mutex.synchronize do
        return nil if @state.closed

        @state.closed = true
        if @state.in_flight == 0
          h = @state.handle
          @state.handle = nil
        end
      end
      ObjectSpace.undefine_finalizer(self)
      Native.chat_xdk_free(h) if h && !h.null?
      nil
    end

    # @return [Boolean] true when both identity and signing keys are loaded
    def unlocked?
      with_handle { |h| Native.consume_bool(Native.chat_xdk_is_unlocked(h)) }
    end

    # @return [Boolean] true when the identity key is loaded (sufficient for decryption)
    def has_identity_key?
      with_handle { |h| Native.consume_bool(Native.chat_xdk_has_identity_key(h)) }
    end

    # Enable (default) or disable rejection of unverified events in {#decrypt_event}
    # and {#decrypt_events}. When enabled, signed events whose signature cannot be
    # verified are rejected; unencrypted messages (nil conversation_key_version) are
    # returned with verified: false when the conversation is not known to be encrypted
    # or when they predate when the conversation became encrypted. Messages sent
    # unencrypted after a conversation became encrypted are rejected by default; call
    # set_reject_unverified(false) to read them, which turns off signature verification
    # for all events.
    #
    # @param reject [Boolean]
    def set_reject_unverified(reject)
      with_handle { |h| Native.consume(Native.chat_xdk_set_reject_unverified(h, reject ? 1 : 0)) }
      nil
    end

    # Set the session identity: your user_id and registered signing_key_version.
    # Every signing/encrypt method resolves omitted sender_id and
    # signing_key_version from this identity.
    #
    # @param params [SetIdentityParams]
    def set_identity(params)
      require_params!(params, SetIdentityParams)
      doc = {
        "user_id" => params.user_id,
        "signing_key_version" => params.signing_key_version
      }
      doc["client_app_id"] = params.client_app_id unless params.client_app_id.nil?
      json = JSON.generate(doc)
      with_handle do |h|
        Native.consume(Native.chat_xdk_set_identity(h, Native.utf8_ptr(json)))
        FeatureFetch.start(h)
      end
      nil
    end

    # Enable or disable the opt-in conversation-key cache (off by default).
    #
    # @param enabled [Boolean]
    def set_cache_keys(enabled)
      with_handle { |h| Native.consume(Native.chat_xdk_set_cache_keys(h, enabled ? 1 : 0)) }
      nil
    end

    # Store signing keys used when decrypt calls omit signing_keys. Replaces any
    # previously stored keys.
    #
    # @param keys [Array<SigningKeyEntry>]
    def set_signing_keys(keys)
      json = JSON.generate(serialize_signing_keys(keys))
      with_handle { |h| Native.consume(Native.chat_xdk_set_signing_keys(h, Native.utf8_ptr(json))) }
      nil
    end

    # Add signing keys to the stored set without clearing existing keys.
    #
    # @param keys [Array<SigningKeyEntry>]
    def add_signing_keys(keys)
      json = JSON.generate(serialize_signing_keys(keys))
      with_handle { |h| Native.consume(Native.chat_xdk_add_signing_keys(h, Native.utf8_ptr(json))) }
      nil
    end

    # Add users' public keys to the stored set, keyed by user_id, in the shape
    # returned by GET /2/users/{id}/public_keys. Accepts {PublicKeyRecord}
    # objects or raw API Hashes. Passing nil adds nothing.
    #
    # @param records [Hash{String => Array<PublicKeyRecord, Hash>}, nil]
    def add_public_keys(records)
      with_handle do |h|
        return nil if records.nil?

        serialized = {}
        records.each do |user_id, list|
          serialized[user_id.to_s] = list.nil? ? nil : list.map { |r| r.is_a?(PublicKeyRecord) ? r.to_h : r }
        end
        json = JSON.generate(serialized)
        Native.consume(Native.chat_xdk_add_public_keys(h, Native.utf8_ptr(json)))
      end
      nil
    end

    # Return the user IDs whose public keys a {#decrypt_events} result lacked,
    # once each in batch order.
    #
    # @param result [DecryptEventsResult]
    # @return [Array<String>]
    def missing_public_keys(result)
      require_params!(result, DecryptEventsResult)
      missing = {}
      (result.missing_signing_keys || {}).each do |idx, entry|
        missing[idx.to_s] = entry.is_a?(MissingSigningKey) ? entry.to_h : entry
      end
      json = JSON.generate(missing)
      raw = with_handle { |h| Native.consume(Native.chat_xdk_missing_public_keys(h, Native.utf8_ptr(json))) }
      parse_user_ids(raw)
    end

    # Set the hook that fetches other users' public keys, or remove it with nil.
    # Accepts a callable (#call) or a block. Setting a resolver enables the
    # conversation-key cache ({#set_cache_keys}(true)); removing it leaves the
    # cache on.
    #
    # @param resolver [#call, nil]
    def set_resolve_public_keys(resolver = nil, &block)
      hook = resolver || block
      if !hook.nil? && !hook.respond_to?(:call)
        raise TypeError, "resolver must respond to #call or be nil"
      end

      with_handle do |h|
        Native.consume(Native.chat_xdk_set_cache_keys(h, 1)) unless hook.nil?
      end
      @resolver_mutex.synchronize { @public_key_resolver = hook }
      nil
    end

    # Set the hook that fetches conversation keys, or remove it with nil.
    # Accepts a callable (#call) or a block taking (conversation_id, key_versions)
    # where conversation_id is the REST id ("A-B" for 1:1, "g..." for groups).
    # Signing and the key cache stay on the canonical colon form ("A:B").
    #
    # @param resolver [#call, nil]
    def set_resolve_conversation_keys(resolver = nil, &block)
      hook = resolver || block
      if !hook.nil? && !hook.respond_to?(:call)
        raise TypeError, "resolver must respond to #call or be nil"
      end

      with_handle do |h|
        Native.consume(Native.chat_xdk_set_cache_keys(h, 1)) unless hook.nil?
      end
      @resolver_mutex.synchronize { @conversation_key_resolver = hook }
      nil
    end

    # Verify and store conversation key records.
    #
    # @param records [Array<ConversationKeyRecord, Hash>, nil]
    # @return [nil]
    def add_conversation_keys(records)
      list = normalize_conversation_key_records(records)
      return nil if list.empty?

      resolve_signer_public_keys_for_records(list)
      json = JSON.generate(list)
      with_handle { |h| Native.consume(Native.chat_xdk_add_conversation_keys(h, Native.utf8_ptr(json))) }
      nil
    end

    # Recover from a send problem (SendProblem::CONVERSATION_KEY_OUT_OF_DATE
    # or SendProblem::RECIPIENT_KEY_CHANGED).
    #
    # @param params [RecoverSendParams]
    # @return [SendRecovery]
    def recover_send(params)
      require_params!(params, RecoverSendParams)
      plan = conversation_key_fetch_plan(
        "kind" => "for_recovery",
        "params" => build_recover_send_doc(params, nil, nil)
      )

      resolved_keys = nil
      if plan["fetch_conversation_keys"]
        ck_resolver = current_conversation_key_resolver
        if ck_resolver.nil?
          raise InvalidStateError.new(
            "cannot recover from conversation_key_out_of_date without conversation_keys or a set_resolve_conversation_keys hook",
            kind: :invalid_state
          )
        end
        fetched = ck_resolver.call(plan["conversation_id"], [])
        resolved_keys = normalize_conversation_key_records(fetched)
      end

      effective_keys = resolved_keys.nil? ? normalize_conversation_key_records(params.conversation_keys) : resolved_keys
      if plan["problem"] == SendProblem::CONVERSATION_KEY_OUT_OF_DATE && !effective_keys.empty?
        resolve_signer_public_keys_for_records(effective_keys)
      end

      resolved_public_keys = nil
      need_pk = plan["fetch_public_keys"] || []
      unless need_pk.empty?
        pk_resolver = current_resolver
        if pk_resolver.nil?
          if params.public_keys.nil?
            raise InvalidStateError.new(
              "cannot recover from recipient_key_changed without public_keys or a set_resolve_public_keys hook",
              kind: :invalid_state
            )
          end
        else
          fetched = pk_resolver.call(need_pk) || {}
          resolved_public_keys = params.public_keys.nil? ? fetched : fetched.merge(params.public_keys)
        end
      end

      final_doc = build_recover_send_doc(params, resolved_keys, resolved_public_keys)
      raw = with_handle do |h|
        Native.consume(Native.chat_xdk_recover_send(h, Native.utf8_ptr(JSON.generate(final_doc))))
      end
      SendRecovery.from_h(JSON.parse(raw))
    end

    # Clear all key material from memory without touching Juicebox.
    def lock
      with_handle { |h| Native.consume(Native.chat_xdk_lock(h)) }
      nil
    end

    # Set or replace the Juicebox configuration JSON.
    #
    # @param config_json [String]
    def update_config(config_json)
      with_handle { |h| Native.consume(Native.chat_xdk_update_config(h, Native.utf8_ptr(config_json))) }
      nil
    end

    # Register loaded keys with Juicebox under pin (first-time setup).
    #
    # @param pin [String] PIN bytes (UTF-8 or binary)
    # @return [PublicKeys]
    def setup(pin)
      json = with_handle do |h|
        Native.with_bytes(pin, wipe: true) do |ptr, len|
          Native.consume(Native.chat_xdk_setup(h, ptr, len))
        end
      end
      PublicKeys.from_h(JSON.parse(json))
    end

    # Recover keys from Juicebox with pin and load them into memory.
    #
    # @param pin [String] PIN bytes (UTF-8 or binary)
    def unlock(pin)
      with_handle do |h|
        Native.with_bytes(pin, wipe: true) do |ptr, len|
          Native.consume(Native.chat_xdk_unlock(h, ptr, len))
        end
      end
      nil
    end

    # Delete keys from Juicebox and clear them from memory.
    def delete
      with_handle { |h| Native.consume(Native.chat_xdk_delete(h)) }
      nil
    end

    # Re-register keys in Juicebox under new_pin after unlocking with old_pin.
    #
    # @param old_pin [String]
    # @param new_pin [String]
    def change_pin(old_pin, new_pin)
      with_handle do |h|
        Native.with_bytes(old_pin, wipe: true) do |old_ptr, old_len|
          Native.with_bytes(new_pin, wipe: true) do |new_ptr, new_len|
            Native.consume(Native.chat_xdk_change_pin(h, old_ptr, old_len, new_ptr, new_len))
          end
        end
      end
      nil
    end

    # Generate new identity and signing keypairs and return the registration payload.
    #
    # @return [PublicKeyRegistrationPayload]
    def generate_keypairs
      json = with_handle { |h| Native.consume(Native.chat_xdk_generate_keypairs(h)) }
      PublicKeyRegistrationPayload.from_h(JSON.parse(json))
    end

    # Get the loaded identity and signing public keys.
    #
    # @return [PublicKeys]
    def get_public_keys
      json = with_handle { |h| Native.consume(Native.chat_xdk_get_public_keys(h)) }
      PublicKeys.from_h(JSON.parse(json))
    end

    # Get the URL-safe base64 SHA-256 fingerprint of the loaded identity public key.
    #
    # @return [String]
    def get_public_key_fingerprint
      with_handle { |h| Native.consume(Native.chat_xdk_get_public_key_fingerprint(h)) }
    end

    # Export loaded private keys as raw binary bytes (32 bytes for identity only,
    # 64 bytes with signing key).
    #
    # @return [String] binary bytes
    def export_keys
      b64 = with_handle { |h| Native.consume(Native.chat_xdk_export_keys(h)) }
      Native.b64_decode(b64)
    end

    # Import private keys from a 32- or 64-byte blob produced by {#export_keys}.
    #
    # @param params [ImportKeysParams]
    def import_keys(params)
      require_params!(params, ImportKeysParams)
      meta = {}
      meta["signing_key_version"] = params.signing_key_version unless params.signing_key_version.nil?
      json = JSON.generate(meta)
      key_bytes = params.keys.nil? ? "".b : params.keys

      with_handle do |h|
        Native.with_bytes(key_bytes, wipe: true) do |ptr, len|
          Native.consume(Native.chat_xdk_import_keys(h, ptr, len, Native.utf8_ptr(json)))
        end
      end
      nil
    end

    # Scan raw events for KeyChange events and decrypt their conversation keys.
    # Signatures are not checked.
    #
    # @param events [Array<String>]
    # @return [ConversationKeyResult]
    def extract_conversation_keys(events)
      json = JSON.generate(events || [])
      result_json = with_handle do |h|
        Native.consume(Native.chat_xdk_extract_conversation_keys(h, Native.utf8_ptr(json)))
      end
      ConversationKeyResult.from_h(JSON.parse(result_json))
    end

    # Decrypt a single webhook event and return it as a parsed JSON Hash.
    # Raises on failure.
    #
    # @param params [DecryptEventParams]
    # @return [Hash]
    def decrypt_event(params)
      require_params!(params, DecryptEventParams)
      doc = {
        "event_b64" => params.event_b64,
        "conversation_keys" => encode_conversation_keys(params.conversation_keys)
      }
      doc["signing_keys"] = serialize_signing_keys(params.signing_keys) unless params.signing_keys.nil?
      json = JSON.generate(doc)
      result_json = with_handle do |h|
        Native.consume(Native.chat_xdk_decrypt_event(h, Native.utf8_ptr(json)))
      end
      JSON.parse(result_json)
    end

    # Batch-decrypt events, self-extracting conversation keys from KeyChange events.
    # Per-event errors are collected in {DecryptEventsResult#errors}.
    #
    # @param params [DecryptEventsParams]
    # @return [DecryptEventsResult]
    def decrypt_events(params)
      require_params!(params, DecryptEventsParams)
      result = decrypt_events_once(params)
      pk_resolver = current_resolver
      ck_resolver = current_conversation_key_resolver
      2.times do
        fetched = false
        if pk_resolver && !(params.signing_keys && !params.signing_keys.empty?)
          missing = missing_public_keys(result)
          unless missing.empty?
            resolved = pk_resolver.call(missing)
            add_public_keys(resolved) unless resolved.nil?
            fetched = true
          end
        end
        if ck_resolver && params.events && !params.events.empty?
          missing_keys = conversation_key_fetch_plan("kind" => "for_events", "events" => params.events)
          (missing_keys || {}).each do |conv_id, versions|
            records = normalize_conversation_key_records(ck_resolver.call(conv_id, versions))
            next if records.empty?

            begin
              add_conversation_keys(records)
              fetched = true
            rescue ChatXdk::Error
              # Invalid/tampered key records for one conversation leave other
              # conversations unaffected and batch errors intact.
            end
          end
        end
        break unless fetched

        result = decrypt_events_once(params)
      end
      result
    end

    # Prepare a signed conversation-key change (1:1 start or key rotation).
    #
    # @param params [ConversationKeyChangeParams]
    # @return [PreparedConversationChange]
    def prepare_conversation_key_change(params)
      require_params!(params, ConversationKeyChangeParams)
      doc = { "public_keys" => serialize_public_keys(params.public_keys) }
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      doc["conversation_id"] = params.conversation_id unless params.conversation_id.nil?
      put_optional_ids(doc, "member_ids", params.member_ids)
      json = JSON.generate(doc)
      resolve_public_keys_for("conversation_key_change", params.public_keys, json)
      call_prepare(json, :chat_xdk_prepare_conversation_key_change)
    end

    # Prepare a signed group member-add change.
    #
    # @param params [GroupMembersChangeParams]
    # @return [PreparedConversationChange]
    def prepare_group_members_change(params)
      require_params!(params, GroupMembersChangeParams)
      doc = {
        "public_keys" => serialize_public_keys(params.public_keys),
        "conversation_id" => params.conversation_id,
        "new_member_ids" => params.new_member_ids || [],
        "current_member_ids" => params.current_member_ids || [],
        "current_admin_ids" => params.current_admin_ids || [],
        "current_pending_member_ids" => params.current_pending_member_ids || []
      }
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      doc["current_title"] = params.current_title unless params.current_title.nil?
      doc["current_avatar_url"] = params.current_avatar_url unless params.current_avatar_url.nil?
      doc["current_description"] = params.current_description unless params.current_description.nil?
      doc["current_ttl_msec"] = params.current_ttl_msec unless params.current_ttl_msec.nil?
      unless params.current_screen_capture_blocking_enabled.nil?
        doc["current_screen_capture_blocking_enabled"] = params.current_screen_capture_blocking_enabled
      end
      json = JSON.generate(doc)
      resolve_public_keys_for("group_members_change", params.public_keys, json)
      call_prepare(json, :chat_xdk_prepare_group_members_change)
    end

    # Prepare a signed group create.
    #
    # @param params [GroupCreateParams]
    # @return [PreparedConversationChange]
    def prepare_group_create(params)
      require_params!(params, GroupCreateParams)
      doc = {
        "public_keys" => serialize_public_keys(params.public_keys),
        "conversation_id" => params.conversation_id,
        "member_ids" => params.member_ids || [],
        "admin_ids" => params.admin_ids || []
      }
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      doc["title"] = params.title unless params.title.nil?
      doc["ttl_msec"] = params.ttl_msec unless params.ttl_msec.nil?
      json = JSON.generate(doc)
      resolve_public_keys_for("group_create", params.public_keys, json)
      call_prepare(json, :chat_xdk_prepare_group_create)
    end

    # Sign a group member removal and rotate the conversation key.
    #
    # @param params [GroupMembersRemoveParams]
    # @return [PreparedConversationChange]
    def prepare_group_members_remove(params)
      require_params!(params, GroupMembersRemoveParams)
      doc = {
        "public_keys" => serialize_public_keys(params.public_keys),
        "conversation_id" => params.conversation_id,
        "user_ids" => params.user_ids || []
      }
      put_optional_ids(doc, "remaining_member_ids", params.remaining_member_ids)
      doc["title"] = params.title unless params.title.nil?
      doc["description"] = params.description unless params.description.nil?
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      json = JSON.generate(doc)
      resolve_public_keys_for("group_members_remove", params.public_keys, json)
      call_prepare(json, :chat_xdk_prepare_group_members_remove)
    end

    # Sign deleting messages from a conversation.
    #
    # @param params [MessageDeleteParams]
    # @return [PreparedAction]
    def prepare_message_delete(params)
      require_params!(params, MessageDeleteParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      doc = {
        "conversation_id" => params.conversation_id,
        "sequence_ids" => params.sequence_ids || [],
        "delete_for_all" => params.delete_for_all
      }
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      call_action(JSON.generate(doc), :chat_xdk_prepare_message_delete)
    end

    # Sign marking a conversation read.
    #
    # @param params [MarkConversationReadParams]
    # @return [PreparedAction]
    def prepare_mark_conversation_read(params)
      require_params!(params, MarkConversationReadParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      doc = {
        "conversation_id" => params.conversation_id,
        "seen_until_sequence_id" => params.seen_until_sequence_id
      }
      doc["seen_at_msec"] = params.seen_at_msec unless params.seen_at_msec.nil?
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      call_action(JSON.generate(doc), :chat_xdk_prepare_mark_conversation_read)
    end

    # Sign leaving a group (does not rotate the conversation key).
    #
    # @param params [GroupLeaveParams]
    # @return [PreparedAction]
    def prepare_group_leave(params)
      require_params!(params, GroupLeaveParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      doc = { "conversation_id" => params.conversation_id }
      doc["promote_admin_id"] = params.promote_admin_id unless params.promote_admin_id.nil?
      doc["conversation_key_version"] = params.conversation_key_version unless params.conversation_key_version.nil?
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      call_action(JSON.generate(doc), :chat_xdk_prepare_group_leave)
    end

    # Encrypt a new group title under the conversation key and sign the change.
    #
    # @param params [GroupTitleChangeParams]
    # @return [PreparedGroupMetadataChange]
    def prepare_group_title_change(params)
      require_params!(params, GroupTitleChangeParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      if params.conversation_key.nil? && (params.conversation_key_version.nil? || params.conversation_key_version.empty?)
        resolve_conversation_key_for(params.conversation_id, params.sender_id)
      end
      doc = {
        "conversation_id" => params.conversation_id,
        "new_title" => params.new_title
      }
      put_identity_and_key(
        doc,
        params.sender_id,
        params.signing_key_version,
        params.conversation_key,
        params.conversation_key_version
      )
      call_metadata_change(JSON.generate(doc), :chat_xdk_prepare_group_title_change)
    end

    # Sign a group avatar change.
    #
    # @param params [GroupAvatarChangeParams]
    # @return [PreparedAction]
    def prepare_group_avatar_change(params)
      require_params!(params, GroupAvatarChangeParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      if params.conversation_key_version.nil? || params.conversation_key_version.empty?
        resolve_conversation_key_for(params.conversation_id, params.sender_id)
      end
      doc = {
        "conversation_id" => params.conversation_id,
        "new_avatar_url" => params.new_avatar_url
      }
      if params.conversation_key_version && !params.conversation_key_version.empty?
        doc["conversation_key_version"] = params.conversation_key_version
      end
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      call_action(JSON.generate(doc), :chat_xdk_prepare_group_avatar_change)
    end

    # Encrypt a new group description under the conversation key and sign the change.
    #
    # @param params [GroupDescriptionChangeParams]
    # @return [PreparedGroupMetadataChange]
    def prepare_group_description_change(params)
      require_params!(params, GroupDescriptionChangeParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      if params.conversation_key.nil? && (params.conversation_key_version.nil? || params.conversation_key_version.empty?)
        resolve_conversation_key_for(params.conversation_id, params.sender_id)
      end
      doc = {
        "conversation_id" => params.conversation_id,
        "new_description" => params.new_description
      }
      put_identity_and_key(
        doc,
        params.sender_id,
        params.signing_key_version,
        params.conversation_key,
        params.conversation_key_version
      )
      call_metadata_change(JSON.generate(doc), :chat_xdk_prepare_group_description_change)
    end

    # Sign adding group admins.
    #
    # @param params [GroupAdminsAddParams]
    # @return [PreparedAction]
    def prepare_group_admins_add(params)
      require_params!(params, GroupAdminsAddParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      doc = {
        "conversation_id" => params.conversation_id,
        "user_ids" => params.user_ids || []
      }
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      call_action(JSON.generate(doc), :chat_xdk_prepare_group_admins_add)
    end

    # Sign removing group admins.
    #
    # @param params [GroupAdminsRemoveParams]
    # @return [PreparedAction]
    def prepare_group_admins_remove(params)
      require_params!(params, GroupAdminsRemoveParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      doc = {
        "conversation_id" => params.conversation_id,
        "user_ids" => params.user_ids || []
      }
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      call_action(JSON.generate(doc), :chat_xdk_prepare_group_admins_remove)
    end

    # Sign enabling a group invite.
    #
    # @param params [GroupInviteEnableParams]
    # @return [PreparedAction]
    def prepare_group_invite_enable(params)
      require_params!(params, GroupInviteEnableParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      doc = {
        "conversation_id" => params.conversation_id,
        "invite_url" => params.invite_url
      }
      doc["expires_at_msec"] = params.expires_at_msec unless params.expires_at_msec.nil?
      doc["affiliate_id"] = params.affiliate_id unless params.affiliate_id.nil?
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      call_action(JSON.generate(doc), :chat_xdk_prepare_group_invite_enable)
    end

    # Sign disabling a group invite.
    #
    # @param params [GroupInviteDisableParams]
    # @return [PreparedAction]
    def prepare_group_invite_disable(params)
      require_params!(params, GroupInviteDisableParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      doc = { "conversation_id" => params.conversation_id }
      doc["disabled_by"] = params.disabled_by unless params.disabled_by.nil?
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      call_action(JSON.generate(doc), :chat_xdk_prepare_group_invite_disable)
    end

    # Sign a request to join a group.
    #
    # @param params [GroupJoinRequestParams]
    # @return [PreparedAction]
    def prepare_group_join_request(params)
      require_params!(params, GroupJoinRequestParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      doc = { "conversation_id" => params.conversation_id }
      doc["requesting_user_id"] = params.requesting_user_id unless params.requesting_user_id.nil?
      doc["token"] = params.token unless params.token.nil?
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      call_action(JSON.generate(doc), :chat_xdk_prepare_group_join_request)
    end

    # Sign rejecting group join requests.
    #
    # @param params [GroupJoinRejectParams]
    # @return [PreparedAction]
    def prepare_group_join_reject(params)
      require_params!(params, GroupJoinRejectParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      doc = {
        "conversation_id" => params.conversation_id,
        "user_ids" => params.user_ids || []
      }
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      call_action(JSON.generate(doc), :chat_xdk_prepare_group_join_reject)
    end

    # Sign a message-TTL change.
    #
    # @param params [MessageTtlChangeParams]
    # @return [PreparedAction]
    def prepare_message_ttl_change(params)
      require_params!(params, MessageTtlChangeParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      doc = {
        "conversation_id" => params.conversation_id,
        "ttl_msec" => params.ttl_msec
      }
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      call_action(JSON.generate(doc), :chat_xdk_prepare_message_ttl_change)
    end

    # Sign clearing a conversation's message TTL.
    #
    # @param params [MessageTtlRemoveParams]
    # @return [PreparedAction]
    def prepare_message_ttl_remove(params)
      require_params!(params, MessageTtlRemoveParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      doc = { "conversation_id" => params.conversation_id }
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      call_action(JSON.generate(doc), :chat_xdk_prepare_message_ttl_remove)
    end

    # Sign muting or unmuting a conversation for the signer alone.
    #
    # @param params [ConversationMuteParams]
    # @return [PreparedAction]
    def prepare_conversation_mute(params)
      require_params!(params, ConversationMuteParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      doc = {
        "conversation_id" => params.conversation_id,
        "muted" => params.muted
      }
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      call_action(JSON.generate(doc), :chat_xdk_prepare_conversation_mute)
    end

    # Sign a screen-capture setting change.
    #
    # @param params [ScreenCaptureParams]
    # @return [PreparedAction]
    def prepare_screen_capture(params)
      require_params!(params, ScreenCaptureParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      doc = {
        "conversation_id" => params.conversation_id,
        "change" => params.change.to_s
      }
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      call_action(JSON.generate(doc), :chat_xdk_prepare_screen_capture)
    end

    # Sign archiving or unarchiving a conversation.
    #
    # @param params [ConversationArchiveParams]
    # @return [PreparedAction]
    def prepare_conversation_archive(params)
      require_params!(params, ConversationArchiveParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      doc = {
        "conversation_id" => params.conversation_id,
        "archived" => params.archived
      }
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      call_action(JSON.generate(doc), :chat_xdk_prepare_conversation_archive)
    end

    # Sign deleting a conversation for the signer alone.
    #
    # @param params [ConversationDeleteParams]
    # @return [PreparedAction]
    def prepare_conversation_delete(params)
      require_params!(params, ConversationDeleteParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      doc = { "conversation_id" => params.conversation_id }
      put_identity_and_key(doc, params.sender_id, params.signing_key_version, nil, nil)
      call_action(JSON.generate(doc), :chat_xdk_prepare_conversation_delete)
    end

    # Decrypt an ECIES-encrypted conversation key from a KeyChange event.
    #
    # @param encrypted_key_b64 [String]
    # @return [String] raw 32-byte binary conversation key
    def decrypt_conversation_key(encrypted_key_b64)
      b64 = with_handle do |h|
        Native.consume(Native.chat_xdk_decrypt_conversation_key(h, Native.utf8_ptr(encrypted_key_b64)))
      end
      Native.b64_decode(b64)
    end

    # Decrypt a group title or description (base64 ciphertext) with the raw
    # 32-byte conversation key.
    #
    # @param ciphertext_b64 [String]
    # @param conversation_key [String] raw 32-byte binary key
    # @return [String] UTF-8 plaintext
    def decrypt(ciphertext_b64, conversation_key)
      raise ArgumentError, "conversation_key must be a String" unless conversation_key.is_a?(String)

      ck_b64 = Native.b64_encode(conversation_key)
      with_handle do |h|
        Native.consume(Native.chat_xdk_decrypt(h, Native.utf8_ptr(ciphertext_b64), Native.utf8_ptr(ck_b64)))
      end
    end

    # Encrypt a message for the X API.
    #
    # @param params [EncryptMessageParams]
    # @return [SendPayload]
    def encrypt_message(params)
      require_params!(params, EncryptMessageParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      if params.conversation_key.nil? && (params.conversation_key_version.nil? || params.conversation_key_version.empty?)
        resolve_conversation_key_for(params.conversation_id, params.sender_id)
      end
      doc = {
        "conversation_id" => params.conversation_id,
        "text" => params.text
      }
      put_identity_and_key(
        doc,
        params.sender_id,
        params.signing_key_version,
        params.conversation_key,
        params.conversation_key_version
      )
      doc["entities"] = serialize_entities(params.entities) unless params.entities.nil?
      doc["attachments"] = serialize_attachments(params.attachments) unless params.attachments.nil?
      doc["quick_reply"] = serialize_quick_reply(params.quick_reply) unless params.quick_reply.nil?
      doc["ctas"] = serialize_ctas(params.ctas) unless params.ctas.nil?
      doc["should_notify"] = params.should_notify unless params.should_notify.nil?
      doc["ttl_msec"] = params.ttl_msec unless params.ttl_msec.nil?
      call_encrypt(JSON.generate(doc), :chat_xdk_encrypt_message)
    end

    # Encrypt a forward of an existing message for the X API.
    #
    # @param params [EncryptForwardParams]
    # @return [SendPayload]
    def encrypt_forward(params)
      require_params!(params, EncryptForwardParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      if params.conversation_key.nil? && (params.conversation_key_version.nil? || params.conversation_key_version.empty?)
        resolve_conversation_key_for(params.conversation_id, params.sender_id)
      end
      doc = {
        "conversation_id" => params.conversation_id,
        "forwarded_text" => params.forwarded_text
      }
      doc["forwarded_entities"] = serialize_entities(params.forwarded_entities) unless params.forwarded_entities.nil?
      doc["text"] = params.text unless params.text.nil?
      doc["entities"] = serialize_entities(params.entities) unless params.entities.nil?
      doc["attachments"] = serialize_attachments(params.attachments) unless params.attachments.nil?
      put_identity_and_key(
        doc,
        params.sender_id,
        params.signing_key_version,
        params.conversation_key,
        params.conversation_key_version
      )
      doc["should_notify"] = params.should_notify unless params.should_notify.nil?
      doc["ttl_msec"] = params.ttl_msec unless params.ttl_msec.nil?
      call_encrypt(JSON.generate(doc), :chat_xdk_encrypt_forward)
    end

    # Encrypt a reply message for the X API.
    #
    # @param params [EncryptReplyParams]
    # @return [SendPayload]
    def encrypt_reply(params)
      require_params!(params, EncryptReplyParams)
      resolve_public_keys_for_send(conversation_id: params.conversation_id, sender_id: params.sender_id)
      if params.conversation_key.nil? && (params.conversation_key_version.nil? || params.conversation_key_version.empty?)
        resolve_conversation_key_for(params.conversation_id, params.sender_id)
      end
      doc = {
        "conversation_id" => params.conversation_id,
        "text" => params.text
      }
      doc["reply_to_event"] = params.reply_to_event unless params.reply_to_event.nil?
      doc["reply_to_events"] = params.reply_to_events unless params.reply_to_events.nil?
      doc["reply_to_edit_event"] = params.reply_to_edit_event unless params.reply_to_edit_event.nil?
      doc["reply_to_ckces"] = params.reply_to_ckces unless params.reply_to_ckces.nil?
      put_identity_and_key(
        doc,
        params.sender_id,
        params.signing_key_version,
        params.conversation_key,
        params.conversation_key_version
      )
      doc["reply_to_sequence_id"] = params.reply_to_sequence_id unless params.reply_to_sequence_id.nil?
      doc["reply_to_message_id"] = params.reply_to_message_id unless params.reply_to_message_id.nil?
      doc["reply_to_sender_id"] = params.reply_to_sender_id unless params.reply_to_sender_id.nil?
      doc["reply_to_text"] = params.reply_to_text unless params.reply_to_text.nil?
      doc["entities"] = serialize_entities(params.entities) unless params.entities.nil?
      doc["attachments"] = serialize_attachments(params.attachments) unless params.attachments.nil?
      doc["reply_to_entities"] = serialize_entities(params.reply_to_entities) unless params.reply_to_entities.nil?
      doc["reply_to_attachments"] = serialize_attachments(params.reply_to_attachments) unless params.reply_to_attachments.nil?
      doc["reply_to_attachment_id"] = params.reply_to_attachment_id unless params.reply_to_attachment_id.nil?
      doc["quick_reply"] = serialize_quick_reply(params.quick_reply) unless params.quick_reply.nil?
      doc["ctas"] = serialize_ctas(params.ctas) unless params.ctas.nil?
      doc["should_notify"] = params.should_notify unless params.should_notify.nil?
      doc["ttl_msec"] = params.ttl_msec unless params.ttl_msec.nil?
      call_encrypt(JSON.generate(doc), :chat_xdk_encrypt_reply)
    end

    # Encrypt a reaction-add for the X API.
    #
    # @param params [EncryptReactionParams]
    # @return [SendPayload]
    def encrypt_add_reaction(params)
      require_params!(params, EncryptReactionParams)
      resolve_public_keys_for_send(
        conversation_id: params.conversation_id,
        target_event: params.target_event,
        sender_id: params.sender_id
      )
      if params.conversation_key.nil? && (params.conversation_key_version.nil? || params.conversation_key_version.empty?)
        if params.conversation_id && !params.conversation_id.empty?
          resolve_conversation_key_for(params.conversation_id, params.sender_id)
        elsif params.target_event && !params.target_event.empty?
          resolve_conversation_key_for_event(params.target_event)
        end
      end
      call_encrypt(build_reaction_json(params), :chat_xdk_encrypt_add_reaction)
    end

    # Encrypt a reaction-remove for the X API.
    #
    # @param params [EncryptReactionParams]
    # @return [SendPayload]
    def encrypt_remove_reaction(params)
      require_params!(params, EncryptReactionParams)
      resolve_public_keys_for_send(
        conversation_id: params.conversation_id,
        target_event: params.target_event,
        sender_id: params.sender_id
      )
      if params.conversation_key.nil? && (params.conversation_key_version.nil? || params.conversation_key_version.empty?)
        if params.conversation_id && !params.conversation_id.empty?
          resolve_conversation_key_for(params.conversation_id, params.sender_id)
        elsif params.target_event && !params.target_event.empty?
          resolve_conversation_key_for_event(params.target_event)
        end
      end
      call_encrypt(build_reaction_json(params), :chat_xdk_encrypt_remove_reaction)
    end

    # Encrypt a message edit for the X API.
    #
    # @param params [EncryptEditParams]
    # @return [SendPayload]
    def encrypt_edit(params)
      require_params!(params, EncryptEditParams)
      resolve_public_keys_for_send(
        conversation_id: params.conversation_id,
        target_event: params.target_event,
        sender_id: params.sender_id
      )
      if params.conversation_key.nil? && (params.conversation_key_version.nil? || params.conversation_key_version.empty?)
        if params.conversation_id && !params.conversation_id.empty?
          resolve_conversation_key_for(params.conversation_id, params.sender_id)
        elsif params.target_event && !params.target_event.empty?
          resolve_conversation_key_for_event(params.target_event)
        end
      end
      doc = { "updated_text" => params.updated_text }
      doc["target_event"] = params.target_event unless params.target_event.nil?
      doc["entities"] = serialize_entities(params.entities) unless params.entities.nil?
      doc["conversation_id"] = params.conversation_id unless params.conversation_id.nil?
      doc["target_message_sequence_id"] = params.target_message_sequence_id unless params.target_message_sequence_id.nil?
      doc["target_message_id"] = params.target_message_id unless params.target_message_id.nil?
      put_identity_and_key(
        doc,
        params.sender_id,
        params.signing_key_version,
        params.conversation_key,
        params.conversation_key_version
      )
      call_encrypt(JSON.generate(doc), :chat_xdk_encrypt_edit)
    end

    # Encrypt a file of an outgoing message.
    #
    # @param params [EncryptFileParams]
    # @return [String] encrypted binary bytes
    def encrypt_file(params)
      require_params!(params, EncryptFileParams)
      if params.conversation_key.nil? && (params.conversation_key_version.nil? || params.conversation_key_version.empty?) &&
         params.event_b64 && !params.event_b64.empty?
        resolve_conversation_key_for_event(params.event_b64)
      end
      doc = {
        "file" => Native.b64_encode(params.file.nil? ? "".b : params.file),
        "event_b64" => params.event_b64,
        "media_hash_key" => params.media_hash_key
      }
      put_conversation_key(doc, params.conversation_key, params.conversation_key_version)
      call_file(JSON.generate(doc), :chat_xdk_encrypt_file)
    end

    # Decrypt an encrypted file attached to a message.
    #
    # @param params [DecryptFileParams]
    # @return [String] decrypted binary bytes
    def decrypt_file(params)
      require_params!(params, DecryptFileParams)
      doc = {
        "encrypted" => Native.b64_encode(params.encrypted.nil? ? "".b : params.encrypted),
        "event_b64" => params.event_b64,
        "conversation_keys" => encode_conversation_keys(params.conversation_keys),
        "media_hash_key" => params.media_hash_key
      }
      call_file(JSON.generate(doc), :chat_xdk_decrypt_file)
    end

    # Create an incremental encryptor for a file attached to an outgoing message.
    # When given a block, yields the {FileEncryptor} and ensures it is closed.
    #
    # @param params [FileEncryptorParams]
    # @return [FileEncryptor, Object]
    def file_encryptor(params)
      require_params!(params, FileEncryptorParams)
      if params.conversation_key.nil? && (params.conversation_key_version.nil? || params.conversation_key_version.empty?) &&
         params.event_b64 && !params.event_b64.empty?
        resolve_conversation_key_for_event(params.event_b64)
      end
      doc = {
        "event_b64" => params.event_b64,
        "media_hash_key" => params.media_hash_key
      }
      put_conversation_key(doc, params.conversation_key, params.conversation_key_version)
      enc = with_handle { |h| FileEncryptor.create(h, JSON.generate(doc)) }
      return enc unless block_given?

      begin
        yield(enc)
      ensure
        enc.close
      end
    end

    # Create an incremental decryptor for a file attached to a message.
    # When given a block, yields the {FileDecryptor} and ensures it is closed.
    #
    # @param params [FileDecryptorParams]
    # @return [FileDecryptor, Object]
    def file_decryptor(params)
      require_params!(params, FileDecryptorParams)
      doc = {
        "event_b64" => params.event_b64,
        "conversation_keys" => encode_conversation_keys(params.conversation_keys),
        "media_hash_key" => params.media_hash_key
      }
      dec = with_handle { |h| FileDecryptor.create(h, JSON.generate(doc)) }
      return dec unless block_given?

      begin
        yield(dec)
      ensure
        dec.close
      end
    end

    # Encrypt a file under a raw 32-byte key you hold (such as a group avatar
    # under the conversation key).
    #
    # @param params [EncryptFileWithKeyParams]
    # @return [String] encrypted binary bytes
    def encrypt_file_with_key(params)
      require_params!(params, EncryptFileWithKeyParams)
      doc = {
        "file" => Native.b64_encode(params.file.nil? ? "".b : params.file)
      }
      doc["key"] = Native.b64_encode(params.key) unless params.key.nil?
      call_file(JSON.generate(doc), :chat_xdk_encrypt_file_with_key)
    end

    # Decrypt a file encrypted under a raw 32-byte key you hold.
    #
    # @param params [DecryptFileWithKeyParams]
    # @return [String] decrypted binary bytes
    def decrypt_file_with_key(params)
      require_params!(params, DecryptFileWithKeyParams)
      doc = {
        "encrypted" => Native.b64_encode(params.encrypted.nil? ? "".b : params.encrypted)
      }
      doc["key"] = Native.b64_encode(params.key) unless params.key.nil?
      call_file(JSON.generate(doc), :chat_xdk_decrypt_file_with_key)
    end

    # Sign application data with the loaded signing key.
    #
    # @param data [String] binary bytes
    # @return [String] 64-byte raw ECDSA P-256 signature
    def sign(data)
      sig_b64 = with_handle do |h|
        Native.with_bytes(data) do |ptr, len|
          Native.consume(Native.chat_xdk_sign(h, ptr, len))
        end
      end
      Native.b64_decode(sig_b64)
    end

    # Verify a raw r||s ECDSA P-256 signature over data.
    #
    # @param public_key_b64 [String] base64 signing public key
    # @param signature [String] raw signature bytes
    # @param data [String] original data bytes
    # @return [Boolean]
    def verify(public_key_b64, signature, data)
      raise ArgumentError, "signature must be a String" unless signature.is_a?(String)

      sig_b64 = Native.b64_encode(signature)
      with_handle do |h|
        Native.with_bytes(data) do |ptr, len|
          Native.consume_bool(
            Native.chat_xdk_verify(
              h,
              Native.utf8_ptr(public_key_b64),
              Native.utf8_ptr(sig_b64),
              ptr,
              len
            )
          )
        end
      end
    end

    # Verify that a signing public key is authentically bound to an identity public key.
    #
    # @param identity_public_key_b64 [String]
    # @param signing_public_key_b64 [String]
    # @param identity_public_key_signature_b64 [String]
    # @return [Boolean]
    def verify_key_binding(
      identity_public_key_b64,
      signing_public_key_b64,
      identity_public_key_signature_b64
    )
      with_handle do |h|
        Native.consume_bool(
          Native.chat_xdk_verify_key_binding(
            h,
            Native.utf8_ptr(identity_public_key_b64),
            Native.utf8_ptr(signing_public_key_b64),
            Native.utf8_ptr(identity_public_key_signature_b64)
          )
        )
      end
    end

    # Report whether the loaded identity public key matches public_key_b64
    # (SEC1 or SPKI/DER, base64-encoded).
    #
    # @param public_key_b64 [String]
    # @return [Boolean]
    def matches_registered_key?(public_key_b64)
      with_handle do |h|
        Native.consume_bool(
          Native.chat_xdk_matches_registered_key(h, Native.utf8_ptr(public_key_b64))
        )
      end
    end

    private

    def initialize_internal(juicebox_config_json, feature_endpoint, feature_timeout_ms, feature_refresh_ms)
      @resolver_mutex = Mutex.new
      @public_key_resolver = nil
      @conversation_key_resolver = nil

      out = FFI::MemoryPointer.new(:pointer)
      handle = nil
      begin
        cfg_ptr = juicebox_config_json.nil? ? FFI::Pointer::NULL : Native.utf8_ptr(juicebox_config_json)
        Native.consume(Native.chat_xdk_new(cfg_ptr, out))
        handle = out.read_pointer
      ensure
        out.free
      end

      @state = HandleState.new(handle, false, 0, Mutex.new)
      ObjectSpace.define_finalizer(self, self.class.send(:finalizer_for, @state))

      if feature_endpoint
        FeatureFetch.configure(handle, feature_endpoint, feature_timeout_ms, feature_refresh_ms)
      end
      FeatureFetch.start(handle)
    end

    def with_handle
      h = @state.mutex.synchronize do
        raise InvalidStateError.new("Chat is closed", kind: :invalid_state) if @state.closed || @state.handle.nil?

        @state.in_flight += 1
        @state.handle
      end
      begin
        yield(h)
      ensure
        to_free = nil
        @state.mutex.synchronize do
          @state.in_flight -= 1
          if @state.closed && @state.in_flight == 0 && @state.handle
            to_free = @state.handle
            @state.handle = nil
          end
        end
        Native.chat_xdk_free(to_free) if to_free && !to_free.null?
      end
    end

    def current_resolver
      @resolver_mutex.synchronize { @public_key_resolver }
    end

    def current_conversation_key_resolver
      @resolver_mutex.synchronize { @conversation_key_resolver }
    end

    def conversation_key_fetch_plan(req)
      raw = with_handle do |h|
        Native.consume(Native.chat_xdk_conversation_key_fetch_plan(h, Native.utf8_ptr(JSON.generate(req))))
      end
      JSON.parse(raw)
    end

    def normalize_conversation_key_records(records)
      return [] if records.nil?
      return [records.to_h] if records.is_a?(ConversationKeyRecord)
      unless records.is_a?(Array)
        raise TypeError, "expected Array of ConversationKeyRecord, got #{records.class.name}"
      end

      records.map { |r| r.is_a?(ConversationKeyRecord) ? r.to_h : r }
    end

    def resolve_signer_public_keys_for_records(records_list)
      pk_resolver = current_resolver
      return nil if pk_resolver.nil? || records_list.empty?

      missing = conversation_key_fetch_plan("kind" => "for_records", "records" => records_list)
      return nil if missing.nil? || missing.empty?

      resolved = pk_resolver.call(missing)
      add_public_keys(resolved) unless resolved.nil?
      nil
    end

    def build_recover_send_doc(params, resolved_keys, resolved_public_keys)
      doc = {
        "conversation_id" => params.conversation_id,
        "problem" => params.problem
      }
      doc["member_ids"] = params.member_ids unless params.member_ids.nil?
      keys = resolved_keys.nil? ? params.conversation_keys : resolved_keys
      unless keys.nil?
        doc["conversation_keys"] = normalize_conversation_key_records(keys)
      end
      pks = resolved_public_keys.nil? ? params.public_keys : resolved_public_keys
      unless pks.nil?
        pk = {}
        pks.each do |uid, list|
          pk[uid.to_s] = list.nil? ? nil : list.map { |r| r.is_a?(PublicKeyRecord) ? r.to_h : r }
        end
        doc["public_keys"] = pk
      end
      doc["sender_id"] = params.sender_id unless params.sender_id.nil?
      doc["signing_key_version"] = params.signing_key_version unless params.signing_key_version.nil?
      doc
    end

    def resolve_conversation_key_for(conversation_id, sender_id = nil)
      resolver = current_conversation_key_resolver
      return nil if resolver.nil? || conversation_id.nil? || conversation_id.empty?

      req = { "kind" => "for_send", "conversation_id" => conversation_id.to_s }
      req["sender_id"] = sender_id.to_s unless sender_id.nil? || sender_id.to_s.empty?
      rest_id = conversation_key_fetch_plan(req)
      return nil if rest_id.nil?

      add_conversation_keys(resolver.call(rest_id, []))
      nil
    end

    def resolve_conversation_key_for_event(event_b64)
      resolver = current_conversation_key_resolver
      return nil if resolver.nil? || event_b64.nil? || event_b64.empty?

      rest_id = conversation_key_fetch_plan("kind" => "for_event", "event_b64" => event_b64.to_s)
      return nil if rest_id.nil?

      add_conversation_keys(resolver.call(rest_id, []))
      nil
    end

    def require_params!(params, klass)
      return if params.is_a?(klass)

      raise TypeError, "expected #{klass.name}, got #{params.class.name}"
    end

    def decrypt_events_once(params)
      doc = { "events" => params.events || [] }
      doc["signing_keys"] = serialize_signing_keys(params.signing_keys) unless params.signing_keys.nil?
      json = JSON.generate(doc)
      result_json = with_handle do |h|
        Native.consume(Native.chat_xdk_decrypt_events(h, Native.utf8_ptr(json)))
      end
      DecryptEventsResult.from_h(JSON.parse(result_json))
    end

    def missing_public_keys_for(call_name, params_json)
      raw = with_handle do |h|
        Native.consume(
          Native.chat_xdk_missing_public_keys_for(h, Native.utf8_ptr(call_name), Native.utf8_ptr(params_json))
        )
      end
      parse_user_ids(raw)
    end

    def resolve_public_keys_for_send(conversation_id: nil, target_event: nil, sender_id: nil)
      return if current_resolver.nil?

      doc = {}
      doc["conversation_id"] = conversation_id unless conversation_id.nil? || conversation_id.empty?
      doc["target_event"] = target_event unless target_event.nil? || target_event.empty?
      doc["sender_id"] = sender_id unless sender_id.nil? || sender_id.empty?
      resolve_public_keys_for("send", nil, JSON.generate(doc))
    end

    def resolve_public_keys_for(call_name, _public_keys, params_json)
      resolver = current_resolver
      return if resolver.nil?

      missing = missing_public_keys_for(call_name, params_json)
      return if missing.empty?

      resolved = resolver.call(missing)
      add_public_keys(resolved) unless resolved.nil?
    end

    def call_prepare(params_json, fn_name)
      result_json = with_handle do |h|
        Native.consume(Native.public_send(fn_name, h, Native.utf8_ptr(params_json)))
      end
      PreparedConversationChange.from_h(JSON.parse(result_json))
    end

    def call_action(params_json, fn_name)
      result_json = with_handle do |h|
        Native.consume(Native.public_send(fn_name, h, Native.utf8_ptr(params_json)))
      end
      PreparedAction.from_h(JSON.parse(result_json))
    end

    def call_metadata_change(params_json, fn_name)
      result_json = with_handle do |h|
        Native.consume(Native.public_send(fn_name, h, Native.utf8_ptr(params_json)))
      end
      PreparedGroupMetadataChange.from_h(JSON.parse(result_json))
    end

    def call_encrypt(params_json, fn_name)
      result_json = with_handle do |h|
        Native.consume(Native.public_send(fn_name, h, Native.utf8_ptr(params_json)))
      end
      SendPayload.from_h(JSON.parse(result_json))
    end

    def call_file(params_json, fn_name)
      result_b64 = with_handle do |h|
        Native.consume(Native.public_send(fn_name, h, Native.utf8_ptr(params_json)))
      end
      Native.b64_decode(result_b64)
    end

    def build_reaction_json(params)
      doc = { "emoji" => params.emoji }
      doc["target_event"] = params.target_event unless params.target_event.nil?
      doc["conversation_id"] = params.conversation_id unless params.conversation_id.nil?
      doc["target_message_sequence_id"] = params.target_message_sequence_id unless params.target_message_sequence_id.nil?
      doc["target_attachment_id"] = params.target_attachment_id unless params.target_attachment_id.nil?
      put_identity_and_key(
        doc,
        params.sender_id,
        params.signing_key_version,
        params.conversation_key,
        params.conversation_key_version
      )
      JSON.generate(doc)
    end

    def encode_conversation_keys(map)
      out = {}
      return out if map.nil?

      map.each do |version, key_bytes|
        raise ArgumentError, "conversation key must be a String" unless key_bytes.is_a?(String)

        out[version.to_s] = Native.b64_encode(key_bytes)
      end
      out
    end

    def put_identity_and_key(doc, sender_id, signing_key_version, conversation_key, conversation_key_version)
      doc["sender_id"] = sender_id unless sender_id.nil?
      doc["signing_key_version"] = signing_key_version unless signing_key_version.nil?
      put_conversation_key(doc, conversation_key, conversation_key_version)
    end

    def put_conversation_key(doc, conversation_key, conversation_key_version)
      unless conversation_key.nil?
        raise ArgumentError, "conversation_key must be a String" unless conversation_key.is_a?(String)

        doc["conversation_key"] = Native.b64_encode(conversation_key)
      end
      doc["conversation_key_version"] = conversation_key_version unless conversation_key_version.nil?
    end

    def put_optional_ids(doc, field, ids)
      doc[field] = ids if ids && !ids.empty?
    end

    def serialize_signing_keys(keys)
      return [] if keys.nil?

      keys.map do |entry|
        raise TypeError, "expected SigningKeyEntry, got #{entry.class.name}" unless entry.is_a?(SigningKeyEntry)

        entry.to_h
      end
    end

    def serialize_public_keys(keys)
      return [] if keys.nil?

      keys.map do |entry|
        raise TypeError, "expected PublicKeyInput, got #{entry.class.name}" unless entry.is_a?(PublicKeyInput)

        entry.to_h
      end
    end

    def serialize_entities(entities)
      entities.map do |e|
        raise TypeError, "expected EntityDescriptor, got #{e.class.name}" unless e.is_a?(EntityDescriptor)

        e.to_tuple
      end
    end

    def serialize_attachments(attachments)
      attachments.map do |a|
        raise TypeError, "expected AttachmentDescriptor, got #{a.class.name}" unless a.is_a?(AttachmentDescriptor)

        a.to_h
      end
    end

    def serialize_quick_reply(quick_reply)
      unless quick_reply.is_a?(QuickReply)
        raise TypeError, "expected QuickReply, got #{quick_reply.class.name}"
      end

      quick_reply.to_h
    end

    def serialize_ctas(ctas)
      ctas.map do |cta|
        unless cta.is_a?(CallToAction)
          raise TypeError, "expected CallToAction, got #{cta.class.name}"
        end

        cta.to_h
      end
    end

    def parse_user_ids(json)
      return [] if json.nil? || json.empty?

      parsed = JSON.parse(json)
      parsed.is_a?(Array) ? parsed.map(&:to_s) : []
    end
  end
end
