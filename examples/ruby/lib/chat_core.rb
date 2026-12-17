# frozen_string_literal: true

require "chat_xdk"

module ChatBot
  # Thin crypto core wrapping ChatXdk::Chat. Performs no HTTP calls of its own;
  # missing public keys are fetched through the hook passed to
  # {#fetch_public_keys_with} or {#resolve_public_keys_with}.
  class ChatCore
    def initialize
      @chat = ChatXdk::Chat.new
    end

    def load_keys(private_keys_b64, signing_key_version)
      raw = ChatXdk.base64_to_bytes(private_keys_b64)
      @chat.import_keys(
        ChatXdk::ImportKeysParams.new(keys: raw, signing_key_version: signing_key_version)
      )
      @signing_key_version = signing_key_version
    end

    def set_identity(user_id, signing_key_version = @signing_key_version)
      @user_id = user_id
      @signing_key_version = signing_key_version
      @chat.set_identity(
        ChatXdk::SetIdentityParams.new(user_id: user_id, signing_key_version: signing_key_version)
      )
      @chat.set_cache_keys(true)
    end

    # Register a per-user fetcher: given one user_id, returns the records array
    # from GET /2/users/{id}/public_keys. Failures for one user are ignored so
    # the rest of the batch still decrypts.
    def fetch_public_keys_with(fetcher)
      resolve_public_keys_with(lambda do |user_ids|
        user_ids.each_with_object({}) do |uid, out|
          records = fetcher.call(uid)
          out[uid] = records if records
        rescue StandardError => e
          warn "public_keys_fetch_failed user=#{uid} err=#{e}"
        end
      end)
    end

    # Register a batch resolver hook (e.g., SharedPublicKeys#resolve).
    def resolve_public_keys_with(resolver)
      @chat.set_resolve_public_keys(resolver)
    end

    # Register a conversation-keys hook receiving the REST id ("A-B" for 1:1,
    # "g..." for groups) ready to interpolate into GET /2/chat/conversations/{id}/keys.
    def fetch_conversation_keys_with(resolver = nil, &block)
      @chat.set_resolve_conversation_keys(resolver, &block)
    end

    def set_cache_keys(enabled)
      @chat.set_cache_keys(enabled)
    end

    def recover_send(conversation_id, problem, member_ids: nil)
      @chat.recover_send(
        ChatXdk::RecoverSendParams.new(
          conversation_id: conversation_id,
          problem: problem,
          member_ids: member_ids
        )
      )
    end

    def decrypt_events(raw_events, signing_keys: nil)
      @chat.decrypt_events(
        ChatXdk::DecryptEventsParams.new(events: raw_events, signing_keys: signing_keys)
      )
    end

    def decrypt_event(event_b64, conversation_keys: nil, signing_keys: nil)
      @chat.decrypt_event(
        ChatXdk::DecryptEventParams.new(
          event_b64: event_b64,
          conversation_keys: conversation_keys,
          signing_keys: signing_keys
        )
      )
    end

    def encrypt_message(conversation_id, text)
      @chat.encrypt_message(
        ChatXdk::EncryptMessageParams.new(conversation_id: conversation_id, text: text)
      )
    end

    def encrypt_reply(conversation_id, text, reply_to_events)
      events = reply_to_events.is_a?(Array) ? reply_to_events : [reply_to_events]
      @chat.encrypt_reply(
        ChatXdk::EncryptReplyParams.new(
          conversation_id: conversation_id,
          text: text,
          reply_to_events: events
        )
      )
    end

    def prepare_conversation_key_change(conversation_id: nil, public_keys: nil, member_ids: nil)
      @chat.prepare_conversation_key_change(
        ChatXdk::ConversationKeyChangeParams.new(
          conversation_id: conversation_id,
          public_keys: public_keys,
          member_ids: member_ids
        )
      )
    end

    def prepare_conversation_archive(conversation_id, archived)
      @chat.prepare_conversation_archive(
        ChatXdk::ConversationArchiveParams.new(conversation_id: conversation_id, archived: archived)
      )
    end

    def verify(public_key_b64, signature, data)
      @chat.verify(public_key_b64, signature, data)
    end

    def close
      @chat.close
    end
  end
end
