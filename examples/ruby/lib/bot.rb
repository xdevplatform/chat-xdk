# frozen_string_literal: true

require_relative "chat_core"
require_relative "multi_user"
require_relative "x_api"

module ChatBot
  # Simple polling echo bot demonstrating batch decrypt + encrypted reply.
  class Bot
    def initialize(api:, user_id:, private_keys_b64:, signing_key_version:)
      @api = api
      @user_id = user_id
      @seen_message_ids = {}
      @public_keys = SharedPublicKeys.new(->(uid) { @api.get_public_keys(uid) })
      @core = ChatCore.new
      @core.load_keys(private_keys_b64, signing_key_version)
      @core.set_identity(user_id)
      @core.resolve_public_keys_with(@public_keys.method(:resolve))
    end

    def poll_once
      @api.get_conversations.each do |conv|
        conv_id = conv["id"]
        next unless conv_id

        raw_events = @api.get_conversation_events(conv_id)
        next if raw_events.empty?

        batch = @core.decrypt_events(raw_events)
        batch.events.each do |decrypted|
          evt = decrypted.event
          next unless evt["type"] == "Message"
          next if evt["sender_id"] == @user_id

          msg_id = evt["message_id"]
          next if msg_id && @seen_message_ids[msg_id]

          @seen_message_ids[msg_id] = true if msg_id
          text = evt.dig("content", "text").to_s
          next if text.empty?

          reply = @core.encrypt_reply(conv_id, "Echo: #{text}", decrypted.original_b64)
          @api.send_message(conv_id, reply)
        end
      end
    end

    def close
      @core.close
    end
  end
end
