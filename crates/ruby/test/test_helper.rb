# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "json"
require "minitest/autorun"
require "chat_xdk"
require_relative "feature_server"

module TestHelpers
  GROUP = "g900"
  OTHER_GROUP = "g901"
  KEY_VERSION = "1"
  ENFORCED_SEQUENCE = "2100000000000000000"
  UNENFORCED_SEQUENCE = "100"

  def self.repo_root
    dir = File.expand_path("..", __dir__)
    loop do
      return dir if File.exist?(File.join(dir, "tests", "fixtures", "sdk_vectors.json"))

      parent = File.dirname(dir)
      raise "tests/fixtures/sdk_vectors.json not found above #{__dir__}" if parent == dir

      dir = parent
    end
  end

  def self.load_vectors
    @vectors ||= JSON.parse(File.read(File.join(repo_root, "tests", "fixtures", "sdk_vectors.json")))
  end

  def self.b64_decode(str)
    pad = (4 - (str.bytesize % 4)) % 4
    padded = pad == 0 ? str : "#{str}#{'=' * pad}"
    padded.unpack1("m0").force_encoding(Encoding::BINARY)
  end

  def self.b64_encode(bytes)
    [bytes.b].pack("m0")
  end

  # Minimal Thrift TBinaryProtocol helpers to wrap SDK-produced payloads as
  # server-delivered events (matching KeyChangeSignerTest in other bindings).
  def self.write_thrift_string(buf, field_id, value)
    data = value.encode(Encoding::UTF_8).b
    buf << [11, field_id, data.bytesize].pack("CnN")
    buf << data
  end

  def self.write_thrift_struct(buf, field_id, raw_bytes)
    buf << [12, field_id].pack("Cn")
    buf << raw_bytes.b
  end

  def self.delivered_event(event_b64, sequence_id)
    buf = +"".b
    write_thrift_string(buf, 1, sequence_id)
    buf << b64_decode(event_b64)
    b64_encode(buf)
  end

  def self.delivered_action(action, sender_id, conversation_id, sequence_id)
    sig = action.message_event_signature
    sig_buf = +"".b
    write_thrift_string(sig_buf, 1, sig.signature)
    write_thrift_string(sig_buf, 2, sig.public_key_version)
    write_thrift_string(sig_buf, 3, sig.signature_version)
    sig_buf << "\x00".b

    evt = +"".b
    write_thrift_string(evt, 1, sequence_id)
    write_thrift_string(evt, 2, action.message_id)
    write_thrift_string(evt, 3, sender_id)
    write_thrift_string(evt, 4, conversation_id)
    write_thrift_struct(evt, 7, b64_decode(action.encoded_message_event_detail))
    write_thrift_struct(evt, 9, sig_buf)
    evt << "\x00".b
    b64_encode(evt)
  end

  def self.signs?(chat, action, payload)
    sig = action.message_event_signature
    chat.verify(sig.signing_public_key, b64_decode(sig.signature), payload.encode(Encoding::UTF_8).b)
  end

  # A chat with fresh keys for a user, plus the public/signing key entries others hold.
  class Party
    attr_reader :chat, :user_id, :signing_key, :public_key, :record

    def initialize(user_id, set_identity: false, cache_keys: false)
      @user_id = user_id
      @chat = ChatXdk::Chat.new
      reg = @chat.generate_keypairs.public_key
      @signing_key = ChatXdk::SigningKeyEntry.new(
        user_id: user_id,
        public_key_version: KEY_VERSION,
        public_key: reg.signing_public_key,
        identity_public_key: reg.public_key,
        identity_public_key_signature: reg.identity_public_key_signature
      )
      @public_key = ChatXdk::PublicKeyInput.new(
        user_id: user_id,
        identity_public_key: reg.public_key,
        public_key_version: KEY_VERSION
      )
      @record = ChatXdk::PublicKeyRecord.new(
        public_key_version: KEY_VERSION,
        public_key: reg.public_key,
        signing_public_key: reg.signing_public_key,
        identity_public_key_signature: reg.identity_public_key_signature
      )
      if set_identity
        @chat.set_identity(ChatXdk::SetIdentityParams.new(user_id: user_id, signing_key_version: KEY_VERSION))
      end
      @chat.set_cache_keys(true) if cache_keys
    end

    def close
      @chat.close
    end
  end

  # A key change prepared by signer for members in conversation_id, wrapped as delivered.
  class KeyChange
    attr_reader :action, :signer_id, :conversation_id, :event_b64, :key, :version

    def initialize(signer, members, conversation_id, sequence_id: ENFORCED_SEQUENCE)
      params = ChatXdk::ConversationKeyChangeParams.new(
        public_keys: members.map(&:public_key),
        sender_id: signer.user_id,
        signing_key_version: KEY_VERSION,
        conversation_id: conversation_id
      )
      prepared = signer.chat.prepare_conversation_key_change(params)
      @action = prepared.action_signatures.first
      @signer_id = signer.user_id
      @conversation_id = conversation_id
      @event_b64 = TestHelpers.delivered_action(@action, @signer_id, conversation_id, sequence_id)
      @key = prepared.conversation_key
      @version = prepared.conversation_key_version
    end

    def at_sequence(sequence_id)
      copy = dup
      copy.instance_variable_set(
        :@event_b64,
        TestHelpers.delivered_action(@action, @signer_id, @conversation_id, sequence_id)
      )
      copy
    end
  end

  def self.sent_message(sender, conversation_id, key_change, text, sequence_id: "9001")
    payload = sender.chat.encrypt_message(
      ChatXdk::EncryptMessageParams.new(
        conversation_id: conversation_id,
        text: text,
        sender_id: sender.user_id,
        signing_key_version: KEY_VERSION,
        conversation_key: key_change.key,
        conversation_key_version: key_change.version
      )
    )
    delivered_event(payload.event_b64, sequence_id)
  end
end

# Keep feature switches offline by default across the entire test suite.
FeatureServer.keep_offline
