# frozen_string_literal: true

require "json"

module ChatXdk
  # A screen-capture setting signed by {Chat#prepare_screen_capture}.
  #
  # Blocking names are the events X clients sign. Detection names are the
  # events this SDK's verifier reconstructs.
  module ScreenCaptureChange
    BLOCKING_ENABLED = "BlockingEnabled"
    BLOCKING_DISABLED = "BlockingDisabled"
    DETECTION_ENABLED = "DetectionEnabled"
    DETECTION_DISABLED = "DetectionDisabled"
  end

  # Why a key change's signature did not verify.
  module UnverifiedKeyChangeReason
    MISSING_SIGNING_KEY = "MissingSigningKey"
    REJECTED_SIGNING_KEY = "RejectedSigningKey"
    INVALID_SIGNATURE = "InvalidSignature"
    UNVERIFIABLE = "Unverifiable"
  end

  # Why this identity could not decrypt the conversation key a key change carries.
  module UndecryptableKeyChangeReason
    LOCKED = "Locked"
    NOT_A_RECIPIENT = "NotARecipient"
    OTHER_KEY_VERSION = "OtherKeyVersion"
    DECRYPTION_FAILED = "DecryptionFailed"
  end

  # The user's identity and signing public keys (base64).
  class PublicKeys
    attr_reader :identity, :signing

    def initialize(identity:, signing:)
      @identity = identity
      @signing = signing
    end

    def self.from_h(hash)
      new(identity: hash["identity"].to_s, signing: hash["signing"].to_s)
    end

    def to_h
      { "identity" => @identity, "signing" => @signing }
    end

    def to_json(*args)
      to_h.to_json(*args)
    end
  end

  # Registration fields expected by POST /2/users/{id}/public_keys.
  class PublicKeyRegistration
    attr_reader :identity_public_key_signature, :public_key, :public_key_fingerprint,
                :registration_method, :signing_public_key, :signing_public_key_signature

    def initialize(
      identity_public_key_signature:,
      public_key:,
      registration_method:,
      signing_public_key:,
      public_key_fingerprint: nil,
      signing_public_key_signature: nil
    )
      @identity_public_key_signature = identity_public_key_signature
      @public_key = public_key
      @public_key_fingerprint = public_key_fingerprint
      @registration_method = registration_method
      @signing_public_key = signing_public_key
      @signing_public_key_signature = signing_public_key_signature
    end

    def self.from_h(hash)
      new(
        identity_public_key_signature: hash["identity_public_key_signature"].to_s,
        public_key: hash["public_key"].to_s,
        public_key_fingerprint: hash["public_key_fingerprint"],
        registration_method: hash["registration_method"].to_s,
        signing_public_key: hash["signing_public_key"].to_s,
        signing_public_key_signature: hash["signing_public_key_signature"]
      )
    end

    def to_h
      h = {
        "identity_public_key_signature" => @identity_public_key_signature,
        "public_key" => @public_key,
        "registration_method" => @registration_method,
        "signing_public_key" => @signing_public_key
      }
      h["public_key_fingerprint"] = @public_key_fingerprint unless @public_key_fingerprint.nil?
      h["signing_public_key_signature"] = @signing_public_key_signature unless @signing_public_key_signature.nil?
      h
    end

    def to_json(*args)
      to_h.to_json(*args)
    end
  end

  # Returned by {Chat#generate_keypairs}.
  class PublicKeyRegistrationPayload
    attr_reader :public_key

    def initialize(public_key:)
      @public_key = public_key
    end

    def self.from_h(hash)
      new(public_key: PublicKeyRegistration.from_h(hash["public_key"] || {}))
    end

    def to_h
      { "public_key" => @public_key.to_h }
    end

    def to_json(*args)
      to_h.to_json(*args)
    end
  end

  # Signature metadata for a sent message.
  class SignatureInfo
    attr_reader :public_key_version, :signature_version

    def initialize(public_key_version:, signature_version:)
      @public_key_version = public_key_version
      @signature_version = signature_version
    end

    def self.from_h(hash)
      new(
        public_key_version: hash["public_key_version"].to_s,
        signature_version: hash["signature_version"].to_s
      )
    end

    def to_h
      {
        "public_key_version" => @public_key_version,
        "signature_version" => @signature_version
      }
    end

    def to_json(*args)
      to_h.to_json(*args)
    end
  end

  # Encrypted message payload ready to POST to the X API.
  # Returned by all encrypt_* methods.
  class SendPayload
    attr_reader :message_id, :event_b64, :encoded_message_create_event, :signature,
                :encoded_message_event_signature, :signature_info, :conversation_key_version,
                :should_notify, :xdk_version, :rest_conversation_id, :request_body

    def initialize(
      message_id:,
      event_b64:,
      encoded_message_create_event:,
      signature:,
      encoded_message_event_signature:,
      signature_info:,
      conversation_key_version:,
      should_notify:,
      xdk_version:,
      rest_conversation_id: "",
      request_body: {}
    )
      @message_id = message_id
      @event_b64 = event_b64
      @encoded_message_create_event = encoded_message_create_event
      @signature = signature
      @encoded_message_event_signature = encoded_message_event_signature
      @signature_info = signature_info
      @conversation_key_version = conversation_key_version
      @should_notify = should_notify
      @xdk_version = xdk_version
      @rest_conversation_id = rest_conversation_id
      @request_body = request_body
    end

    def self.from_h(hash)
      new(
        message_id: hash["message_id"].to_s,
        event_b64: hash["event_b64"].to_s,
        encoded_message_create_event: hash["encoded_message_create_event"].to_s,
        signature: hash["signature"].to_s,
        encoded_message_event_signature: hash["encoded_message_event_signature"].to_s,
        signature_info: SignatureInfo.from_h(hash["signature_info"] || {}),
        conversation_key_version: hash["conversation_key_version"].to_s,
        should_notify: hash["should_notify"] == true,
        xdk_version: hash["xdk_version"].to_s,
        rest_conversation_id: hash["rest_conversation_id"].to_s,
        request_body: hash["request_body"] || {}
      )
    end

    def to_h
      {
        "message_id" => @message_id,
        "event_b64" => @event_b64,
        "encoded_message_create_event" => @encoded_message_create_event,
        "signature" => @signature,
        "encoded_message_event_signature" => @encoded_message_event_signature,
        "signature_info" => @signature_info.to_h,
        "conversation_key_version" => @conversation_key_version,
        "should_notify" => @should_notify,
        "xdk_version" => @xdk_version,
        "rest_conversation_id" => @rest_conversation_id,
        "request_body" => @request_body
      }
    end

    def to_json(*args)
      to_h.to_json(*args)
    end
  end

  # Connected-app signature included on a {MessageEventSignature} in connected-app mode.
  class ThirdPartyAppSignature
    attr_reader :signature, :public_key_version, :signature_version,
                :client_application_id, :owner_user_id

    def initialize(
      signature:,
      public_key_version:,
      signature_version:,
      client_application_id: nil,
      owner_user_id: nil
    )
      @signature = signature
      @public_key_version = public_key_version
      @signature_version = signature_version
      @client_application_id = client_application_id
      @owner_user_id = owner_user_id
    end

    def self.from_h(hash)
      new(
        signature: hash["signature"].to_s,
        public_key_version: hash["public_key_version"].to_s,
        signature_version: hash["signature_version"].to_s,
        client_application_id: hash["client_application_id"]&.to_s,
        owner_user_id: hash["owner_user_id"]&.to_s
      )
    end

    def to_h
      h = {
        "signature" => @signature,
        "public_key_version" => @public_key_version,
        "signature_version" => @signature_version
      }
      h["client_application_id"] = @client_application_id unless @client_application_id.nil?
      h["owner_user_id"] = @owner_user_id unless @owner_user_id.nil?
      h
    end

    def to_json(*args)
      to_h.to_json(*args)
    end
  end

  # A connected-app entry skipped when preparing conversation keys because its
  # fields or keys were invalid.
  class SkippedConnectedApp
    attr_reader :client_app_id, :reason

    def initialize(client_app_id:, reason:)
      @client_app_id = client_app_id
      @reason = reason
    end

    def self.from_h(hash)
      new(
        client_app_id: hash["client_app_id"].to_s,
        reason: hash["reason"].to_s
      )
    end

    def to_h
      {
        "client_app_id" => @client_app_id,
        "reason" => @reason
      }
    end

    def to_json(*args)
      to_h.to_json(*args)
    end
  end

  # The signature of an {ActionSignature}.
  class MessageEventSignature
    attr_reader :signature, :signature_version, :public_key_version, :signing_public_key,
                :third_party_app_signature

    def initialize(
      signature: "",
      signature_version: "",
      public_key_version: "",
      signing_public_key: "",
      third_party_app_signature: nil
    )
      @signature = signature
      @signature_version = signature_version
      @public_key_version = public_key_version
      @signing_public_key = signing_public_key
      @third_party_app_signature = third_party_app_signature
    end

    def self.from_h(hash)
      raw_app = hash["third_party_app_signature"]
      new(
        signature: hash["signature"].to_s,
        signature_version: hash["signature_version"].to_s,
        public_key_version: hash["public_key_version"].to_s,
        signing_public_key: hash["signing_public_key"].to_s,
        third_party_app_signature: raw_app.nil? ? nil : ThirdPartyAppSignature.from_h(raw_app)
      )
    end

    def to_h
      h = {}
      h["signature"] = @signature unless @signature.nil? || @signature.empty?
      h["signature_version"] = @signature_version unless @signature_version.nil? || @signature_version.empty?
      h["public_key_version"] = @public_key_version unless @public_key_version.nil? || @public_key_version.empty?
      h["signing_public_key"] = @signing_public_key unless @signing_public_key.nil? || @signing_public_key.empty?
      h["third_party_app_signature"] = @third_party_app_signature.to_h unless @third_party_app_signature.nil?
      h
    end

    def to_json(*args)
      to_h.to_json(*args)
    end
  end

  # Signed action authenticating a conversation key change, group change,
  # message delete, or read receipt.
  class ActionSignature
    attr_reader :message_id, :encoded_message_event_detail, :message_event_signature

    def initialize(message_id:, encoded_message_event_detail:, message_event_signature:)
      @message_id = message_id
      @encoded_message_event_detail = encoded_message_event_detail
      @message_event_signature = message_event_signature
    end

    def self.from_h(hash)
      new(
        message_id: hash["message_id"].to_s,
        encoded_message_event_detail: hash["encoded_message_event_detail"].to_s,
        message_event_signature: MessageEventSignature.from_h(hash["message_event_signature"] || {})
      )
    end

    def to_h
      {
        "message_id" => @message_id,
        "encoded_message_event_detail" => @encoded_message_event_detail,
        "message_event_signature" => @message_event_signature.to_h
      }
    end

    def to_json(*args)
      to_h.to_json(*args)
    end
  end

  # Signed actions for a request that does not rotate a conversation key.
  class PreparedAction
    attr_reader :action_signatures, :rest_conversation_id, :request_body

    def initialize(action_signatures:, rest_conversation_id: "", request_body: {})
      @action_signatures = action_signatures
      @rest_conversation_id = rest_conversation_id
      @request_body = request_body
    end

    def self.from_h(hash)
      sigs = (hash["action_signatures"] || []).map { |s| ActionSignature.from_h(s) }
      new(
        action_signatures: sigs,
        rest_conversation_id: hash["rest_conversation_id"].to_s,
        request_body: hash["request_body"] || {}
      )
    end

    def to_h
      {
        "action_signatures" => @action_signatures.map(&:to_h),
        "rest_conversation_id" => @rest_conversation_id,
        "request_body" => @request_body
      }
    end

    def to_json(*args)
      to_h.to_json(*args)
    end
  end

  # A signed group title or description change.
  class PreparedGroupMetadataChange
    attr_reader :encrypted_value, :conversation_key_version, :action_signatures,
                :rest_conversation_id, :request_body

    def initialize(
      encrypted_value:,
      conversation_key_version:,
      action_signatures:,
      rest_conversation_id: "",
      request_body: {}
    )
      @encrypted_value = encrypted_value
      @conversation_key_version = conversation_key_version
      @action_signatures = action_signatures
      @rest_conversation_id = rest_conversation_id
      @request_body = request_body
    end

    def self.from_h(hash)
      sigs = (hash["action_signatures"] || []).map { |s| ActionSignature.from_h(s) }
      new(
        encrypted_value: hash["encrypted_value"].to_s,
        conversation_key_version: hash["conversation_key_version"].to_s,
        action_signatures: sigs,
        rest_conversation_id: hash["rest_conversation_id"].to_s,
        request_body: hash["request_body"] || {}
      )
    end

    def to_h
      {
        "encrypted_value" => @encrypted_value,
        "conversation_key_version" => @conversation_key_version,
        "action_signatures" => @action_signatures.map(&:to_h),
        "rest_conversation_id" => @rest_conversation_id,
        "request_body" => @request_body
      }
    end

    def to_json(*args)
      to_h.to_json(*args)
    end
  end

  # One participant's copy of a conversation key, encrypted to their identity key.
  class ConversationParticipantKey
    attr_reader :user_id, :encrypted_conversation_key, :public_key_version

    def initialize(user_id:, encrypted_conversation_key:, public_key_version:)
      @user_id = user_id
      @encrypted_conversation_key = encrypted_conversation_key
      @public_key_version = public_key_version
    end

    def self.from_h(hash)
      new(
        user_id: hash["user_id"].to_s,
        encrypted_conversation_key: hash["encrypted_conversation_key"].to_s,
        public_key_version: hash["public_key_version"].to_s
      )
    end

    def to_h
      {
        "user_id" => @user_id,
        "encrypted_conversation_key" => @encrypted_conversation_key,
        "public_key_version" => @public_key_version
      }
    end

    def to_json(*args)
      to_h.to_json(*args)
    end
  end

  # Returned by prepare_conversation_key_change, prepare_group_create,
  # prepare_group_members_change, and prepare_group_members_remove.
  #
  # {#conversation_key} holds raw secret key bytes: it is omitted from {#to_h}
  # and {#to_json}, and redacted in {#inspect}.
  class PreparedConversationChange
    attr_reader :conversation_id, :conversation_key, :conversation_key_version,
                :conversation_participant_keys, :connected_app_conversation_keys,
                :action_signatures, :encrypted_title, :encrypted_description,
                :rest_conversation_id, :request_body, :skipped_connected_apps

    def initialize(
      conversation_id:,
      conversation_key:,
      conversation_key_version:,
      conversation_participant_keys:,
      action_signatures:,
      connected_app_conversation_keys: [],
      encrypted_title: nil,
      encrypted_description: nil,
      rest_conversation_id: "",
      request_body: {},
      skipped_connected_apps: []
    )
      @conversation_id = conversation_id
      @conversation_key = conversation_key
      @conversation_key_version = conversation_key_version
      @conversation_participant_keys = conversation_participant_keys
      @connected_app_conversation_keys = connected_app_conversation_keys
      @action_signatures = action_signatures
      @encrypted_title = encrypted_title
      @encrypted_description = encrypted_description
      @rest_conversation_id = rest_conversation_id
      @request_body = request_body
      @skipped_connected_apps = skipped_connected_apps
    end

    def self.from_h(hash)
      raw_key = hash["conversation_key"] ? Native.b64_decode(hash["conversation_key"]) : nil
      pks = (hash["conversation_participant_keys"] || []).map { |k| ConversationParticipantKey.from_h(k) }
      app_keys = (hash["connected_app_conversation_keys"] || []).map { |k| ConversationParticipantKey.from_h(k) }
      sigs = (hash["action_signatures"] || []).map { |s| ActionSignature.from_h(s) }
      skipped = (hash["skipped_connected_apps"] || []).map { |s| SkippedConnectedApp.from_h(s) }
      new(
        conversation_id: hash["conversation_id"].to_s,
        conversation_key: raw_key,
        conversation_key_version: hash["conversation_key_version"].to_s,
        conversation_participant_keys: pks,
        connected_app_conversation_keys: app_keys,
        action_signatures: sigs,
        encrypted_title: hash["encrypted_title"],
        encrypted_description: hash["encrypted_description"],
        rest_conversation_id: hash["rest_conversation_id"].to_s,
        request_body: hash["request_body"] || {},
        skipped_connected_apps: skipped
      )
    end

    def to_h
      h = {
        "conversation_id" => @conversation_id,
        "conversation_key_version" => @conversation_key_version,
        "conversation_participant_keys" => @conversation_participant_keys.map(&:to_h),
        "action_signatures" => @action_signatures.map(&:to_h),
        "rest_conversation_id" => @rest_conversation_id,
        "request_body" => @request_body
      }
      unless @connected_app_conversation_keys.empty?
        h["connected_app_conversation_keys"] = @connected_app_conversation_keys.map(&:to_h)
      end
      h["encrypted_title"] = @encrypted_title unless @encrypted_title.nil?
      h["encrypted_description"] = @encrypted_description unless @encrypted_description.nil?
      unless @skipped_connected_apps.empty?
        h["skipped_connected_apps"] = @skipped_connected_apps.map(&:to_h)
      end
      h
    end

    def to_json(*args)
      to_h.to_json(*args)
    end

    def inspect
      "#<#{self.class.name} conversation_id=#{@conversation_id.inspect} " \
        "conversation_key=[REDACTED] " \
        "conversation_key_version=#{@conversation_key_version.inspect} " \
        "participants=#{@conversation_participant_keys.length} " \
        "connected_apps=#{@connected_app_conversation_keys.length} " \
        "action_signatures=#{@action_signatures.length}>"
    end
  end

  # One connected-app entry from GET /2/users/{id}/public_keys (connected_apps).
  class ConnectedApp
    attr_accessor :client_app_id, :owner_id, :public_key, :public_key_version,
                  :signing_public_key, :identity_public_key_signature

    def initialize(
      client_app_id: "",
      owner_id: "",
      public_key: "",
      public_key_version: "",
      signing_public_key: "",
      identity_public_key_signature: ""
    )
      @client_app_id = client_app_id.nil? ? "" : client_app_id.to_s
      @owner_id = owner_id.nil? ? "" : owner_id.to_s
      @public_key = public_key.to_s
      @public_key_version = public_key_version.nil? ? "" : public_key_version.to_s
      @signing_public_key = signing_public_key.to_s
      @identity_public_key_signature = identity_public_key_signature.to_s
    end

    def self.from_h(hash)
      return hash if hash.is_a?(self)
      raise ArgumentError, "expected Hash or ConnectedApp" unless hash.is_a?(Hash)

      lookup = lambda do |snake, camel|
        if hash.key?(snake)
          hash[snake]
        elsif hash.key?(snake.to_sym)
          hash[snake.to_sym]
        elsif hash.key?(camel)
          hash[camel]
        elsif hash.key?(camel.to_sym)
          hash[camel.to_sym]
        end
      end

      new(
        client_app_id: lookup.call("client_app_id", "clientAppId"),
        owner_id: lookup.call("owner_id", "ownerId"),
        public_key: lookup.call("public_key", "publicKey").to_s,
        public_key_version: lookup.call("public_key_version", "publicKeyVersion"),
        signing_public_key: lookup.call("signing_public_key", "signingPublicKey").to_s,
        identity_public_key_signature: lookup.call("identity_public_key_signature", "identityPublicKeySignature").to_s
      )
    end

    def to_h
      {
        "client_app_id" => @client_app_id,
        "owner_id" => @owner_id,
        "public_key" => @public_key,
        "public_key_version" => @public_key_version,
        "signing_public_key" => @signing_public_key,
        "identity_public_key_signature" => @identity_public_key_signature
      }
    end
  end

  # A participant's signing key entry for verification.
  class SigningKeyEntry
    attr_accessor :user_id, :public_key_version, :public_key,
                  :identity_public_key, :identity_public_key_signature,
                  :connected_apps, :connected_apps_version, :connected_apps_binding_signature

    def initialize(
      user_id:,
      public_key_version:,
      public_key:,
      identity_public_key:,
      identity_public_key_signature:,
      connected_apps: nil,
      connected_apps_version: nil,
      connected_apps_binding_signature: nil
    )
      @user_id = user_id
      @public_key_version = public_key_version
      @public_key = public_key
      @identity_public_key = identity_public_key
      @identity_public_key_signature = identity_public_key_signature
      @connected_apps = connected_apps
      @connected_apps_version = connected_apps_version
      @connected_apps_binding_signature = connected_apps_binding_signature
    end

    def to_h
      h = {
        "user_id" => @user_id,
        "public_key_version" => @public_key_version,
        "public_key" => @public_key,
        "identity_public_key" => @identity_public_key,
        "identity_public_key_signature" => @identity_public_key_signature
      }
      unless @connected_apps.nil?
        h["connected_apps"] = @connected_apps.map { |a| a.is_a?(ConnectedApp) ? a.to_h : a }
      end
      h["connected_apps_version"] = @connected_apps_version unless @connected_apps_version.nil?
      h["connected_apps_binding_signature"] = @connected_apps_binding_signature unless @connected_apps_binding_signature.nil?
      h
    end
  end

  # A participant's identity key for the prepare methods.
  class PublicKeyInput
    attr_accessor :user_id, :identity_public_key, :public_key_version, :connected_apps

    def initialize(user_id:, identity_public_key:, public_key_version:, connected_apps: nil)
      @user_id = user_id
      @identity_public_key = identity_public_key
      @public_key_version = public_key_version
      @connected_apps = connected_apps
    end

    def to_h
      h = {
        "user_id" => @user_id,
        "identity_public_key" => @identity_public_key,
        "public_key_version" => @public_key_version
      }
      unless @connected_apps.nil?
        h["connected_apps"] = @connected_apps.map { |a| a.is_a?(ConnectedApp) ? a.to_h : a }
      end
      h
    end
  end

  # One of a user's public keys as returned in the data array of
  # GET /2/users/{id}/public_keys.
  class PublicKeyRecord
    attr_accessor :public_key_version, :public_key, :signing_public_key,
                  :identity_public_key_signature, :connected_apps,
                  :connected_apps_version, :connected_apps_binding_signature

    def initialize(
      public_key_version: "",
      public_key: "",
      signing_public_key: "",
      identity_public_key_signature: "",
      connected_apps: nil,
      connected_apps_version: nil,
      connected_apps_binding_signature: nil
    )
      @public_key_version = public_key_version.nil? ? "" : public_key_version.to_s
      @public_key = public_key.to_s
      @signing_public_key = signing_public_key.to_s
      @identity_public_key_signature = identity_public_key_signature.to_s
      @connected_apps = connected_apps
      @connected_apps_version = connected_apps_version.nil? ? nil : connected_apps_version.to_s
      @connected_apps_binding_signature = connected_apps_binding_signature
    end

    def self.from_h(hash)
      return hash if hash.is_a?(self)
      raise ArgumentError, "expected Hash or PublicKeyRecord" unless hash.is_a?(Hash)

      lookup = lambda do |snake, camel|
        if hash.key?(snake)
          hash[snake]
        elsif hash.key?(snake.to_sym)
          hash[snake.to_sym]
        elsif hash.key?(camel)
          hash[camel]
        elsif hash.key?(camel.to_sym)
          hash[camel.to_sym]
        end
      end

      ver = lookup.call("public_key_version", "publicKeyVersion")
      raw_apps = lookup.call("connected_apps", "connectedApps")
      apps = raw_apps.nil? ? nil : raw_apps.map { |a| ConnectedApp.from_h(a) }
      apps_ver = lookup.call("connected_apps_version", "connectedAppsVersion")
      apps_sig = lookup.call("connected_apps_binding_signature", "connectedAppsBindingSignature")
      new(
        public_key_version: ver.nil? ? "" : ver.to_s,
        public_key: lookup.call("public_key", "publicKey").to_s,
        signing_public_key: lookup.call("signing_public_key", "signingPublicKey").to_s,
        identity_public_key_signature: lookup.call("identity_public_key_signature", "identityPublicKeySignature").to_s,
        connected_apps: apps,
        connected_apps_version: apps_ver.nil? ? nil : apps_ver.to_s,
        connected_apps_binding_signature: apps_sig.nil? ? nil : apps_sig.to_s
      )
    end

    def to_h
      h = {
        "public_key_version" => @public_key_version,
        "public_key" => @public_key,
        "signing_public_key" => @signing_public_key,
        "identity_public_key_signature" => @identity_public_key_signature
      }
      unless @connected_apps.nil?
        h["connected_apps"] = @connected_apps.map { |a| a.is_a?(ConnectedApp) ? a.to_h : a }
      end
      h["connected_apps_version"] = @connected_apps_version unless @connected_apps_version.nil?
      h["connected_apps_binding_signature"] = @connected_apps_binding_signature unless @connected_apps_binding_signature.nil?
      h
    end
  end

  # Conversation keys extracted from KeyChange events.
  class ConversationKeyResult
    attr_reader :keys, :keys_by_conversation, :latest_version, :latest_versions

    def initialize(keys:, keys_by_conversation:, latest_version:, latest_versions:)
      @keys = keys
      @keys_by_conversation = keys_by_conversation
      @latest_version = latest_version
      @latest_versions = latest_versions
    end

    def self.from_h(hash)
      hash ||= {}
      keys = parse_key_map(hash["keys"])
      keys_by_conv = {}
      (hash["keys_by_conversation"] || {}).each do |conv_id, ver_map|
        keys_by_conv[conv_id] = parse_key_map(ver_map)
      end
      latest_versions = {}
      (hash["latest_versions"] || {}).each do |conv_id, ver|
        latest_versions[conv_id] = ver.to_s
      end
      new(
        keys: keys,
        keys_by_conversation: keys_by_conv,
        latest_version: hash["latest_version"],
        latest_versions: latest_versions
      )
    end

    def self.parse_key_map(raw)
      out = {}
      return out unless raw.is_a?(Hash)

      raw.each do |ver, b64|
        out[ver.to_s] = Native.b64_decode(b64)
      end
      out
    end
    private_class_method :parse_key_map

    def inspect
      "#<#{self.class.name} keys=[REDACTED:#{@keys.length}] " \
        "conversations=#{@keys_by_conversation.length} " \
        "latest_version=#{@latest_version.inspect} " \
        "latest_versions=#{@latest_versions.inspect}>"
    end
  end

  # Width and height returned by {ChatXdk.detect_image_dimensions}.
  class ImageDimensions
    attr_reader :width, :height

    def initialize(width:, height:)
      @width = width
      @height = height
    end

    def self.from_h(hash)
      new(width: hash["width"].to_i, height: hash["height"].to_i)
    end

    def ==(other)
      other.is_a?(ImageDimensions) && @width == other.width && @height == other.height
    end
  end

  # One event decrypted by {Chat#decrypt_events}.
  class DecryptedEvent
    attr_reader :event, :original_b64

    def initialize(event:, original_b64: nil)
      @event = event
      @original_b64 = original_b64
    end

    def self.from_h(hash)
      new(event: hash["event"], original_b64: hash["original_b64"])
    end
  end

  # A key change whose key was decrypted but whose signature did not verify.
  class UnverifiedKeyChange
    attr_reader :reason, :key_dropped, :conversation_id, :conversation_key_version,
                :sender_id, :public_key_version

    def initialize(
      reason:,
      key_dropped:,
      conversation_id:,
      conversation_key_version:,
      sender_id:,
      public_key_version:
    )
      @reason = reason
      @key_dropped = key_dropped
      @conversation_id = conversation_id
      @conversation_key_version = conversation_key_version
      @sender_id = sender_id
      @public_key_version = public_key_version
    end

    def self.from_h(hash)
      new(
        reason: hash["reason"].to_s,
        key_dropped: hash["key_dropped"] == true,
        conversation_id: hash["conversation_id"],
        conversation_key_version: hash["conversation_key_version"].to_s,
        sender_id: hash["sender_id"],
        public_key_version: hash["public_key_version"]
      )
    end
  end

  # A key change whose conversation key this identity could not decrypt.
  class UndecryptableKeyChange
    attr_reader :reason, :conversation_id, :conversation_key_version, :sender_id

    def initialize(reason:, conversation_id:, conversation_key_version:, sender_id:)
      @reason = reason
      @conversation_id = conversation_id
      @conversation_key_version = conversation_key_version
      @sender_id = sender_id
    end

    def self.from_h(hash)
      new(
        reason: hash["reason"].to_s,
        conversation_id: hash["conversation_id"],
        conversation_key_version: hash["conversation_key_version"].to_s,
        sender_id: hash["sender_id"]
      )
    end
  end

  # A signing key rejected because its identity binding did not verify.
  class RejectedSigningKey
    attr_reader :user_id, :public_key_version

    def initialize(user_id:, public_key_version:)
      @user_id = user_id
      @public_key_version = public_key_version
    end

    def self.from_h(hash)
      new(user_id: hash["user_id"].to_s, public_key_version: hash["public_key_version"].to_s)
    end
  end

  # A signing key missing from the keys a decrypt_events call verified with.
  class MissingSigningKey
    attr_reader :user_id, :public_key_version

    def initialize(user_id:, public_key_version:)
      @user_id = user_id
      @public_key_version = public_key_version
    end

    def self.from_h(hash)
      new(user_id: hash["user_id"].to_s, public_key_version: hash["public_key_version"].to_s)
    end

    def to_h
      { "user_id" => @user_id, "public_key_version" => @public_key_version }
    end
  end

  # Result of {Chat#decrypt_events}.
  class DecryptEventsResult
    attr_reader :events, :conversation_keys, :errors, :unverified_key_changes,
                :undecryptable_key_changes, :rejected_signing_keys, :missing_signing_keys

    def initialize(
      events:,
      conversation_keys:,
      errors:,
      unverified_key_changes:,
      undecryptable_key_changes:,
      rejected_signing_keys:,
      missing_signing_keys:
    )
      @events = events
      @conversation_keys = conversation_keys
      @errors = errors
      @unverified_key_changes = unverified_key_changes
      @undecryptable_key_changes = undecryptable_key_changes
      @rejected_signing_keys = rejected_signing_keys
      @missing_signing_keys = missing_signing_keys
    end

    def self.from_h(hash)
      events = (hash["events"] || []).map { |el| DecryptedEvent.from_h(el) }
      conv_keys = ConversationKeyResult.from_h(hash["conversation_keys"])
      errors = {}
      (hash["errors"] || {}).each { |k, v| errors[k.to_s] = v.to_s }
      unverified = parse_indexed(hash["unverified_key_changes"], UnverifiedKeyChange)
      undecryptable = parse_indexed(hash["undecryptable_key_changes"], UndecryptableKeyChange)
      rejected = parse_indexed(hash["rejected_signing_keys"], RejectedSigningKey)
      missing = parse_indexed(hash["missing_signing_keys"], MissingSigningKey)

      new(
        events: events,
        conversation_keys: conv_keys,
        errors: errors,
        unverified_key_changes: unverified,
        undecryptable_key_changes: undecryptable,
        rejected_signing_keys: rejected,
        missing_signing_keys: missing
      )
    end

    def self.parse_indexed(raw, klass)
      out = {}
      return out unless raw.is_a?(Hash)

      raw.each { |k, v| out[k.to_s] = klass.from_h(v) }
      out
    end
    private_class_method :parse_indexed
  end

  # One conversation key record.
  class ConversationKeyRecord
    attr_reader :key_version, :conversation_id, :encoded_event

    def initialize(key_version: "", conversation_id: "", encoded_event: "")
      @key_version = key_version.nil? ? "" : key_version.to_s
      @conversation_id = conversation_id.nil? ? "" : conversation_id.to_s
      @encoded_event = encoded_event.nil? ? "" : encoded_event.to_s
    end

    def self.from_h(hash)
      h = hash || {}
      new(
        key_version: h["key_version"] || h[:key_version],
        conversation_id: h["conversation_id"] || h[:conversation_id],
        encoded_event: h["encoded_event"] || h[:encoded_event]
      )
    end

    def to_h
      {
        "key_version" => @key_version,
        "conversation_id" => @conversation_id,
        "encoded_event" => @encoded_event
      }
    end

    def to_json(*args)
      to_h.to_json(*args)
    end
  end

  # Send problem passed to {Chat#recover_send}.
  module SendProblem
    CONVERSATION_KEY_OUT_OF_DATE = "conversation_key_out_of_date"
    RECIPIENT_KEY_CHANGED = "recipient_key_changed"
  end

  # Action returned by {Chat#recover_send}.
  module SendRecoveryAction
    REENCRYPT = "reencrypt"
    ROTATE_KEY = "rotate_key"
  end

  # Parameters for {Chat#recover_send}.
  class RecoverSendParams
    attr_reader :conversation_id, :problem, :member_ids, :conversation_keys,
                :public_keys, :sender_id, :signing_key_version

    def initialize(
      conversation_id:,
      problem:,
      member_ids: nil,
      conversation_keys: nil,
      public_keys: nil,
      sender_id: nil,
      signing_key_version: nil
    )
      @conversation_id = conversation_id
      @problem = problem
      @member_ids = member_ids
      @conversation_keys = conversation_keys
      @public_keys = public_keys
      @sender_id = sender_id
      @signing_key_version = signing_key_version
    end
  end

  # Result of {Chat#recover_send}.
  class SendRecovery
    attr_reader :action, :conversation_key_version, :key_change

    def initialize(action:, conversation_key_version:, key_change: nil)
      @action = action
      @conversation_key_version = conversation_key_version
      @key_change = key_change
    end

    def self.from_h(hash)
      h = hash || {}
      new(
        action: h["action"].to_s,
        conversation_key_version: h["conversation_key_version"].to_s,
        key_change: h["key_change"].nil? ? nil : PreparedConversationChange.from_h(h["key_change"])
      )
    end
  end

  # A group title or description as carried by a received group change event.
  class GroupText
    attr_reader :kind, :text, :raw

    def initialize(kind:, text: nil, raw: nil)
      @kind = kind
      @text = text
      @raw = raw
    end

    def self.from_h(hash)
      return nil if hash.nil?
      return hash if hash.is_a?(self)

      new(
        kind: hash["kind"] || hash[:kind],
        text: hash.key?("text") ? hash["text"] : hash[:text],
        raw: hash.key?("raw") ? hash["raw"] : hash[:raw]
      )
    end

    def to_h
      h = { "kind" => @kind }
      h["text"] = @text unless @text.nil?
      h["raw"] = @raw unless @raw.nil?
      h
    end
  end

  # Rich-text entity descriptor with half-open [start, end) UTF-16 code-unit
  # offsets (0 <= start < end <= utf16_len, without splitting a surrogate pair).
  # Convert Ruby character indices or UTF-8 byte offsets with
  # {ChatXdk.code_point_offset_to_utf16} and {ChatXdk.utf8_byte_offset_to_utf16}.
  class EntityDescriptor
    attr_accessor :start, :end, :entity_type

    def initialize(start, end_offset, entity_type)
      @start = start
      @end = end_offset
      @entity_type = entity_type
    end

    def to_tuple
      [@start, @end, @entity_type]
    end
  end

  # An encrypted preview image (banner or favicon) referenced by a URL card.
  class UrlAttachmentImageDescriptor
    attr_accessor :media_hash_key, :filesize_bytes, :filename, :width, :height

    def initialize(media_hash_key:, filesize_bytes:, filename:, width: nil, height: nil)
      @media_hash_key = media_hash_key
      @filesize_bytes = filesize_bytes
      @filename = filename
      @width = width
      @height = height
    end

    def to_h
      h = {
        "media_hash_key" => @media_hash_key,
        "filesize_bytes" => @filesize_bytes,
        "filename" => @filename
      }
      h["width"] = @width unless @width.nil?
      h["height"] = @height unless @height.nil?
      h
    end
  end

  # Attachment descriptor created by {.media}, {.url_card}, or {.post}.
  class AttachmentDescriptor
    attr_reader :attachment_type, :media_hash_key, :width, :height,
                :filesize_bytes, :filename, :media_type, :duration_millis,
                :plaintext_sha256, :url, :display_title, :banner_image,
                :favicon_image, :rest_id, :post_url

    def initialize(
      attachment_type:,
      media_hash_key: nil,
      width: nil,
      height: nil,
      filesize_bytes: nil,
      filename: nil,
      media_type: nil,
      duration_millis: nil,
      plaintext_sha256: nil,
      url: nil,
      display_title: nil,
      banner_image: nil,
      favicon_image: nil,
      rest_id: nil,
      post_url: nil
    )
      @attachment_type = attachment_type
      @media_hash_key = media_hash_key
      @width = width
      @height = height
      @filesize_bytes = filesize_bytes
      @filename = filename
      @media_type = media_type
      @duration_millis = duration_millis
      @plaintext_sha256 = plaintext_sha256
      @url = url
      @display_title = display_title
      @banner_image = banner_image
      @favicon_image = favicon_image
      @rest_id = rest_id
      @post_url = post_url
    end

    def self.media(
      media_hash_key:,
      width:,
      height:,
      filesize_bytes:,
      filename:,
      media_type: nil,
      duration_millis: nil,
      plaintext_sha256: nil
    )
      new(
        attachment_type: "media",
        media_hash_key: media_hash_key,
        width: width,
        height: height,
        filesize_bytes: filesize_bytes,
        filename: filename,
        media_type: media_type,
        duration_millis: duration_millis,
        plaintext_sha256: plaintext_sha256
      )
    end

    def self.url_card(url:, display_title: nil, banner_image: nil, favicon_image: nil)
      new(
        attachment_type: "url",
        url: url,
        display_title: display_title,
        banner_image: banner_image,
        favicon_image: favicon_image
      )
    end

    def self.post(rest_id: nil, post_url: nil)
      new(
        attachment_type: "post",
        rest_id: rest_id,
        post_url: post_url
      )
    end

    def to_h
      h = { "attachment_type" => @attachment_type }
      h["media_hash_key"] = @media_hash_key unless @media_hash_key.nil?
      h["width"] = @width unless @width.nil?
      h["height"] = @height unless @height.nil?
      h["filesize_bytes"] = @filesize_bytes unless @filesize_bytes.nil?
      h["filename"] = @filename unless @filename.nil?
      h["media_type"] = @media_type unless @media_type.nil?
      h["duration_millis"] = @duration_millis unless @duration_millis.nil?
      h["plaintext_sha256"] = @plaintext_sha256 unless @plaintext_sha256.nil?
      h["url"] = @url unless @url.nil?
      h["display_title"] = @display_title unless @display_title.nil?
      h["banner_image"] = @banner_image.to_h unless @banner_image.nil?
      h["favicon_image"] = @favicon_image.to_h unless @favicon_image.nil?
      h["rest_id"] = @rest_id unless @rest_id.nil?
      h["post_url"] = @post_url unless @post_url.nil?
      h
    end
  end

  # A single selectable quick-reply option.
  class QuickReplyOption
    attr_accessor :id, :label, :metadata, :description

    def initialize(id: nil, label: nil, metadata: nil, description: nil)
      @id = id
      @label = label
      @metadata = metadata
      @description = description
    end

    def self.from_h(hash)
      return hash if hash.is_a?(self)
      raise ArgumentError, "expected Hash or QuickReplyOption" unless hash.is_a?(Hash)

      new(
        id: hash.key?("id") ? hash["id"] : hash[:id],
        label: hash.key?("label") ? hash["label"] : hash[:label],
        metadata: hash.key?("metadata") ? hash["metadata"] : hash[:metadata],
        description: hash.key?("description") ? hash["description"] : hash[:description]
      )
    end

    def to_h
      h = {}
      h["id"] = @id unless @id.nil?
      h["label"] = @label unless @label.nil?
      h["metadata"] = @metadata unless @metadata.nil?
      h["description"] = @description unless @description.nil?
      h
    end
  end

  # The options offered by a quick-reply request.
  class QuickReplyOptionsRequest
    attr_accessor :id, :options

    def initialize(id: nil, options: nil)
      @id = id
      @options = options
    end

    def self.from_h(hash)
      return hash if hash.is_a?(self)
      raise ArgumentError, "expected Hash or QuickReplyOptionsRequest" unless hash.is_a?(Hash)

      raw_opts = hash.key?("options") ? hash["options"] : hash[:options]
      opts = raw_opts.nil? ? nil : raw_opts.map { |o| QuickReplyOption.from_h(o) }
      new(
        id: hash.key?("id") ? hash["id"] : hash[:id],
        options: opts
      )
    end

    def to_h
      h = {}
      h["id"] = @id unless @id.nil?
      h["options"] = @options.map(&:to_h) unless @options.nil?
      h
    end
  end

  # The option selected in a quick-reply response.
  class QuickReplyOptionsResponse
    attr_accessor :request_id, :metadata, :selected_option_id

    def initialize(request_id: nil, metadata: nil, selected_option_id: nil)
      @request_id = request_id
      @metadata = metadata
      @selected_option_id = selected_option_id
    end

    def self.from_h(hash)
      return hash if hash.is_a?(self)
      raise ArgumentError, "expected Hash or QuickReplyOptionsResponse" unless hash.is_a?(Hash)

      new(
        request_id: hash.key?("request_id") ? hash["request_id"] : hash[:request_id],
        metadata: hash.key?("metadata") ? hash["metadata"] : hash[:metadata],
        selected_option_id: hash.key?("selected_option_id") ? hash["selected_option_id"] : hash[:selected_option_id]
      )
    end

    def to_h
      h = {}
      h["request_id"] = @request_id unless @request_id.nil?
      h["metadata"] = @metadata unless @metadata.nil?
      h["selected_option_id"] = @selected_option_id unless @selected_option_id.nil?
      h
    end
  end

  # A quick-reply request offering selectable options.
  class QuickReplyRequest
    attr_accessor :options

    def initialize(options:)
      @options = options
    end

    def self.from_h(hash)
      return hash if hash.is_a?(self)
      raise ArgumentError, "expected Hash or QuickReplyRequest" unless hash.is_a?(Hash)

      opts = hash.key?("options") ? hash["options"] : hash[:options]
      new(options: opts.nil? ? nil : QuickReplyOptionsRequest.from_h(opts))
    end

    def to_h
      h = {}
      h["options"] = @options.to_h unless @options.nil?
      h
    end
  end

  # A quick-reply response selecting a previously offered option.
  class QuickReplyResponse
    attr_accessor :options

    def initialize(options:)
      @options = options
    end

    def self.from_h(hash)
      return hash if hash.is_a?(self)
      raise ArgumentError, "expected Hash or QuickReplyResponse" unless hash.is_a?(Hash)

      opts = hash.key?("options") ? hash["options"] : hash[:options]
      new(options: opts.nil? ? nil : QuickReplyOptionsResponse.from_h(opts))
    end

    def to_h
      h = {}
      h["options"] = @options.to_h unless @options.nil?
      h
    end
  end

  # A quick reply carried by a text message. Set exactly one of {#request} or
  # {#response}. Deserializes from a decrypted event's quick_reply Hash via
  # {.from_h} so a received value can be sent back unchanged.
  class QuickReply
    attr_accessor :request, :response

    def initialize(request: nil, response: nil)
      @request = request
      @response = response
    end

    def self.request(options)
      new(request: QuickReplyRequest.new(options: options))
    end

    def self.response(options)
      new(response: QuickReplyResponse.new(options: options))
    end

    def self.from_h(hash)
      return nil if hash.nil?
      return hash if hash.is_a?(self)
      raise ArgumentError, "expected Hash or QuickReply" unless hash.is_a?(Hash)

      req = hash.key?("request") ? hash["request"] : hash[:request]
      res = hash.key?("response") ? hash["response"] : hash[:response]
      new(
        request: req.nil? ? nil : QuickReplyRequest.from_h(req),
        response: res.nil? ? nil : QuickReplyResponse.from_h(res)
      )
    end

    def to_h
      h = {}
      h["request"] = @request.to_h unless @request.nil?
      h["response"] = @response.to_h unless @response.nil?
      h
    end
  end

  # A call-to-action button (label plus URL) attached to a text message.
  # Deserializes from a decrypted event's ctas Hash entry via {.from_h}.
  class CallToAction
    attr_accessor :label, :url

    def initialize(label: nil, url: nil)
      @label = label
      @url = url
    end

    def self.from_h(hash)
      return nil if hash.nil?
      return hash if hash.is_a?(self)
      raise ArgumentError, "expected Hash or CallToAction" unless hash.is_a?(Hash)

      new(
        label: hash.key?("label") ? hash["label"] : hash[:label],
        url: hash.key?("url") ? hash["url"] : hash[:url]
      )
    end

    def to_h
      h = {}
      h["label"] = @label unless @label.nil?
      h["url"] = @url unless @url.nil?
      h
    end
  end

  # Params classes

  # Parameters for {Chat#set_identity}.
  class SetIdentityParams
    attr_accessor :user_id, :signing_key_version, :client_app_id

    def initialize(user_id:, signing_key_version:, client_app_id: nil)
      @user_id = user_id
      @signing_key_version = signing_key_version
      @client_app_id = client_app_id
    end
  end

  # Parameters for {Chat#import_keys}.
  class ImportKeysParams
    attr_accessor :keys, :signing_key_version

    def initialize(keys:, signing_key_version: nil)
      @keys = keys
      @signing_key_version = signing_key_version
    end

    def inspect
      "#<#{self.class.name} keys=[REDACTED] signing_key_version=#{@signing_key_version.inspect}>"
    end
  end

  # Parameters for {Chat#decrypt_event}.
  class DecryptEventParams
    attr_accessor :event_b64, :conversation_keys, :signing_keys

    def initialize(event_b64:, conversation_keys: nil, signing_keys: nil)
      @event_b64 = event_b64
      @conversation_keys = conversation_keys
      @signing_keys = signing_keys
    end

    def inspect
      "#<#{self.class.name} event_b64=#{@event_b64.inspect} " \
        "conversation_keys=[REDACTED] signing_keys=#{@signing_keys ? @signing_keys.length : 'nil'}>"
    end
  end

  # Parameters for {Chat#decrypt_events}.
  class DecryptEventsParams
    attr_accessor :events, :signing_keys

    def initialize(events:, signing_keys: nil)
      @events = events
      @signing_keys = signing_keys
    end
  end

  # Parameters for {Chat#encrypt_message}.
  class EncryptMessageParams
    attr_accessor :conversation_id, :text, :sender_id, :signing_key_version,
                  :conversation_key, :conversation_key_version, :entities,
                  :attachments, :quick_reply, :ctas, :should_notify, :ttl_msec

    def initialize(
      conversation_id:,
      text:,
      sender_id: nil,
      signing_key_version: nil,
      conversation_key: nil,
      conversation_key_version: nil,
      entities: nil,
      attachments: nil,
      quick_reply: nil,
      ctas: nil,
      should_notify: nil,
      ttl_msec: nil
    )
      @conversation_id = conversation_id
      @text = text
      @sender_id = sender_id
      @signing_key_version = signing_key_version
      @conversation_key = conversation_key
      @conversation_key_version = conversation_key_version
      @entities = entities
      @attachments = attachments
      @quick_reply = quick_reply
      @ctas = ctas
      @should_notify = should_notify
      @ttl_msec = ttl_msec
    end

    def inspect
      "#<#{self.class.name} conversation_id=#{@conversation_id.inspect} " \
        "conversation_key=#{@conversation_key ? '[REDACTED]' : 'nil'} " \
        "conversation_key_version=#{@conversation_key_version.inspect}>"
    end
  end

  # Parameters for {Chat#encrypt_forward}.
  class EncryptForwardParams
    attr_accessor :conversation_id, :forwarded_text, :forwarded_entities,
                  :text, :entities, :attachments, :sender_id, :signing_key_version,
                  :conversation_key, :conversation_key_version, :should_notify, :ttl_msec

    def initialize(
      conversation_id:,
      forwarded_text:,
      forwarded_entities: nil,
      text: nil,
      entities: nil,
      attachments: nil,
      sender_id: nil,
      signing_key_version: nil,
      conversation_key: nil,
      conversation_key_version: nil,
      should_notify: nil,
      ttl_msec: nil
    )
      @conversation_id = conversation_id
      @forwarded_text = forwarded_text
      @forwarded_entities = forwarded_entities
      @text = text
      @entities = entities
      @attachments = attachments
      @sender_id = sender_id
      @signing_key_version = signing_key_version
      @conversation_key = conversation_key
      @conversation_key_version = conversation_key_version
      @should_notify = should_notify
      @ttl_msec = ttl_msec
    end

    def inspect
      "#<#{self.class.name} conversation_id=#{@conversation_id.inspect} " \
        "conversation_key=#{@conversation_key ? '[REDACTED]' : 'nil'}>"
    end
  end

  # Parameters for {Chat#encrypt_reply}.
  class EncryptReplyParams
    attr_accessor :conversation_id, :text, :reply_to_event, :reply_to_events,
                  :reply_to_edit_event, :reply_to_ckces, :sender_id,
                  :signing_key_version, :conversation_key,
                  :conversation_key_version, :reply_to_sequence_id,
                  :reply_to_message_id, :reply_to_sender_id, :reply_to_text,
                  :entities, :attachments, :reply_to_entities,
                  :reply_to_attachments, :reply_to_attachment_id, :quick_reply,
                  :ctas, :should_notify, :ttl_msec

    def initialize(
      conversation_id:,
      text:,
      reply_to_event: nil,
      reply_to_events: nil,
      reply_to_edit_event: nil,
      reply_to_ckces: nil,
      sender_id: nil,
      signing_key_version: nil,
      conversation_key: nil,
      conversation_key_version: nil,
      reply_to_sequence_id: nil,
      reply_to_message_id: nil,
      reply_to_sender_id: nil,
      reply_to_text: nil,
      entities: nil,
      attachments: nil,
      reply_to_entities: nil,
      reply_to_attachments: nil,
      reply_to_attachment_id: nil,
      quick_reply: nil,
      ctas: nil,
      should_notify: nil,
      ttl_msec: nil
    )
      @conversation_id = conversation_id
      @text = text
      @reply_to_event = reply_to_event.nil? || reply_to_event.empty? ? nil : reply_to_event
      @reply_to_events = reply_to_events
      @reply_to_edit_event = reply_to_edit_event
      @reply_to_ckces = reply_to_ckces
      @sender_id = sender_id
      @signing_key_version = signing_key_version
      @conversation_key = conversation_key
      @conversation_key_version = conversation_key_version
      @reply_to_sequence_id = reply_to_sequence_id
      @reply_to_message_id = reply_to_message_id
      @reply_to_sender_id = reply_to_sender_id
      @reply_to_text = reply_to_text
      @entities = entities
      @attachments = attachments
      @reply_to_entities = reply_to_entities
      @reply_to_attachments = reply_to_attachments
      @reply_to_attachment_id = reply_to_attachment_id
      @quick_reply = quick_reply
      @ctas = ctas
      @should_notify = should_notify
      @ttl_msec = ttl_msec
    end

    def inspect
      "#<#{self.class.name} conversation_id=#{@conversation_id.inspect} " \
        "conversation_key=#{@conversation_key ? '[REDACTED]' : 'nil'}>"
    end
  end

  # Parameters for {Chat#encrypt_add_reaction} and {Chat#encrypt_remove_reaction}.
  class EncryptReactionParams
    attr_accessor :emoji, :target_event, :conversation_id, :target_message_sequence_id,
                  :sender_id, :signing_key_version, :conversation_key,
                  :conversation_key_version, :target_attachment_id

    def initialize(
      emoji:,
      target_event: nil,
      conversation_id: nil,
      target_message_sequence_id: nil,
      sender_id: nil,
      signing_key_version: nil,
      conversation_key: nil,
      conversation_key_version: nil,
      target_attachment_id: nil
    )
      @emoji = emoji
      @target_event = target_event.nil? || target_event.empty? ? nil : target_event
      @conversation_id = conversation_id
      @target_message_sequence_id = target_message_sequence_id
      @sender_id = sender_id
      @signing_key_version = signing_key_version
      @conversation_key = conversation_key
      @conversation_key_version = conversation_key_version
      @target_attachment_id = target_attachment_id
    end

    def inspect
      "#<#{self.class.name} emoji=#{@emoji.inspect} " \
        "conversation_key=#{@conversation_key ? '[REDACTED]' : 'nil'}>"
    end
  end

  # Parameters for {Chat#encrypt_edit}.
  class EncryptEditParams
    attr_accessor :updated_text, :target_event, :entities, :conversation_id,
                  :target_message_sequence_id, :target_message_id, :sender_id,
                  :signing_key_version, :conversation_key, :conversation_key_version

    def initialize(
      updated_text:,
      target_event: nil,
      entities: nil,
      conversation_id: nil,
      target_message_sequence_id: nil,
      target_message_id: nil,
      sender_id: nil,
      signing_key_version: nil,
      conversation_key: nil,
      conversation_key_version: nil
    )
      @updated_text = updated_text
      @target_event = target_event.nil? || target_event.empty? ? nil : target_event
      @entities = entities
      @conversation_id = conversation_id
      @target_message_sequence_id = target_message_sequence_id
      @target_message_id = target_message_id
      @sender_id = sender_id
      @signing_key_version = signing_key_version
      @conversation_key = conversation_key
      @conversation_key_version = conversation_key_version
    end

    def inspect
      "#<#{self.class.name} conversation_id=#{@conversation_id.inspect} " \
        "conversation_key=#{@conversation_key ? '[REDACTED]' : 'nil'}>"
    end
  end

  # Parameters for {Chat#encrypt_file}.
  class EncryptFileParams
    attr_accessor :file, :event_b64, :media_hash_key, :conversation_key,
                  :conversation_key_version

    def initialize(
      file:,
      event_b64:,
      media_hash_key:,
      conversation_key: nil,
      conversation_key_version: nil
    )
      @file = file
      @event_b64 = event_b64
      @media_hash_key = media_hash_key
      @conversation_key = conversation_key
      @conversation_key_version = conversation_key_version
    end

    def inspect
      "#<#{self.class.name} media_hash_key=#{@media_hash_key.inspect} " \
        "conversation_key=#{@conversation_key ? '[REDACTED]' : 'nil'}>"
    end
  end

  # Parameters for {Chat#file_encryptor}.
  class FileEncryptorParams
    attr_accessor :event_b64, :media_hash_key, :conversation_key,
                  :conversation_key_version

    def initialize(
      event_b64:,
      media_hash_key:,
      conversation_key: nil,
      conversation_key_version: nil
    )
      @event_b64 = event_b64
      @media_hash_key = media_hash_key
      @conversation_key = conversation_key
      @conversation_key_version = conversation_key_version
    end

    def inspect
      "#<#{self.class.name} media_hash_key=#{@media_hash_key.inspect} " \
        "conversation_key=#{@conversation_key ? '[REDACTED]' : 'nil'}>"
    end
  end

  # Parameters for {Chat#decrypt_file}.
  class DecryptFileParams
    attr_accessor :encrypted, :event_b64, :media_hash_key, :conversation_keys

    def initialize(encrypted:, event_b64:, media_hash_key:, conversation_keys: nil)
      @encrypted = encrypted
      @event_b64 = event_b64
      @media_hash_key = media_hash_key
      @conversation_keys = conversation_keys
    end

    def inspect
      "#<#{self.class.name} media_hash_key=#{@media_hash_key.inspect} conversation_keys=[REDACTED]>"
    end
  end

  # Parameters for {Chat#file_decryptor}.
  class FileDecryptorParams
    attr_accessor :event_b64, :media_hash_key, :conversation_keys

    def initialize(event_b64:, media_hash_key:, conversation_keys: nil)
      @event_b64 = event_b64
      @media_hash_key = media_hash_key
      @conversation_keys = conversation_keys
    end

    def inspect
      "#<#{self.class.name} media_hash_key=#{@media_hash_key.inspect} conversation_keys=[REDACTED]>"
    end
  end

  # Parameters for {Chat#encrypt_file_with_key}.
  class EncryptFileWithKeyParams
    attr_accessor :file, :key

    def initialize(file:, key:)
      @file = file
      @key = key
    end

    def inspect
      "#<#{self.class.name} key=[REDACTED]>"
    end
  end

  # Parameters for {Chat#decrypt_file_with_key}.
  class DecryptFileWithKeyParams
    attr_accessor :encrypted, :key

    def initialize(encrypted:, key:)
      @encrypted = encrypted
      @key = key
    end

    def inspect
      "#<#{self.class.name} key=[REDACTED]>"
    end
  end

  # Parameters for {Chat#prepare_conversation_key_change}.
  class ConversationKeyChangeParams
    attr_accessor :public_keys, :sender_id, :signing_key_version,
                  :conversation_id, :member_ids

    def initialize(
      public_keys: nil,
      sender_id: nil,
      signing_key_version: nil,
      conversation_id: nil,
      member_ids: nil
    )
      @public_keys = public_keys
      @sender_id = sender_id
      @signing_key_version = signing_key_version
      @conversation_id = conversation_id
      @member_ids = member_ids
    end
  end

  # Parameters for {Chat#prepare_group_members_change}.
  class GroupMembersChangeParams
    attr_accessor :public_keys, :conversation_id, :new_member_ids,
                  :current_member_ids, :current_admin_ids, :current_pending_member_ids,
                  :sender_id, :signing_key_version, :current_title, :current_avatar_url,
                  :current_description, :current_ttl_msec,
                  :current_screen_capture_blocking_enabled

    def initialize(
      conversation_id:,
      new_member_ids:,
      current_member_ids:,
      current_admin_ids:,
      current_pending_member_ids:,
      public_keys: nil,
      sender_id: nil,
      signing_key_version: nil,
      current_title: nil,
      current_avatar_url: nil,
      current_description: nil,
      current_ttl_msec: nil,
      current_screen_capture_blocking_enabled: nil
    )
      @public_keys = public_keys
      @conversation_id = conversation_id
      @new_member_ids = new_member_ids
      @current_member_ids = current_member_ids
      @current_admin_ids = current_admin_ids
      @current_pending_member_ids = current_pending_member_ids
      @sender_id = sender_id
      @signing_key_version = signing_key_version
      @current_title = current_title
      @current_avatar_url = current_avatar_url
      @current_description = current_description
      @current_ttl_msec = current_ttl_msec
      @current_screen_capture_blocking_enabled = current_screen_capture_blocking_enabled
    end
  end

  # Parameters for {Chat#prepare_group_create}.
  class GroupCreateParams
    attr_accessor :public_keys, :conversation_id, :member_ids, :admin_ids,
                  :sender_id, :signing_key_version, :title, :ttl_msec

    def initialize(
      conversation_id:,
      member_ids:,
      admin_ids:,
      public_keys: nil,
      sender_id: nil,
      signing_key_version: nil,
      title: nil,
      ttl_msec: nil
    )
      @public_keys = public_keys
      @conversation_id = conversation_id
      @member_ids = member_ids
      @admin_ids = admin_ids
      @sender_id = sender_id
      @signing_key_version = signing_key_version
      @title = title
      @ttl_msec = ttl_msec
    end
  end

  # Parameters for {Chat#prepare_group_members_remove}.
  class GroupMembersRemoveParams
    attr_accessor :public_keys, :conversation_id, :user_ids, :remaining_member_ids,
                  :title, :description, :sender_id, :signing_key_version

    def initialize(
      conversation_id:,
      user_ids:,
      public_keys: nil,
      remaining_member_ids: nil,
      title: nil,
      description: nil,
      sender_id: nil,
      signing_key_version: nil
    )
      @public_keys = public_keys
      @conversation_id = conversation_id
      @user_ids = user_ids
      @remaining_member_ids = remaining_member_ids
      @title = title
      @description = description
      @sender_id = sender_id
      @signing_key_version = signing_key_version
    end
  end

  # Parameters for {Chat#prepare_group_leave}.
  class GroupLeaveParams
    attr_accessor :conversation_id, :promote_admin_id, :conversation_key_version,
                  :sender_id, :signing_key_version

    def initialize(
      conversation_id:,
      promote_admin_id: nil,
      conversation_key_version: nil,
      sender_id: nil,
      signing_key_version: nil
    )
      @conversation_id = conversation_id
      @promote_admin_id = promote_admin_id
      @conversation_key_version = conversation_key_version
      @sender_id = sender_id
      @signing_key_version = signing_key_version
    end
  end

  # Parameters for {Chat#prepare_group_title_change}.
  class GroupTitleChangeParams
    attr_accessor :conversation_id, :new_title, :sender_id, :signing_key_version,
                  :conversation_key, :conversation_key_version

    def initialize(
      conversation_id:,
      new_title:,
      sender_id: nil,
      signing_key_version: nil,
      conversation_key: nil,
      conversation_key_version: nil
    )
      @conversation_id = conversation_id
      @new_title = new_title
      @sender_id = sender_id
      @signing_key_version = signing_key_version
      @conversation_key = conversation_key
      @conversation_key_version = conversation_key_version
    end

    def inspect
      "#<#{self.class.name} conversation_id=#{@conversation_id.inspect} " \
        "conversation_key=#{@conversation_key ? '[REDACTED]' : 'nil'}>"
    end
  end

  # Parameters for {Chat#prepare_group_avatar_change}.
  class GroupAvatarChangeParams
    attr_accessor :conversation_id, :new_avatar_url, :conversation_key_version,
                  :sender_id, :signing_key_version

    def initialize(
      conversation_id:,
      new_avatar_url:,
      conversation_key_version: nil,
      sender_id: nil,
      signing_key_version: nil
    )
      @conversation_id = conversation_id
      @new_avatar_url = new_avatar_url
      @conversation_key_version = conversation_key_version
      @sender_id = sender_id
      @signing_key_version = signing_key_version
    end
  end

  # Parameters for {Chat#prepare_group_description_change}.
  class GroupDescriptionChangeParams
    attr_accessor :conversation_id, :new_description, :sender_id, :signing_key_version,
                  :conversation_key, :conversation_key_version

    def initialize(
      conversation_id:,
      new_description:,
      sender_id: nil,
      signing_key_version: nil,
      conversation_key: nil,
      conversation_key_version: nil
    )
      @conversation_id = conversation_id
      @new_description = new_description
      @sender_id = sender_id
      @signing_key_version = signing_key_version
      @conversation_key = conversation_key
      @conversation_key_version = conversation_key_version
    end

    def inspect
      "#<#{self.class.name} conversation_id=#{@conversation_id.inspect} " \
        "conversation_key=#{@conversation_key ? '[REDACTED]' : 'nil'}>"
    end
  end

  # Parameters for {Chat#prepare_group_admins_add}.
  class GroupAdminsAddParams
    attr_accessor :conversation_id, :user_ids, :sender_id, :signing_key_version

    def initialize(conversation_id:, user_ids:, sender_id: nil, signing_key_version: nil)
      @conversation_id = conversation_id
      @user_ids = user_ids
      @sender_id = sender_id
      @signing_key_version = signing_key_version
    end
  end

  # Parameters for {Chat#prepare_group_admins_remove}.
  class GroupAdminsRemoveParams
    attr_accessor :conversation_id, :user_ids, :sender_id, :signing_key_version

    def initialize(conversation_id:, user_ids:, sender_id: nil, signing_key_version: nil)
      @conversation_id = conversation_id
      @user_ids = user_ids
      @sender_id = sender_id
      @signing_key_version = signing_key_version
    end
  end

  # Parameters for {Chat#prepare_group_invite_enable}.
  class GroupInviteEnableParams
    attr_accessor :conversation_id, :invite_url, :expires_at_msec, :affiliate_id,
                  :sender_id, :signing_key_version

    def initialize(
      conversation_id:,
      invite_url:,
      expires_at_msec: nil,
      affiliate_id: nil,
      sender_id: nil,
      signing_key_version: nil
    )
      @conversation_id = conversation_id
      @invite_url = invite_url
      @expires_at_msec = expires_at_msec
      @affiliate_id = affiliate_id
      @sender_id = sender_id
      @signing_key_version = signing_key_version
    end
  end

  # Parameters for {Chat#prepare_group_invite_disable}.
  class GroupInviteDisableParams
    attr_accessor :conversation_id, :disabled_by, :sender_id, :signing_key_version

    def initialize(conversation_id:, disabled_by: nil, sender_id: nil, signing_key_version: nil)
      @conversation_id = conversation_id
      @disabled_by = disabled_by
      @sender_id = sender_id
      @signing_key_version = signing_key_version
    end
  end

  # Parameters for {Chat#prepare_group_join_request}.
  class GroupJoinRequestParams
    attr_accessor :conversation_id, :requesting_user_id, :token, :sender_id, :signing_key_version

    def initialize(conversation_id:, requesting_user_id: nil, token: nil, sender_id: nil, signing_key_version: nil)
      @conversation_id = conversation_id
      @requesting_user_id = requesting_user_id
      @token = token
      @sender_id = sender_id
      @signing_key_version = signing_key_version
    end
  end

  # Parameters for {Chat#prepare_group_join_reject}.
  class GroupJoinRejectParams
    attr_accessor :conversation_id, :user_ids, :sender_id, :signing_key_version

    def initialize(conversation_id:, user_ids:, sender_id: nil, signing_key_version: nil)
      @conversation_id = conversation_id
      @user_ids = user_ids
      @sender_id = sender_id
      @signing_key_version = signing_key_version
    end
  end

  # Parameters for {Chat#prepare_message_ttl_change}.
  class MessageTtlChangeParams
    attr_accessor :conversation_id, :ttl_msec, :sender_id, :signing_key_version

    def initialize(conversation_id:, ttl_msec:, sender_id: nil, signing_key_version: nil)
      @conversation_id = conversation_id
      @ttl_msec = ttl_msec
      @sender_id = sender_id
      @signing_key_version = signing_key_version
    end
  end

  # Parameters for {Chat#prepare_message_ttl_remove}.
  class MessageTtlRemoveParams
    attr_accessor :conversation_id, :sender_id, :signing_key_version

    def initialize(conversation_id:, sender_id: nil, signing_key_version: nil)
      @conversation_id = conversation_id
      @sender_id = sender_id
      @signing_key_version = signing_key_version
    end
  end

  # Parameters for {Chat#prepare_conversation_mute}.
  class ConversationMuteParams
    attr_accessor :conversation_id, :muted, :sender_id, :signing_key_version

    def initialize(conversation_id:, muted:, sender_id: nil, signing_key_version: nil)
      @conversation_id = conversation_id
      @muted = muted
      @sender_id = sender_id
      @signing_key_version = signing_key_version
    end
  end

  # Parameters for {Chat#prepare_screen_capture}.
  class ScreenCaptureParams
    attr_accessor :conversation_id, :change, :sender_id, :signing_key_version

    def initialize(conversation_id:, change:, sender_id: nil, signing_key_version: nil)
      @conversation_id = conversation_id
      @change = change
      @sender_id = sender_id
      @signing_key_version = signing_key_version
    end
  end

  # Parameters for {Chat#prepare_conversation_archive}.
  class ConversationArchiveParams
    attr_accessor :conversation_id, :archived, :sender_id, :signing_key_version

    def initialize(conversation_id:, archived:, sender_id: nil, signing_key_version: nil)
      @conversation_id = conversation_id
      @archived = archived
      @sender_id = sender_id
      @signing_key_version = signing_key_version
    end
  end

  # Parameters for {Chat#prepare_conversation_delete}.
  class ConversationDeleteParams
    attr_accessor :conversation_id, :sender_id, :signing_key_version

    def initialize(conversation_id:, sender_id: nil, signing_key_version: nil)
      @conversation_id = conversation_id
      @sender_id = sender_id
      @signing_key_version = signing_key_version
    end
  end

  # Parameters for {Chat#prepare_message_delete}.
  class MessageDeleteParams
    attr_accessor :conversation_id, :sequence_ids, :delete_for_all,
                  :sender_id, :signing_key_version

    def initialize(
      conversation_id:,
      sequence_ids:,
      delete_for_all:,
      sender_id: nil,
      signing_key_version: nil
    )
      @conversation_id = conversation_id
      @sequence_ids = sequence_ids
      @delete_for_all = delete_for_all
      @sender_id = sender_id
      @signing_key_version = signing_key_version
    end
  end

  # Parameters for {Chat#prepare_mark_conversation_read}.
  class MarkConversationReadParams
    attr_accessor :conversation_id, :seen_until_sequence_id, :seen_at_msec,
                  :sender_id, :signing_key_version

    def initialize(
      conversation_id:,
      seen_until_sequence_id:,
      seen_at_msec: nil,
      sender_id: nil,
      signing_key_version: nil
    )
      @conversation_id = conversation_id
      @seen_until_sequence_id = seen_until_sequence_id
      @seen_at_msec = seen_at_msec
      @sender_id = sender_id
      @signing_key_version = signing_key_version
    end
  end
end
