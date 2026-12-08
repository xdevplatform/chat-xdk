# frozen_string_literal: true

require "json"

module ChatXdk
  # Base error raised when the SDK fails. Every failure carries a {#kind}
  # symbol matching the core error kind; an {InvalidPinError} also carries
  # {#guesses_remaining} when Juicebox reports the attempts left.
  class Error < StandardError
    # What kind of failure this is: one of :invalid_input, :invalid_state,
    # :parse, :decryption, :verification, :invalid_pin, :juicebox, :internal,
    # :unsupported_in_connected_app_mode.
    #
    # @return [Symbol]
    attr_reader :kind

    # The PIN attempts left after an :invalid_pin failure, when Juicebox
    # reports them (0 means the budget is exhausted and the stored keys are
    # locked). nil for every other failure.
    #
    # @return [Integer, nil]
    attr_reader :guesses_remaining

    def initialize(message, kind: :internal, guesses_remaining: nil)
      super(message)
      @kind = kind
      @guesses_remaining = guesses_remaining
    end

    # Parse an FFI JSON error document into the matching Error subclass.
    #
    # @param document [String]
    # @return [Error]
    def self.from_document(document)
      parsed = JSON.parse(document)
      kind_str = parsed["kind"].to_s
      message = parsed["message"].to_s
      guesses = parsed["guesses_remaining"]
      guesses = nil unless guesses.is_a?(Integer)

      klass, kind = KIND_MAP.fetch(kind_str, [Error, :internal])
      klass.new(message, kind: kind, guesses_remaining: guesses)
    rescue JSON::ParserError
      new(document.to_s, kind: :internal)
    end
  end

  # A parameter is missing or invalid; the message names it.
  class InvalidInputError < Error; end

  # A value was neither passed nor available from the chat's state, such as
  # no keys loaded, no session identity, or no Juicebox config.
  class InvalidStateError < Error; end

  # Event or other wire data is malformed.
  class ParseError < Error; end

  # Ciphertext did not decrypt, or no key for it was available.
  class DecryptionError < Error; end

  # A signature did not verify, or could not be verified while unverified
  # events are rejected.
  class VerificationError < Error; end

  # Juicebox rejected the PIN; see {#guesses_remaining}.
  class InvalidPinError < Error; end

  # Another Juicebox key-storage failure.
  class JuiceboxError < Error; end

  # The action is not available in connected-app mode, such as a message
  # delete, which must be signed with the user's own keys.
  class UnsupportedInConnectedAppModeError < Error; end

  class Error
    KIND_MAP = {
      "invalid_input" => [InvalidInputError, :invalid_input],
      "invalid_state" => [InvalidStateError, :invalid_state],
      "parse" => [ParseError, :parse],
      "decryption" => [DecryptionError, :decryption],
      "verification" => [VerificationError, :verification],
      "invalid_pin" => [InvalidPinError, :invalid_pin],
      "juicebox" => [JuiceboxError, :juicebox],
      "internal" => [Error, :internal],
      "unsupported_in_connected_app_mode" => [UnsupportedInConnectedAppModeError, :unsupported_in_connected_app_mode]
    }.freeze
    private_constant :KIND_MAP
  end
end
