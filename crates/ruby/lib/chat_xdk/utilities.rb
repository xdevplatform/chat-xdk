# frozen_string_literal: true

require "json"

module ChatXdk
  # Stateless utility helpers exposed directly on the ChatXdk module.
  module Utilities
    # Return the exact byte size of a file once encrypted: the total_bytes an
    # upload declares before the file is encrypted.
    #
    # @param plaintext_size [Integer] non-negative plaintext size in bytes
    # @return [Integer]
    def encrypted_file_size(plaintext_size)
      unless plaintext_size.is_a?(Integer) && plaintext_size >= 0
        raise ArgumentError, "plaintext_size must be a non-negative Integer"
      end
      if plaintext_size > 0xFFFF_FFFF_FFFF_FFFF
        raise InvalidInputError.new("Encrypted file size overflow", kind: :invalid_input)
      end

      Native.consume(Native.chat_xdk_encrypted_file_size(plaintext_size)).to_i
    end

    # Encode bytes to standard base64.
    #
    # @param data [String]
    # @return [String] UTF-8 base64 string
    def bytes_to_base64(data)
      Native.with_bytes(data) { |ptr, len| Native.consume(Native.chat_xdk_bytes_to_base64(ptr, len)) }
    end

    # Decode standard base64 to binary bytes. Raises {InvalidInputError} on
    # malformed input.
    #
    # @param b64 [String]
    # @return [String] binary bytes
    def base64_to_bytes(b64)
      inner = Native.consume(Native.chat_xdk_base64_to_bytes(Native.utf8_ptr(b64)))
      Native.b64_decode(inner)
    end

    # Encode bytes to lowercase hex.
    #
    # @param data [String]
    # @return [String] UTF-8 hex string
    def bytes_to_hex(data)
      Native.with_bytes(data) { |ptr, len| Native.consume(Native.chat_xdk_bytes_to_hex(ptr, len)) }
    end

    # Decode even-length hex to binary bytes. Raises {InvalidInputError} on
    # malformed input.
    #
    # @param hex [String]
    # @return [String] binary bytes
    def hex_to_bytes(hex)
      inner = Native.consume(Native.chat_xdk_hex_to_bytes(Native.utf8_ptr(hex)))
      Native.b64_decode(inner)
    end

    # Detect MIME type from magic bytes; returns nil if unknown.
    #
    # @param data [String]
    # @return [String, nil]
    def detect_mime_type(data)
      result = Native.with_bytes(data) { |ptr, len| Native.consume(Native.chat_xdk_detect_mime_type(ptr, len)) }
      result.empty? ? nil : result
    end

    # Detect image dimensions from a header; returns nil if unknown.
    #
    # @param data [String]
    # @return [ImageDimensions, nil]
    def detect_image_dimensions(data)
      json = Native.with_bytes(data) { |ptr, len| Native.consume(Native.chat_xdk_detect_image_dimensions(ptr, len)) }
      return nil if json.empty? || json == "null"

      ImageDimensions.from_h(JSON.parse(json))
    end
  end

  extend Utilities
end
