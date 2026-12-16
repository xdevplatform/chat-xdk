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

    # Convert a UTF-8 byte offset in +text+ to a UTF-16 code-unit offset for
    # {EntityDescriptor}.
    #
    # @param text [String]
    # @param byte_offset [Integer] non-negative UTF-8 byte offset on a character boundary
    # @return [Integer]
    def utf8_byte_offset_to_utf16(text, byte_offset)
      raise TypeError, "text must be a String" unless text.is_a?(String)
      raise TypeError, "byte_offset must be an Integer" unless byte_offset.is_a?(Integer)

      utf8 = utf8_text(text)
      if byte_offset.negative? || byte_offset > utf8.bytesize
        raise InvalidInputError.new(
          "byte_offset #{byte_offset} is out of range for text of #{utf8.bytesize} bytes",
          kind: :invalid_input
        )
      end

      prefix = utf8.byteslice(0, byte_offset)
      unless prefix.valid_encoding?
        raise InvalidInputError.new(
          "byte_offset #{byte_offset} does not lie on a UTF-8 character boundary",
          kind: :invalid_input
        )
      end

      prefix.each_codepoint.sum { |cp| cp > 0xFFFF ? 2 : 1 }
    end

    # Convert a Unicode code-point offset (a Ruby String character index, such
    # as from +String#index+) in +text+ to a UTF-16 code-unit offset for
    # {EntityDescriptor}.
    #
    # @param text [String]
    # @param code_point_offset [Integer] non-negative character offset
    # @return [Integer]
    def code_point_offset_to_utf16(text, code_point_offset)
      raise TypeError, "text must be a String" unless text.is_a?(String)
      raise TypeError, "code_point_offset must be an Integer" unless code_point_offset.is_a?(Integer)

      utf8 = utf8_text(text)
      if code_point_offset.negative? || code_point_offset > utf8.length
        raise InvalidInputError.new(
          "code_point_offset #{code_point_offset} is out of range for text of #{utf8.length} code points",
          kind: :invalid_input
        )
      end

      utf8[0, code_point_offset].each_codepoint.sum { |cp| cp > 0xFFFF ? 2 : 1 }
    end

    def utf8_text(text)
      utf8 = text.encoding == Encoding::UTF_8 ? text : text.encode(Encoding::UTF_8)
      raise InvalidInputError.new("text is not valid UTF-8", kind: :invalid_input) unless utf8.valid_encoding?

      utf8
    rescue EncodingError
      raise InvalidInputError.new("text is not valid UTF-8", kind: :invalid_input)
    end
    private :utf8_text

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

    # Extract rich-text entities (emails, URLs, hashtags, mentions, cashtags)
    # from +text+. Returned descriptors are sorted by start, non-overlapping,
    # and carry half-open UTF-16 code-unit offsets.
    #
    # @param text [String]
    # @return [Array<EntityDescriptor>]
    def extract_entities(text)
      raise TypeError, "text must be a String" unless text.is_a?(String)

      utf8 = utf8_text(text)
      json = Native.with_cstr(utf8) { |ptr| Native.consume(Native.chat_xdk_extract_entities(ptr)) }
      JSON.parse(json).map { |start_i, end_i, entity_type| EntityDescriptor.new(start_i, end_i, entity_type) }
    end
  end

  extend Utilities
end
