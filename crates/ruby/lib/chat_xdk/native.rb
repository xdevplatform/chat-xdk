# frozen_string_literal: true

require "ffi"
require "rbconfig"

module ChatXdk
  # Resolves and loads the chat_xdk_ffi shared library.
  #
  # Search order:
  #   1. ENV["CHAT_XDK_LIB_PATH"] (either a library file path or a directory)
  #   2. Bundled native/<rid>/<lib> shipped inside the gem
  #   3. System library search path (libchat_xdk_ffi)
  module NativeLoader
    LIB_BASENAME = "chat_xdk_ffi"
    private_constant :LIB_BASENAME

    module_function

    # Runtime identifier aligned with the release matrix:
    # osx-arm64, osx-x64, linux-x64, linux-arm64, win-x64.
    def detect_rid(host_os = RbConfig::CONFIG["host_os"], host_cpu = RbConfig::CONFIG["host_cpu"])
      os = host_os.to_s.downcase
      cpu = host_cpu.to_s.downcase
      arm = cpu.include?("aarch64") || cpu.include?("arm64")
      x64 = cpu.include?("x86_64") || cpu.include?("amd64") || cpu == "x64"

      if os.include?("darwin")
        return "osx-arm64" if arm
        return "osx-x64" if x64
      elsif os.include?("linux")
        return "linux-arm64" if arm
        return "linux-x64" if x64
      elsif os.include?("mingw") || os.include?("mswin") || os.include?("cygwin")
        return "win-x64" if x64
      end
      nil
    end

    def library_file_name(rid)
      case rid
      when "osx-arm64", "osx-x64"
        "lib#{LIB_BASENAME}.dylib"
      when "linux-x64", "linux-arm64"
        "lib#{LIB_BASENAME}.so"
      when "win-x64"
        "#{LIB_BASENAME}.dll"
      else
        raise ArgumentError, "unsupported rid: #{rid}"
      end
    end

    def candidate_paths
      candidates = []
      rid = detect_rid
      file_name = rid ? library_file_name(rid) : nil

      env_path = ENV["CHAT_XDK_LIB_PATH"]
      if env_path && !env_path.empty?
        if File.directory?(env_path)
          candidates << File.join(env_path, file_name) if file_name
        else
          candidates << env_path
        end
      end

      if rid && file_name
        bundled = File.expand_path(File.join("native", rid, file_name), __dir__)
        candidates << bundled if File.file?(bundled)
      end

      # System search fallback
      candidates << LIB_BASENAME
      candidates << file_name if file_name
      candidates.uniq
    end
  end
  private_constant :NativeLoader

  # Internal FFI bindings to the chat_xdk_ffi C ABI.
  module Native
    extend FFI::Library

    EXPECTED_ABI_VERSION = 1

    ffi_lib NativeLoader.candidate_paths

    # Returned by value from every fallible chat_xdk_* C ABI entry point.
    class FfiResult < FFI::Struct
      layout :data, :pointer,
             :error, :pointer
    end

    attach_function :chat_xdk_abi_version, [], :uint32

    attach_function :chat_xdk_new, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_free, [:pointer], :void
    attach_function :chat_xdk_free_string, [:pointer], :void

    attach_function :chat_xdk_is_unlocked, [:pointer], FfiResult.by_value
    attach_function :chat_xdk_has_identity_key, [:pointer], FfiResult.by_value
    attach_function :chat_xdk_set_reject_unverified, [:pointer, :int32], FfiResult.by_value
    attach_function :chat_xdk_set_identity, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_set_cache_keys, [:pointer, :int32], FfiResult.by_value
    attach_function :chat_xdk_set_signing_keys, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_add_signing_keys, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_add_public_keys, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_missing_public_keys, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_missing_public_keys_for, [:pointer, :pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_add_conversation_keys, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_missing_conversation_keys, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_needs_conversation_key, [:pointer, :pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_needs_conversation_key_for_event, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_conversation_keys_refresh, [:pointer, :pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_clear_public_key_lookups, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_send_recovery, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_recover_send, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_lock, [:pointer], FfiResult.by_value

    attach_function :chat_xdk_update_config, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_setup, [:pointer, :pointer, :size_t], FfiResult.by_value, blocking: true
    attach_function :chat_xdk_unlock, [:pointer, :pointer, :size_t], FfiResult.by_value, blocking: true
    attach_function :chat_xdk_delete, [:pointer], FfiResult.by_value, blocking: true
    attach_function :chat_xdk_change_pin, [:pointer, :pointer, :size_t, :pointer, :size_t], FfiResult.by_value, blocking: true

    attach_function :chat_xdk_generate_keypairs, [:pointer], FfiResult.by_value
    attach_function :chat_xdk_get_public_keys, [:pointer], FfiResult.by_value
    attach_function :chat_xdk_get_public_key_fingerprint, [:pointer], FfiResult.by_value
    attach_function :chat_xdk_export_keys, [:pointer], FfiResult.by_value
    attach_function :chat_xdk_import_keys, [:pointer, :pointer, :size_t, :pointer], FfiResult.by_value

    attach_function :chat_xdk_extract_conversation_keys, [:pointer, :pointer], FfiResult.by_value, blocking: true
    attach_function :chat_xdk_decrypt_events, [:pointer, :pointer], FfiResult.by_value, blocking: true
    attach_function :chat_xdk_decrypt_event, [:pointer, :pointer], FfiResult.by_value, blocking: true

    attach_function :chat_xdk_prepare_conversation_key_change, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_group_members_change, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_group_create, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_message_delete, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_group_members_remove, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_group_leave, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_group_title_change, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_group_avatar_change, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_group_description_change, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_group_admins_add, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_group_admins_remove, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_group_invite_enable, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_group_invite_disable, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_group_join_request, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_group_join_reject, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_message_ttl_change, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_message_ttl_remove, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_conversation_mute, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_screen_capture, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_conversation_archive, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_prepare_mark_conversation_read, [:pointer, :pointer], FfiResult.by_value

    attach_function :chat_xdk_encrypt_message, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_encrypt_forward, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_encrypt_reply, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_encrypt_add_reaction, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_encrypt_remove_reaction, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_encrypt_edit, [:pointer, :pointer], FfiResult.by_value

    attach_function :chat_xdk_decrypt_conversation_key, [:pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_decrypt, [:pointer, :pointer, :pointer], FfiResult.by_value

    attach_function :chat_xdk_encrypt_file, [:pointer, :pointer], FfiResult.by_value, blocking: true
    attach_function :chat_xdk_decrypt_file, [:pointer, :pointer], FfiResult.by_value, blocking: true
    attach_function :chat_xdk_encrypt_file_with_key, [:pointer, :pointer], FfiResult.by_value, blocking: true
    attach_function :chat_xdk_decrypt_file_with_key, [:pointer, :pointer], FfiResult.by_value, blocking: true

    attach_function :chat_xdk_file_encryptor_new, [:pointer, :pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_file_encryptor_push, [:pointer, :pointer], FfiResult.by_value, blocking: true
    attach_function :chat_xdk_file_encryptor_finish, [:pointer], FfiResult.by_value, blocking: true
    attach_function :chat_xdk_file_encryptor_free, [:pointer], :void

    attach_function :chat_xdk_file_decryptor_new, [:pointer, :pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_file_decryptor_push, [:pointer, :pointer], FfiResult.by_value, blocking: true
    attach_function :chat_xdk_file_decryptor_finish, [:pointer], FfiResult.by_value, blocking: true
    attach_function :chat_xdk_file_decryptor_free, [:pointer], :void

    attach_function :chat_xdk_sign, [:pointer, :pointer, :size_t], FfiResult.by_value
    attach_function :chat_xdk_verify, [:pointer, :pointer, :pointer, :pointer, :size_t], FfiResult.by_value
    attach_function :chat_xdk_verify_key_binding, [:pointer, :pointer, :pointer, :pointer], FfiResult.by_value
    attach_function :chat_xdk_matches_registered_key, [:pointer, :pointer], FfiResult.by_value

    attach_function :chat_xdk_encrypted_file_size, [:uint64], FfiResult.by_value
    attach_function :chat_xdk_bytes_to_base64, [:pointer, :size_t], FfiResult.by_value
    attach_function :chat_xdk_base64_to_bytes, [:pointer], FfiResult.by_value
    attach_function :chat_xdk_bytes_to_hex, [:pointer, :size_t], FfiResult.by_value
    attach_function :chat_xdk_hex_to_bytes, [:pointer], FfiResult.by_value
    attach_function :chat_xdk_detect_mime_type, [:pointer, :size_t], FfiResult.by_value
    attach_function :chat_xdk_detect_image_dimensions, [:pointer, :size_t], FfiResult.by_value

    # Internal feature-switch hooks (not part of the public API).
    attach_function :chat_xdk_internal_feature_start, [:pointer], FfiResult.by_value
    attach_function :chat_xdk_internal_feature_complete, [:uint64, :int32, :pointer, :size_t], FfiResult.by_value
    attach_function :chat_xdk_internal_feature_configure, [:pointer, :pointer, :uint64, :uint64], FfiResult.by_value
    attach_function :chat_xdk_internal_feature_set_default_endpoint, [:pointer], FfiResult.by_value

    abi = chat_xdk_abi_version
    if abi != EXPECTED_ABI_VERSION
      raise ChatXdk::Error.new(
        "chat_xdk_ffi ABI version mismatch: expected #{EXPECTED_ABI_VERSION}, got #{abi}",
        kind: :internal
      )
    end

    module_function

    # Consume an FfiResult, freeing both native strings (which zeroizes them
    # on the native side). Raises the matching ChatXdk::Error on error.
    def consume(result)
      data_ptr = result[:data]
      error_ptr = result[:error]
      begin
        data = data_ptr.null? ? nil : data_ptr.read_string.force_encoding(Encoding::UTF_8)
        error = error_ptr.null? ? nil : error_ptr.read_string.force_encoding(Encoding::UTF_8)
      ensure
        chat_xdk_free_string(data_ptr) unless data_ptr.null?
        chat_xdk_free_string(error_ptr) unless error_ptr.null?
      end
      raise ChatXdk::Error.from_document(error) if error

      data || ""
    end

    def consume_bool(result)
      consume(result) == "true"
    end

    # Allocate a NUL-terminated UTF-8 C string pointer.
    def utf8_ptr(str)
      raise ArgumentError, "expected String, got #{str.class}" unless str.is_a?(String)

      encoded = str.encode(Encoding::UTF_8)
      if encoded.include?("\0")
        raise ChatXdk::InvalidInputError.new("String argument contains NUL byte", kind: :invalid_input)
      end

      FFI::MemoryPointer.from_string(encoded)
    end

    # Yield (ptr, byte_len) for a binary buffer without adding a NUL byte.
    # When wipe: true, zeroize the native buffer before releasing it.
    def with_bytes(data, wipe: false)
      raise ArgumentError, "expected String, got #{data.class}" unless data.is_a?(String)

      bytes = data.b
      len = bytes.bytesize
      return yield(FFI::Pointer::NULL, 0) if len == 0

      ptr = FFI::MemoryPointer.new(:uint8, len)
      ptr.put_bytes(0, bytes)
      begin
        yield(ptr, len)
      ensure
        ptr.put_bytes(0, "\0" * len) if wipe
        ptr.free
      end
    end

    def b64_encode(bytes)
      [bytes.b].pack("m0")
    end

    def b64_decode(str)
      pad = (4 - (str.bytesize % 4)) % 4
      padded = pad == 0 ? str : "#{str}#{'=' * pad}"
      padded.unpack1("m0").force_encoding(Encoding::BINARY)
    end
  end
  private_constant :Native
end
