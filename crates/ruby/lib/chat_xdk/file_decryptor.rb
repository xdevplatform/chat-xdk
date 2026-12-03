# frozen_string_literal: true

module ChatXdk
  # Incremental decryptor for one encrypted file.
  #
  # Feed the encrypted bytes in chunks with {#push}, then call {#finish} once
  # at end of input. {#finish} raises if the file ended before its final frame
  # (truncation), so do not treat bytes from {#push} as complete until {#finish}
  # succeeds. Always {#close} the instance when finished (or use the block form
  # of {Chat#file_decryptor}).
  #
  # Not thread-safe: do not share one instance across threads without external
  # synchronization.
  class FileDecryptor
    # @api private
    HandleState = Struct.new(:handle, :closed, :mutex)
    private_constant :HandleState

    # @api private
    def self.create(chat_handle, params_json)
      out = FFI::MemoryPointer.new(:pointer)
      begin
        Native.consume(Native.chat_xdk_file_decryptor_new(chat_handle, Native.utf8_ptr(params_json), out))
        new(out.read_pointer)
      ensure
        out.free
      end
    end

    # @api private
    def self.finalizer_for(state)
      proc do
        state.mutex.synchronize do
          unless state.closed
            state.closed = true
            h = state.handle
            state.handle = nil
            Native.chat_xdk_file_decryptor_free(h) if h && !h.null?
          end
        end
      end
    end

    # @api private
    def initialize(handle)
      @state = HandleState.new(handle, false, Mutex.new)
      ObjectSpace.define_finalizer(self, self.class.finalizer_for(@state))
    end

    # Decrypt a chunk of encrypted bytes, returning the plaintext bytes
    # available so far (may be empty until enough input has arrived).
    #
    # @param ciphertext [String] encrypted binary bytes
    # @return [String] decrypted binary bytes
    def push(ciphertext)
      raise ArgumentError, "expected String, got #{ciphertext.class}" unless ciphertext.is_a?(String)

      b64 = Native.b64_encode(ciphertext)
      result_b64 = with_handle { |h| Native.consume(Native.chat_xdk_file_decryptor_push(h, Native.utf8_ptr(b64))) }
      Native.b64_decode(result_b64)
    end

    # Decrypt the final frame and consume the decryptor. Raises if truncated.
    #
    # @return [String] final decrypted binary bytes
    def finish
      result_b64 = with_handle { |h| Native.consume(Native.chat_xdk_file_decryptor_finish(h)) }
      Native.b64_decode(result_b64)
    end

    # @return [Boolean] whether this decryptor has been closed
    def closed?
      @state.mutex.synchronize { @state.closed }
    end

    # Free the native decryptor handle. Idempotent.
    def close
      h = nil
      @state.mutex.synchronize do
        return if @state.closed

        @state.closed = true
        h = @state.handle
        @state.handle = nil
      end
      ObjectSpace.undefine_finalizer(self)
      Native.chat_xdk_file_decryptor_free(h) if h && !h.null?
      nil
    end

    private

    def with_handle
      h = @state.mutex.synchronize do
        raise InvalidStateError.new("FileDecryptor is closed", kind: :invalid_state) if @state.closed || @state.handle.nil?

        @state.handle
      end
      yield(h)
    end
  end
end
