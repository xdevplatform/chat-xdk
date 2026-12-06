# frozen_string_literal: true

module ChatXdk
  # Incremental encryptor for one file of an outgoing message.
  #
  # Feed the file in chunks with {#push}, then call {#finish} once to emit the
  # final frame. Always {#close} the instance when finished (or use the block
  # form of {Chat#file_encryptor}) to release native resources.
  #
  # Not thread-safe: do not share one instance across threads without external
  # synchronization.
  class FileEncryptor
    # @api private
    HandleState = Struct.new(:handle, :closed, :mutex)
    private_constant :HandleState

    # @api private
    def self.create(chat_handle, params_json)
      out = FFI::MemoryPointer.new(:pointer)
      begin
        Native.consume(Native.chat_xdk_file_encryptor_new(chat_handle, Native.utf8_ptr(params_json), out))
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
            Native.chat_xdk_file_encryptor_free(h) if h && !h.null?
          end
        end
      end
    end

    # @api private
    def initialize(handle)
      @state = HandleState.new(handle, false, Mutex.new)
      ObjectSpace.define_finalizer(self, self.class.finalizer_for(@state))
    end

    # Encrypt a chunk of plaintext bytes, returning the encrypted bytes
    # available so far (may be empty for small inputs).
    #
    # @param plaintext [String] binary bytes
    # @return [String] encrypted binary bytes
    def push(plaintext)
      raise ArgumentError, "expected String, got #{plaintext.class}" unless plaintext.is_a?(String)

      b64 = Native.b64_encode(plaintext)
      result_b64 = with_handle { |h| Native.consume(Native.chat_xdk_file_encryptor_push(h, Native.utf8_ptr(b64))) }
      Native.b64_decode(result_b64)
    end

    # Emit the final frame and consume the encryptor.
    #
    # @return [String] final encrypted binary bytes
    def finish
      result_b64 = with_handle { |h| Native.consume(Native.chat_xdk_file_encryptor_finish(h)) }
      Native.b64_decode(result_b64)
    end

    # @return [Boolean] whether this encryptor has been closed
    def closed?
      @state.mutex.synchronize { @state.closed }
    end

    # Free the native encryptor handle. Idempotent.
    def close
      h = nil
      @state.mutex.synchronize do
        return if @state.closed

        @state.closed = true
        h = @state.handle
        @state.handle = nil
      end
      ObjectSpace.undefine_finalizer(self)
      Native.chat_xdk_file_encryptor_free(h) if h && !h.null?
      nil
    end

    private

    def with_handle
      h = @state.mutex.synchronize do
        raise InvalidStateError.new("FileEncryptor is closed", kind: :invalid_state) if @state.closed || @state.handle.nil?

        @state.handle
      end
      yield(h)
    end
  end
end
