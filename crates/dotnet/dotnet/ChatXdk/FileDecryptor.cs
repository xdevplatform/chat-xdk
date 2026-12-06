using System;

namespace ChatXdk
{
    /// <summary>
    /// Incremental decryptor for one encrypted file.
    ///
    /// <para>Feed the encrypted bytes with <see cref="Push"/>; call
    /// <see cref="Finish"/> once at end of input. <see cref="Finish"/> throws if
    /// the file ended before its final frame (truncation), so do not treat bytes
    /// from <see cref="Push"/> as complete until <see cref="Finish"/> succeeds.
    /// Always <see cref="Dispose"/> when finished.</para>
    /// </summary>
    public sealed unsafe class FileDecryptor : IDisposable
    {
        private FileDecryptorHandle* _handle;
        private bool _disposed;

        private FileDecryptor(FileDecryptorHandle* handle)
        {
            _handle = handle;
        }

        /// <summary>
        /// Finalizer — frees the native handle (which holds live secretstream key
        /// state) even if <see cref="Dispose"/> is never called explicitly.
        /// An object becomes finalizable as soon as its last use passes — even while
        /// one of its methods is still executing native code — so every method that
        /// passes <c>_handle</c> across the P/Invoke boundary calls
        /// <see cref="GC.KeepAlive(object)"/> on <c>this</c> after the call, keeping
        /// this finalizer from freeing the handle mid-call.
        /// </summary>
        ~FileDecryptor() => Dispose(disposing: false);

        internal static FileDecryptor Create(ChatHandle* chat, string paramsJson)
        {
            var paramsBytes = Chat.Utf8Z(paramsJson);
            FileDecryptorHandle* handle = null;
            try
            {
                fixed (byte* paramsPtr = paramsBytes)
                    Chat.ConsumeResult(NativeMethods.chat_xdk_file_decryptor_new(chat, paramsPtr, &handle));
            }
            finally
            {
                Array.Clear(paramsBytes, 0, paramsBytes.Length);
            }
            return new FileDecryptor(handle);
        }

        /// <summary>
        /// Decrypt a chunk of the encrypted file, returning the bytes available
        /// so far (may be empty until enough input has arrived).
        /// </summary>
        public byte[] Push(byte[] ciphertext)
        {
            ThrowIfDisposed();
            var ctB64 = Chat.Utf8Z(Convert.ToBase64String(ciphertext));
            string resultB64;
            fixed (byte* ctPtr = ctB64)
                resultB64 = Chat.ConsumeResult(NativeMethods.chat_xdk_file_decryptor_push(_handle, ctPtr));
            GC.KeepAlive(this);
            return Convert.FromBase64String(resultB64);
        }

        /// <summary>Decrypt the final frame and consume the decryptor.</summary>
        public byte[] Finish()
        {
            ThrowIfDisposed();
            var resultB64 = Chat.ConsumeResult(NativeMethods.chat_xdk_file_decryptor_finish(_handle));
            GC.KeepAlive(this);
            return Convert.FromBase64String(resultB64);
        }

        private void ThrowIfDisposed()
        {
            if (_disposed) throw new ObjectDisposedException(nameof(FileDecryptor));
        }

        /// <summary>Release the native handle.</summary>
        public void Dispose()
        {
            Dispose(disposing: true);
            GC.SuppressFinalize(this);
        }

        private void Dispose(bool disposing)
        {
            // Both the finalizer and Dispose() paths end here; only the
            // unmanaged handle needs freeing.
            if (_disposed) return;
            _disposed = true;
            if (_handle != null)
            {
                NativeMethods.chat_xdk_file_decryptor_free(_handle);
                _handle = null;
            }
        }
    }
}
