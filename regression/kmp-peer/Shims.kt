// Minimal non-crypto runtime shims so x-android's unmodified KMP crypto module
// (JvmKeyFactory, EncryptionUtils, CryptoHashUtil, MessageKeyDerivation, LibsodiumEncryption)
// compiles and runs headless on a standard JVM without Android SDK dependencies.

package com.x.logger

object XLog {
    fun d(tag: String, t: Throwable? = null, msg: () -> String = { "" }) {}
    fun i(tag: String, t: Throwable? = null, msg: () -> String = { "" }) {}
    fun w(tag: String, t: Throwable? = null, msg: () -> String = { "" }) {}
    fun e(tag: String, t: Throwable? = null, msg: () -> String = { "" }) {}
}
