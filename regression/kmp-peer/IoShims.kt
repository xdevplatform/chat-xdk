// Minimal non-crypto IO and coroutine shims for running x-android's unmodified
// KMP crypto sources headless on JVM 11+.

package com.x.libs.io

const val DEFAULT_IO_BATCH_BYTES = 64 * 1024

interface AsyncSource {
    suspend fun skip(numBytes: Long)
    suspend fun readChunk(maxNumBytes: Int): ByteArray?
    suspend fun exhausted(): Boolean
    fun close()
}

interface AsyncSink {
    suspend fun write(source: AsyncSource, numBytes: Long)
    suspend fun write(bytes: ByteArray)
    suspend fun flush()
    suspend fun close()
}

class BatchingAsyncSource(private val delegate: AsyncSource, private val batchBytes: Int) : AsyncSource by delegate
class BatchingAsyncSink(private val delegate: AsyncSink, private val batchBytes: Int) : AsyncSink by delegate

class ByteArrayAsyncSource(private val data: ByteArray) : AsyncSource {
    private var pos = 0
    override suspend fun skip(numBytes: Long) {
        pos = minOf(data.size, pos + numBytes.toInt())
    }
    override suspend fun readChunk(maxNumBytes: Int): ByteArray? {
        if (pos >= data.size) return null
        val end = minOf(data.size, pos + maxNumBytes)
        val out = data.copyOfRange(pos, end)
        pos = end
        return out
    }
    override suspend fun exhausted(): Boolean = pos >= data.size
    override fun close() {}
}

class ByteArrayAsyncSink : AsyncSink {
    private val buf = java.io.ByteArrayOutputStream()
    override suspend fun write(source: AsyncSource, numBytes: Long) {
        var rem = numBytes
        while (rem > 0) {
            val chunk = source.readChunk(minOf(rem, 8192L).toInt()) ?: break
            buf.write(chunk)
            rem -= chunk.size
        }
    }
    override suspend fun write(bytes: ByteArray) {
        buf.write(bytes)
    }
    override suspend fun flush() {}
    override suspend fun close() {}
    fun toByteArray(): ByteArray = buf.toByteArray()
}
