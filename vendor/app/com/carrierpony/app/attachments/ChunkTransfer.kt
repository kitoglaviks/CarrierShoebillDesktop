package com.carrierpony.app.attachments

import com.carrierpony.app.messaging.OutgoingMessage
import com.carrierpony.app.relay.RelayClient
import com.carrierpony.app.storage.AtRest
import java.io.File
import java.io.InputStream
import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.io.encoding.Base64
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import org.json.JSONObject

/** Capability and key only travel inside a signed, encrypted CPN1 part. */
object ChunkTransfer {
    const val BLOCK = 2 * 1024 * 1024
    const val MAX = 1024L * 1024 * 1024
    private val slots = Semaphore(2)

    internal fun crypt(mode: Int, key: ByteArray, id: String, index: Int, size: Long, input: ByteArray): ByteArray {
        require(key.size == 32 && index in 0..511 && size in 1..MAX)
        // Each upload has a fresh random AES key. Retries reuse the ciphertext.
        val nonce = ByteBuffer.allocate(12).putLong(0L).putInt(index).array()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD("CarrierShoebill/1/$id/$index/$size".toByteArray(Charsets.US_ASCII))
        return cipher.doFinal(input)
    }

    private suspend fun <T> retry(action: suspend () -> T): T {
        repeat(2) { attempt ->
            try { return action() } catch (e: java.io.IOException) { delay(500L shl attempt) }
        }
        return action()
    }

    private fun read(input: InputStream, length: Int): ByteArray {
        val plain = ByteArray(length)
        var off = 0
        while (off < length) {
            val n = input.read(plain, off, length - off)
            require(n > 0) { "File changed during upload" }
            off += n
        }
        return plain
    }

    suspend fun prepare(files: List<OutgoingMessage.Attachment>, relay: RelayClient) = withContext(Dispatchers.IO) {
        require(files.size <= 64 && files.all { it.length in 0..MAX } && files.sumOf { it.length } <= MAX)
        var budget = BLOCK.toLong()
        files.map { file ->
            if (file.open == null && file.length <= budget) {
                budget -= file.length
                file
            } else slots.withPermit {
                val size = file.length
                val access = relay.startBlob(size)
                val id = access.getString("id")
                require(id.matches(Regex("[a-f0-9]{64}")))
                val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
                val dir = AttachmentStore.newParts()
                try {
                    (file.open?.invoke() ?: file.data.inputStream()).use { stream ->
                        var left = size
                        var i = 0
                        while (left > 0) {
                            ensureActive()
                            val plain = read(stream, minOf(left,BLOCK.toLong()).toInt())
                            val ciphertext = crypt(Cipher.ENCRYPT_MODE,key,id,i,size,plain)
                            retry { relay.putBlob(id,access.getString("write"),i,ciphertext) }
                            AtRest.writeBytes(File(dir,"${dir.name}-$i"),plain)
                            left -= plain.size
                            i++
                        }
                        require(stream.read() == -1) { "File changed during upload" }
                    }
                    val info = JSONObject().put("id",id).put("key",Base64.Default.encode(key)).toString().toByteArray()
                    AttachmentStore.finishParts(dir, size)
                    OutgoingMessage.Attachment(file.filename,file.mime,info,size,localParts=dir.name)
                } catch (e: Throwable) {
                    dir.deleteRecursively()
                    throw e
                } finally { key.fill(0) }
            }
        }
    }

    suspend fun receive(dir: File, data: ByteArray, size: Long, relay: RelayClient) = withContext(Dispatchers.IO) {
        slots.withPermit {
            require(size in 1..MAX && data.size < 512)
            val info = JSONObject(String(data, Charsets.UTF_8))
            val id = info.getString("id")
            require(id.matches(Regex("[a-f0-9]{64}")))
            val key = Base64.Default.decode(info.getString("key"))
            try {
                require(dir.usableSpace > size + 8L * BLOCK)
                var left = size
                var i = 0
                while (left > 0) {
                    ensureActive()
                    if (!dir.exists()) return@withPermit
                    val block = retry { relay.getBlob(id,i) }
                    val n = minOf(left,BLOCK.toLong()).toInt()
                    require(block.size == n + 16)
                    val plain = crypt(Cipher.DECRYPT_MODE,key,id,i,size,block)
                    AtRest.writeBytes(File(dir,"${dir.name}-$i"),plain)
                    left -= n
                    i++
                }
                AttachmentStore.finishParts(dir, size)
            } finally { key.fill(0) }
        }
    }
}
