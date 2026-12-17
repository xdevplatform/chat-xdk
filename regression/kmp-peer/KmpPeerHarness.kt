// Headless JVM peer driving x-android's real KMP crypto classes
// (JvmKeyFactory, EncryptionUtils, CryptoHashUtil, MessageKeyDerivation, LibsodiumEncryption)
// to verify bidirectional interoperability with chat-xdk.

package com.x.dms.regression

import com.fasterxml.jackson.databind.ObjectMapper
import com.x.dms.JvmKeyFactory
import com.x.dms.KeypairPurpose
import com.x.dms.LibsodiumEncryption
import com.x.dms.MessageKeyDerivation
import com.x.libs.io.ByteArrayAsyncSink
import com.x.libs.io.ByteArrayAsyncSource
import java.io.File
import java.util.Base64
import kotlinx.coroutines.runBlocking

private fun b64Decode(s: String): ByteArray = Base64.getDecoder().decode(s)
private fun b64Encode(b: ByteArray): String = Base64.getEncoder().encodeToString(b)
private fun hexEncode(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }
private fun hexDecode(s: String): ByteArray =
    ByteArray(s.length / 2) { i -> s.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

fun main(args: Array<String>) = runBlocking {
    require(args.size == 3) {
        "Usage: KmpPeerHarness <chat-xdk-bundle.json> <golden-vectors.json> <kmp-out.json>"
    }
    val mapper = ObjectMapper()
    val bundle = mapper.readTree(File(args[0]))
    val golden = mapper.readTree(File(args[1]))
    val kf = JvmKeyFactory()

    // 1. Verify golden HKDF message key & attachment key derivation via real x-android MessageKeyDerivation.
    val hkdfNode = golden.get("hkdf")
    val ckeyBytes = hexDecode(hkdfNode.get("conversation_key_hex").asText())
    val ckey = kf.reconstructConversationKeyFromBytes(ckeyBytes)
        ?: error("KMP failed reconstructing conversation key")
    val senderId = hkdfNode.get("sender_id").asText()
    val messageId = hkdfNode.get("message_id").asText()
    val derivedMsgKey = MessageKeyDerivation.deriveMessageKey(senderId, messageId, ckey)
    check(hexEncode(derivedMsgKey.encoded()) == hkdfNode.get("expected_message_key_hex").asText()) {
        "KMP MessageKeyDerivation mismatch: ${hexEncode(derivedMsgKey.encoded())}"
    }
    val att1 = MessageKeyDerivation.deriveAttachmentKey(derivedMsgKey, messageId)
    check(hexEncode(att1.encoded()) == hkdfNode.get("expected_first_attachment_key_hex").asText()) {
        "KMP first attachment key mismatch"
    }
    val att2 = MessageKeyDerivation.deriveAttachmentKey(derivedMsgKey, "$messageId#1")
    check(hexEncode(att2.encoded()) == hkdfNode.get("expected_second_attachment_key_hex").asText()) {
        "KMP second attachment key mismatch"
    }

    // 2. Decrypt chat-xdk's ECIES ciphertext using real x-android JvmKeyFactory (X9.63 KDF + AES-128-GCM 16B IV).
    val bobPrivAll = b64Decode(bundle.get("bob_private_keys_b64").asText())
    val bobIdPriv = bobPrivAll.copyOfRange(0, 32)
    val bobIdKp = kf.getKeyPairFromPrivateKeyBytes(bobIdPriv) ?: error("KMP failed reconstructing Bob keypair")
    val eciesCt = b64Decode(bundle.get("ecies_ciphertext_for_bob_b64").asText())
    val eciesDec = kf.decryptBytesWithPrivateKey(bobIdKp.private, eciesCt)
        ?: error("KMP failed decrypting chat-xdk ECIES ciphertext")
    val expectedEciesPt = b64Decode(bundle.get("ecies_plaintext_b64").asText())
    check(eciesDec.contentEquals(expectedEciesPt)) { "KMP ECIES plaintext mismatch" }

    // 3. Verify chat-xdk's ECDSA P-256 signature using real x-android JvmKeyFactory.isSignatureValid.
    val aliceSigPubRaw = b64Decode(bundle.get("alice_public_key_record").get("signing_public_key").asText())
    val p256SpkiPrefix = hexDecode("3059301306072a8648ce3d020106082a8648ce3d030107034200")
    val aliceSigPubSpki = if (aliceSigPubRaw.size == 65) p256SpkiPrefix + aliceSigPubRaw else aliceSigPubRaw
    val aliceSigPub = kf.reconstructPublicKeyFromBytes(aliceSigPubSpki, KeypairPurpose.Signing)
        ?: error("KMP failed reconstructing Alice signing public key (len=${aliceSigPubRaw.size})")
    val sigBytes = b64Decode(bundle.get("alice_signature_b64").asText())
    val payloadBytes = bundle.get("signed_payload_utf8").asText().encodeToByteArray()
    check(kf.isSignatureValid(aliceSigPub, sigBytes, payloadBytes)) {
        "KMP failed verifying chat-xdk ECDSA signature"
    }

    // 4. Decrypt chat-xdk's XSalsa20-Poly1305 message & secretstream file using real x-android LibsodiumEncryption.
    val bundleCkey = kf.reconstructConversationKeyFromBytes(b64Decode(bundle.get("conversation_key_b64").asText()))
        ?: error("KMP failed reconstructing bundle conversation key")
    val sbCt = b64Decode(bundle.get("secretbox_ciphertext_b64").asText())
    val sbDec = LibsodiumEncryption.decryptMessage(bundleCkey, sbCt, "kmp-interop")
        ?: error("KMP failed decrypting chat-xdk secretbox")
    check(sbDec.contentEquals(b64Decode(bundle.get("secretbox_plaintext_b64").asText()))) {
        "KMP secretbox plaintext mismatch"
    }

    val standaloneKey = kf.reconstructConversationKeyFromBytes(b64Decode(bundle.get("standalone_key_b64").asText()))
        ?: error("KMP failed reconstructing standalone key")
    val fileEnc = b64Decode(bundle.get("standalone_encrypted_b64").asText())
    val sink = ByteArrayAsyncSink()
    val okStream = LibsodiumEncryption.decryptStream(standaloneKey, ByteArrayAsyncSource(fileEnc), sink)
    check(okStream) { "KMP LibsodiumEncryption.decryptStream failed on chat-xdk secretstream file" }
    check(sink.toByteArray().contentEquals(b64Decode(bundle.get("media_plaintext_b64").asText()))) {
        "KMP secretstream plaintext mismatch"
    }

    // 5. Reverse direction (x-android KMP -> chat-xdk): produce fresh ECIES, secretbox, secretstream, and ECDSA outputs
    // using real x-android KMP crypto so chat-xdk can decrypt & verify them!
    val alicePrivAll = b64Decode(bundle.get("alice_private_keys_b64").asText())
    val aliceSigKp = kf.getKeyPairFromPrivateKeyBytes(alicePrivAll.copyOfRange(32, 64))
        ?: error("KMP failed reconstructing Alice signing keypair")
    val kmpEciesPt = ByteArray(32) { (0x90 + it).toByte() }
    val kmpEciesCt = kf.encryptBytesWithPublicKey(bobIdKp.public, kmpEciesPt)
        ?: error("KMP ECIES encrypt failed")
    val kmpSbPt = "hello-from-real-x-android-kmp".encodeToByteArray()
    val kmpSbCt = LibsodiumEncryption.encryptMessage(bundleCkey, kmpSbPt)
        ?: error("KMP secretbox encrypt failed")
    val kmpFilePt = ByteArray(2500) { ((it * 13 + 7) and 0xff).toByte() }
    val encSink = ByteArrayAsyncSink()
    check(LibsodiumEncryption.encryptStream(standaloneKey, ByteArrayAsyncSource(kmpFilePt), encSink)) {
        "KMP secretstream encrypt failed"
    }
    val kmpPayload = "signed-by-real-x-android-kmp-v1"
    val kmpSig = kf.signWithPrivateKey(aliceSigKp.private, kmpPayload.encodeToByteArray())
        ?: error("KMP signWithPrivateKey failed")

    val outMap = linkedMapOf(
        "producer" to "x-android-kmp-jvm",
        "bob_private_keys_b64" to bundle.get("bob_private_keys_b64").asText(),
        "alice_signing_public_key_b64" to bundle.get("alice_public_key_record").get("signing_public_key").asText(),
        "conversation_key_b64" to bundle.get("conversation_key_b64").asText(),
        "standalone_key_b64" to bundle.get("standalone_key_b64").asText(),
        "ecies_plaintext_b64" to b64Encode(kmpEciesPt),
        "ecies_ciphertext_for_bob_b64" to b64Encode(kmpEciesCt),
        "secretbox_plaintext_b64" to b64Encode(kmpSbPt),
        "secretbox_ciphertext_b64" to b64Encode(kmpSbCt),
        "file_plaintext_b64" to b64Encode(kmpFilePt),
        "file_encrypted_b64" to b64Encode(encSink.toByteArray()),
        "signed_payload_utf8" to kmpPayload,
        "alice_signature_b64" to b64Encode(kmpSig),
    )
    File(args[2]).writeText(mapper.writerWithDefaultPrettyPrinter().writeValueAsString(outMap))
    println("x-android KMP JVM peer verified chat-xdk bundle and produced reverse KMP bundle cleanly")
}
