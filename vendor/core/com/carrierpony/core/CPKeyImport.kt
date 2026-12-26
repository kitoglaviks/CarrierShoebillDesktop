// Import the same transferable software identities accepted by the messaging engine.
package com.carrierpony.core

import com.pgpony.android.crypto.pqc.CompositeKeyFacade
import org.bouncycastle.bcpg.ArmoredOutputStream
import java.io.ByteArrayOutputStream
import java.security.SecureRandom

sealed class CPKeyImportError(message: String) : Exception(message) {
    class Malformed : CPKeyImportError("Not a parseable OpenPGP secret key")
    class NotSupported : CPKeyImportError("Unsupported key profile")
    class NoEncryptionSubkey : CPKeyImportError("No usable encryption subkey")
    class WrongPassphrase : CPKeyImportError("Passphrase does not unlock this key")
}

object CPKeyImport {
    private inline fun <T> parse(secret: ByteArray, block: (ByteArray) -> T): T = try {
        block(ShoebillKeys.raw(secret))
    } catch (e: CPKeyImportError) {
        throw e
    } catch (_: Exception) { throw CPKeyImportError.Malformed() }

    fun transferablePublicFromSecret(secret: ByteArray): String = parse(secret) { raw ->
        val out = ByteArrayOutputStream()
        ArmoredOutputStream(out).clean().use { armor ->
            when {
                CompositeKeyFacade.isCompositePrimary(raw) -> {
                    require(CompositeKeyFacade.hasSecret(raw))
                    armor.write(CompositeKeyFacade.publicRingOf(raw))
                }
                CompositeKeyFacade.hasV4Algo35Subkey(raw) -> {
                    require(CompositeKeyFacade.hasSecretPrimaryPacket(raw))
                    armor.write(CompositeKeyFacade.v4Algo35PublicRingOf(raw))
                }
                else -> {
                    val ring = CPMessenger.loadSecretRing(raw)
                    val key = ring.publicKey
                    if (key.version !in listOf(4,6) || key.algorithm !in listOf(1,3,19,22,27,28))
                        throw CPKeyImportError.NotSupported()
                    for (pub in ring.publicKeys) pub.encode(armor)
                }
            }
        }
        String(out.toByteArray(), Charsets.US_ASCII)
    }

    fun needsPassphrase(secret: ByteArray): Boolean = parse(secret) { raw ->
        if (CompositeKeyFacade.isCompositePrimary(raw)) CompositeKeyFacade.isProtected(raw)
        else CPMessenger.loadSecretRing(raw).secretKeys.asSequence().any { !it.isPrivateKeyEmpty && it.s2KUsage != 0 } ||
            CompositeKeyFacade.v4Algo35SubkeyBodies(raw).any { CompositeKeyFacade.v4Algo35IsProtected(it) }
    }

    /** Test signing and decryption locally, including the selected bound subkey.
     *  Never send a validation message to a contact or to the server. */
    fun validate(secret: ByteArray, passphrase: String?) {
        val armor = transferablePublicFromSecret(secret)
        val info = CPContactKey.inspect(armor) as? CPContactKey.Result.Usable
            ?: throw CPKeyImportError.NoEncryptionSubkey()
        val pub = CPArmor.dearmor(armor) ?: throw CPKeyImportError.Malformed()
        val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
        try {
            val cipher = CPMessenger.signAndEncrypt(challenge, secret, passphrase, pub)
            val proof = CPMessenger.decryptAndVerify(cipher,secret,passphrase) { pub }
            check(proof.senderFingerprint == info.fingerprint && proof.plaintext.contentEquals(challenge))
        } catch (_: Exception) {
            if (needsPassphrase(secret)) throw CPKeyImportError.WrongPassphrase()
            throw CPKeyImportError.NoEncryptionSubkey()
        }
    }

    fun userIDName(secret: ByteArray): String? = runCatching {
        CPKeyInfo.userIDName(requireNotNull(CPArmor.dearmor(transferablePublicFromSecret(secret))))
    }.getOrNull()
}
