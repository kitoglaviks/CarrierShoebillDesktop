// CarrierShoebill: selected JVM routines from PGPony Android (Apache-2.0).
// SecretKeyCheck.kt
// PGPony Android: two questions about a secret key that its packets alone do
// not answer.
//
//   * isFullyPassphraseProtected: is EVERY secret key packet that carries
//     real material (the primary and every subkey, composite and algo-35
//     subkeys included) protected by a passphrase? A GNU "no private key" or
//     "divert to card" stub has no material and does not count either way. A
//     key with an offline primary stub and unprotected subkeys is NOT
//     protected, although its primary packet says it is.
//
//   * checkSecretForPublic: does a secret-key block really hold the secret of
//     a certificate already stored? Copying the public key packet into a
//     secret-key packet with junk "encrypted" material is easy, so matching
//     public parts are necessary but prove nothing. The secret has to unlock
//     (unprotected, or with the passphrase given) and then make a signature
//     the stored public key verifies (or, for an encryption-only key, decrypt
//     a message encrypted to it). Only then may the stored contact become a
//     key pair.

package com.pgpony.android.crypto

import com.pgpony.android.crypto.pqc.CompositeKeyFacade
import com.pgpony.android.crypto.pqc.CompositeSigVerifier
import com.pgpony.android.crypto.pqc.CompositeSignSuite
import com.pgpony.android.crypto.pqc.CompositeSigner
import com.pgpony.android.crypto.pqc.LibrePGPV5Interop
import org.bouncycastle.bcpg.ArmoredInputStream
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPEncryptedDataList
import org.bouncycastle.openpgp.PGPException
import org.bouncycastle.openpgp.PGPPrivateKey
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyEncryptedData
import org.bouncycastle.openpgp.PGPSecretKeyRing
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.bc.BcPGPObjectFactory
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.security.SecureRandom

object SecretKeyCheck {

    private const val TAG_SECRET_KEY = 5
    private const val TAG_SECRET_SUBKEY = 7
    private const val S2K_GNU = 101

    /** How one secret key packet keeps its material. */
    enum class Protection {
        /** S2K usage 0: the material is in the clear. */
        UNPROTECTED,
        /** Encrypted under a passphrase (S2K usage 1 to 255, not a stub). */
        PROTECTED,
        /** A GNU extension stub: no material here (offline or on a card). */
        STUB
    }

    /** Outcome of [checkSecretForPublic]. Only [OK] proves the secret. */
    enum class SecretMatch {
        /** Every secret with material unlocked and at least one proved it matches. */
        OK,
        /** The secret is protected and no passphrase was given (its structure is fine). */
        NEEDS_PASSPHRASE,
        /** The passphrase given does not unlock the secret. */
        WRONG_PASSPHRASE,
        /** The block's primary is not the stored certificate's primary. */
        PUBLIC_MISMATCH,
        /** The block cannot be read as a secret key. */
        UNREADABLE,
        /** The secret unlocked but does not belong to the public key. */
        MATERIAL_MISMATCH,
        /** Every secret packet is a stub (or there is none): nothing to prove. */
        NO_SECRET,
        /** Nothing in the key could be put to the test with this app. */
        UNPROVEN
    }

    /**
     * The protection of the secret key packet ([tag] 5 or 7, [body] without
     * header), or null when the packet cannot be read (callers treat that as
     * not protected).
     */
    fun protectionOf(tag: Int, body: ByteArray): Protection? = runCatching {
        if (tag != TAG_SECRET_KEY && tag != TAG_SECRET_SUBKEY) return@runCatching null
        val pub = CertificateBindings.publicPart(tag, body) ?: return@runCatching null
        var i = pub.size
        if (i >= body.size) return@runCatching null
        val version = body[0].toInt() and 0xFF
        val usage = body[i++].toInt() and 0xFF
        when (usage) {
            0 -> Protection.UNPROTECTED
            253, 254, 255 -> {
                val s2kType = if (version == 4) {
                    i += 1 // symmetric algorithm
                    if (usage == 253) i += 1 // AEAD algorithm
                    body[i].toInt() and 0xFF
                } else {
                    i += 1 // count of the following fields
                    i += 1 // symmetric algorithm
                    if (usage == 253) i += 1 // AEAD algorithm
                    if (version == 6) i += 1 // S2K specifier length (v6 only)
                    body[i].toInt() and 0xFF
                }
                // 4.8.4: a GNU S2K is a stub only in modes 1001 and 1002. Mode 3
                // (gpg's 1003) holds a composite subkey's secret as gpg-agent's
                // S-expression, so the secret is here, under a passphrase or not.
                when {
                    s2kType != S2K_GNU -> Protection.PROTECTED
                    com.pgpony.android.crypto.pqc.GnuCompositeSecret.isGnuBody(body) ->
                        if (com.pgpony.android.crypto.pqc.GnuCompositeSecret.isProtectedBody(body)) Protection.PROTECTED
                        else Protection.UNPROTECTED
                    else -> Protection.STUB
                }
            }
            else -> Protection.PROTECTED // a legacy cipher id (implicit S2K)
        }
    }.getOrNull()
}
