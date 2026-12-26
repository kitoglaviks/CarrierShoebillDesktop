package com.carrierpony.core

import com.pgpony.android.crypto.CertificateBindings
import com.pgpony.android.crypto.pqc.*
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.operator.PGPKeyEncryptionMethodGenerator
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyKeyEncryptionMethodGenerator

/** Dispatch by certificate packets, never by display name or fingerprint length. */
object ShoebillKeys {
    internal fun raw(input: ByteArray) = if (CPArmor.isArmored(input))
        requireNotNull(CPArmor.dearmor(String(input, Charsets.US_ASCII))) else input
    fun quantum(armor: String): Boolean = runCatching {
        val bytes = raw(armor.toByteArray())
        val method = recipient(bytes).first
        method !is BcPublicKeyKeyEncryptionMethodGenerator
    }.getOrDefault(false)

    internal fun current(key: PGPPublicKey): Boolean = !key.hasRevocation() &&
        (key.validSeconds == 0L || System.currentTimeMillis() / 1000 < key.creationTime.time/1000 + key.validSeconds)

    internal fun grade(raw: ByteArray, fingerprint: String, time: Long = System.currentTimeMillis()): Boolean {
        val report = CertificateBindings.analyze(raw) ?: return false
        return report.supported && report.signerValidityAt(fingerprint, time) == CertificateBindings.SignerValidity.VALID
    }

    internal fun recipient(bytes: ByteArray): Pair<PGPKeyEncryptionMethodGenerator, Boolean> {
        val key = raw(bytes)
        val now = System.currentTimeMillis()
        if (CompositeKeyFacade.isCompositePrimary(key)) {
            val report = requireNotNull(CertificateBindings.analyze(key))
            require(report.supported && report.isPrimaryUsable(now))
            val enc = requireNotNull(CompositeKeyFacade.encryptionSubkeyRing(key)).publicKey
            require(report.isUsableEncryptionKey(CPKeyInfo.bytesToHex(enc.fingerprint), now))
            return CompositeEncryptionMethodGenerator(enc) to true
        }
        CompositeKeyFacade.v4Algo35SubkeyBody(key)?.let { body ->
            val fp = CompositeKeyFacade.v4Algo35SubkeyFingerprint(body)
            val report = requireNotNull(CertificateBindings.analyze(key))
            require(report.isUsableEncryptionKey(CPKeyInfo.bytesToHex(fp), now))
            return V4Algo35EncryptionMethodGenerator(CompositeKeyFacade.v4Algo35PublicMaterial(body),fp) to false
        }
        val ring = CPMessenger.loadPublicRing(key)
        require(current(ring.publicKey))
        val isV6 = ring.publicKey.version == 6
        val composite = CompositeKeyMaterial.encryptionSubkey(ring)
        if (composite != null) {
            if (!CPKeyTrust.isBound(ring, composite) || !current(composite))
                throw CPCryptoError.MalformedKey("Recipient encryption key is not valid")
            return CompositeEncryptionMethodGenerator(composite) to isV6
        }
        val libre = ring.publicKeys.asSequence().firstOrNull { it.version == 5 && it.algorithm == 8 }
        if (libre != null) {
            val report = requireNotNull(CertificateBindings.analyze(key))
            require(report.isUsableEncryptionKey(CPKeyInfo.bytesToHex(libre.fingerprint), now))
            return CompositeLibrePGPEncryptionMethodGenerator(libre) to false
        }
        val enc = CPMessenger.findEncryptionKey(ring) ?: throw CPCryptoError.MalformedKey("Missing encryption key")
        require(!enc.isMasterKey && current(enc))
        return BcPublicKeyKeyEncryptionMethodGenerator(enc) to isV6
    }
}
