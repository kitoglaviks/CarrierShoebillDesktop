// CarrierShoebill: selected JVM routines from PGPony Android (Apache-2.0).
// CompositePrimaryKeyGen.kt
// PGPony Android, 4.4.0 RC3 (RFC 9980 composite ML-DSA + EdDSA signatures)
//
// Generate a v6 key whose PRIMARY is a post-quantum composite ML-DSA + EdDSA
// signing key (algo 30/31), self-certified. This is the keygen counterpart of
// CompositeSignSubkeyGen (which grafts a composite signing subkey onto a
// classical primary); here the composite key IS the primary, so it signs its
// own certifications with CompositeSigner.
//
// The emitted transferable secret key mirrors RFC 9980 Appendix A.3.1's
// primary portion:
//
//   * a v6 composite secret key packet (algo 30),
//   * a v6 Direct Key self-signature (Type ID 0x1F) carrying the key flags
//     {certify, sign} and features, and
//   * a User ID packet followed by a v6 positive certification self-signature
//     (Type ID 0x13).
//
// Both self-signatures are composite, made over the standard v6 hashes
// (RFC 9580 Section 5.2.4): the Direct Key signature over 0x9B || len || the
// primary key body; the certification over that key body followed by
// 0xB4 || 4-octet length || the User ID. CompositeSigHash builds each digest.
//
// [assemble] returns the raw unprotected ring octets and touches no
// BouncyCastle parsing, so its output can be verified with CompositeSigVerifier
// independently. A passphrase is applied by CompositeKeyFacade.reprotect.

package com.pgpony.android.crypto.pqc

import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed448PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.generators.X448KeyPairGenerator
import org.bouncycastle.crypto.params.X448KeyGenerationParameters
import org.bouncycastle.crypto.params.X448PrivateKeyParameters
import org.bouncycastle.crypto.params.X448PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags

import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Date

object CompositePrimaryKeyGen {

    private const val TAG_SECKEY = 5
    private const val TAG_SECSUBKEY = 7
    private const val TAG_SIGNATURE = 2
    private const val TAG_USERID = 13

    private const val SIGTYPE_SUBKEY_BINDING = 0x18
    private const val SIGTYPE_SUBKEY_REVOCATION = 0x28

    /** The composite primary's encryption subkey: IETF ML-KEM-768 + X25519 (algo 35). */
    /**
     * 4.6.0 (item 3): the bundled encryption subkey matches the signing tier:
     * ML-DSA-65 + Ed25519 ships ML-KEM-768 + X25519, ML-DSA-87 + Ed448 ships
     * ML-KEM-1024 + X448.
     */
    fun kemSuiteFor(suite: CompositeSignSuite): CompositeSuite = when (suite) {
        CompositeSignSuite.MLDSA87_ED448 -> CompositeSuite.IETF_1024
        else -> CompositeSuite.IETF_768
    }

    private const val HASH_SHA256 = 8
    private const val SALT_SHA256 = 16

    private const val SIGTYPE_POSITIVE_CERT = 0x13
    private const val SIGTYPE_DIRECT_KEY = 0x1F

    private const val SUBPKT_CREATION_TIME = 2
    private const val SUBPKT_KEY_EXPIRE = 9
    private const val SUBPKT_PREFERRED_HASH = 21
    private const val SUBPKT_KEY_FLAGS = 27
    private const val SUBPKT_FEATURES = 30
    private const val SUBPKT_ISSUER_FP = 33
    private const val SUBPKT_REASON_FOR_REVOCATION = 29

    private const val KEY_FLAG_CERTIFY = 0x01
    private const val KEY_FLAG_SIGN = 0x02
    private const val KEY_FLAG_ENCRYPT_COMMS = 0x04
    private const val KEY_FLAG_ENCRYPT_STORAGE = 0x08
    private const val KEY_FLAG_AUTHENTICATE = 0x20
    private const val SIGTYPE_PRIMARY_BINDING = 0x19
    private const val SUBPKT_EMBEDDED_SIG = 32
    private const val TAG_PUBSUBKEY = 14
    private const val FEATURE_SEIPD_V1 = 0x01
    private const val FEATURE_SEIPD_V2 = 0x08

    /** Raw unprotected transferable secret key octets for a composite primary. */
    fun assemble(
        userId: String,
        suite: CompositeSignSuite = CompositeSignSuite.MLDSA65_ED25519,
        random: SecureRandom = SecureRandom(),
        creationTime: Date = Date(),
        expirationSeconds: Long? = null
    ): ByteArray {
        // 1. Fresh composite material: EdDSA keypair + ML-DSA seed (expanded by BC).
        val (edPub, edSec) = when (suite.eddsa) {
            EdDsaCurve.ED25519 -> {
                val sk = Ed25519PrivateKeyParameters(random)
                sk.generatePublicKey().encoded to sk.encoded
            }
            EdDsaCurve.ED448 -> {
                val sk = Ed448PrivateKeyParameters(random)
                sk.generatePublicKey().encoded to sk.encoded
            }
        }
        val mldsaSeed = ByteArray(suite.mldsa.seedLen).also { random.nextBytes(it) }
        val mldsaPub = MLDSAPrivateKeyParameters(suite.mldsa.params, mldsaSeed)
            .publicKeyParameters.encoded
        val compositeSecret = suite.join(edSec, mldsaSeed)
        val ctime = (creationTime.time / 1000L).toInt()

        // 2. Emit the v6 primary packet bodies.
        val pubMat = suite.join(edPub, mldsaPub)
        val pubBody = ByteArrayOutputStream().apply {
            write(6)
            write(uint32(ctime))
            write(suite.algId)
            write(uint32(pubMat.size))
            write(pubMat)
        }.toByteArray()
        val secBody = ByteArrayOutputStream().apply {
            write(pubBody)
            write(0) // s2k usage: unprotected
            write(compositeSecret)
        }.toByteArray()

        val fingerprint = v6Fingerprint(pubBody)
        val keyOnly = keyFrame(pubBody)

        // 3. Direct Key self-signature (0x1F) over the primary key alone.
        val directHashed = ByteArrayOutputStream().apply {
            write(subpacket(SUBPKT_CREATION_TIME or 0x80, uint32(ctime)))
            write(subpacket(SUBPKT_KEY_FLAGS or 0x80, byteArrayOf((KEY_FLAG_CERTIFY or KEY_FLAG_SIGN).toByte())))
            if (expirationSeconds != null && expirationSeconds > 0L) {
                write(subpacket(SUBPKT_KEY_EXPIRE, uint32(expirationSeconds.toInt())))
            }
            write(subpacket(SUBPKT_PREFERRED_HASH, byteArrayOf(HASH_SHA256.toByte(), 10, 9)))
            write(subpacket(SUBPKT_FEATURES, byteArrayOf((FEATURE_SEIPD_V1 or FEATURE_SEIPD_V2).toByte())))
            write(issuerFingerprintSubpacket(fingerprint))
        }.toByteArray()
        val directSig = compositeSignaturePacket(
            suite, compositeSecret, SIGTYPE_DIRECT_KEY, keyOnly, directHashed, random
        )

        // 4. User ID and its positive certification self-signature (0x13).
        val uid = userId.toByteArray(Charsets.UTF_8)
        val certData = keyOnly + byteArrayOf(0xB4.toByte()) + uint32(uid.size) + uid
        val certHashed = ByteArrayOutputStream().apply {
            write(subpacket(SUBPKT_CREATION_TIME or 0x80, uint32(ctime)))
            write(subpacket(SUBPKT_KEY_FLAGS or 0x80, byteArrayOf((KEY_FLAG_CERTIFY or KEY_FLAG_SIGN).toByte())))
            // 4.8.1: the certification carries the key's expiry too. Readers
            // that take the primary's expiry from the newest self-signature of
            // any kind (CertificateBindings does) otherwise found none here.
            if (expirationSeconds != null && expirationSeconds > 0L) {
                write(subpacket(SUBPKT_KEY_EXPIRE, uint32(expirationSeconds.toInt())))
            }
            write(issuerFingerprintSubpacket(fingerprint))
        }.toByteArray()
        val certSig = compositeSignaturePacket(
            suite, compositeSecret, SIGTYPE_POSITIVE_CERT, certData, certHashed, random
        )

        // 5. ML-KEM encryption subkey (algo 35 or 36, see kemSuiteFor), bound to
        //    the composite primary with a composite 0x18 binding (no back-
        //    signature, an encryption subkey does not make one).
        val kemSuite = kemSuiteFor(suite)
        val (xPub, xSec) = when (kemSuite.curve) {
            EccCurve.X448 -> {
                val kp = X448KeyPairGenerator()
                    .apply { init(X448KeyGenerationParameters(random)) }.generateKeyPair()
                (kp.public as X448PublicKeyParameters).encoded to (kp.private as X448PrivateKeyParameters).encoded
            }
            else -> {
                val kp = X25519KeyPairGenerator()
                    .apply { init(X25519KeyGenerationParameters(random)) }.generateKeyPair()
                (kp.public as X25519PublicKeyParameters).encoded to (kp.private as X25519PrivateKeyParameters).encoded
            }
        }
        val mkp = MLKEMKeyPairGenerator()
            .apply { init(MLKEMKeyGenerationParameters(random, kemSuite.mlkem.params)) }
            .generateKeyPair()
        val mPub = (mkp.public as MLKEMPublicKeyParameters).encoded
        val mSeed = (mkp.private as MLKEMPrivateKeyParameters).seed
            ?: error("BC ML-KEM keypair missing seed")

        val kemPubMat = xPub + mPub // 1216 (768) or 1624 (1024)
        val kemPubBody = ByteArrayOutputStream().apply {
            write(6)
            write(uint32(ctime))
            write(kemSuite.ietfAlgId) // 35 or 36
            write(uint32(kemPubMat.size))
            write(kemPubMat)
        }.toByteArray()
        val kemSecBody = ByteArrayOutputStream().apply {
            write(kemPubBody)
            write(0) // s2k usage: unprotected
            write(xSec)
            write(mSeed)
        }.toByteArray()

        val kemHashed = ByteArrayOutputStream().apply {
            write(subpacket(SUBPKT_CREATION_TIME or 0x80, uint32(ctime)))
            write(subpacket(SUBPKT_KEY_FLAGS or 0x80,
                byteArrayOf((KEY_FLAG_ENCRYPT_COMMS or KEY_FLAG_ENCRYPT_STORAGE).toByte())))
            if (expirationSeconds != null && expirationSeconds > 0L) {
                write(subpacket(SUBPKT_KEY_EXPIRE, uint32(expirationSeconds.toInt())))
            }
            write(issuerFingerprintSubpacket(fingerprint))
        }.toByteArray()
        val kemBindingData = keyOnly + keyFrame(kemPubBody)
        val kemBinding = compositeSignaturePacket(
            suite, compositeSecret, SIGTYPE_SUBKEY_BINDING, kemBindingData, kemHashed, random
        )

        // 6. Assemble the transferable secret key.
        return ByteArrayOutputStream().apply {
            write(packet(TAG_SECKEY, secBody))
            write(directSig)
            write(packet(TAG_USERID, uid))
            write(certSig)
            write(packet(TAG_SECSUBKEY, kemSecBody))
            write(kemBinding)
        }.toByteArray()
    }
    private fun compositeSignaturePacket(
        suite: CompositeSignSuite,
        compositeSecret: ByteArray,
        sigType: Int,
        data: ByteArray,
        hashed: ByteArray,
        random: SecureRandom
    ): ByteArray = packet(TAG_SIGNATURE, compositeSigBody(suite, compositeSecret, sigType, data, hashed, random))

    /** A v6 composite signature packet BODY (no packet header), for embedding. */
    private fun compositeSigBody(
        suite: CompositeSignSuite,
        compositeSecret: ByteArray,
        sigType: Int,
        data: ByteArray,
        hashed: ByteArray,
        random: SecureRandom
    ): ByteArray {
        val salt = ByteArray(SALT_SHA256).also { random.nextBytes(it) }
        val digest = CompositeSigHash.v6DocumentDigest(
            hashAlgorithm = HASH_SHA256,
            salt = salt,
            data = data,
            signatureType = sigType,
            publicKeyAlgorithm = suite.algId,
            hashedSubpacketBody = hashed
        )
        val signature = CompositeSigner.sign(suite, compositeSecret, digest, random)
        return v6SigBody(sigType, suite.algId, hashed, digest, salt, signature)
    }

    /** A v6 signature packet body with an empty unhashed area. */
    private fun v6SigBody(
        sigType: Int,
        pubAlgo: Int,
        hashed: ByteArray,
        digest: ByteArray,
        salt: ByteArray,
        signatureMaterial: ByteArray
    ): ByteArray = ByteArrayOutputStream().apply {
        write(6)
        write(sigType)
        write(pubAlgo)
        write(HASH_SHA256)
        write(uint32(hashed.size))
        write(hashed)
        write(uint32(0))
        write(digest[0].toInt() and 0xFF)
        write(digest[1].toInt() and 0xFF)
        write(salt.size)
        write(salt)
        write(signatureMaterial)
    }.toByteArray()

    /** v6 fingerprint: SHA-256 of 0x9B || 4-octet length || public key body. */
    private fun v6Fingerprint(pubBody: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(keyFrame(pubBody))

    private fun keyFrame(pubBody: ByteArray): ByteArray =
        byteArrayOf(0x9B.toByte()) + uint32(pubBody.size) + pubBody

    private fun issuerFingerprintSubpacket(fingerprint: ByteArray): ByteArray =
        subpacket(SUBPKT_ISSUER_FP, byteArrayOf(6) + fingerprint)

    private fun subpacket(type: Int, body: ByteArray): ByteArray {
        val len = body.size + 1
        val header = when {
            len < 192 -> byteArrayOf(len.toByte())
            len < 8384 -> {
                val l = len - 192
                byteArrayOf((0xC0 or (l shr 8)).toByte(), (l and 0xFF).toByte())
            }
            else -> byteArrayOf(0xFF.toByte()) + uint32(len)
        }
        return header + byteArrayOf(type.toByte()) + body
    }

    private fun packet(tag: Int, body: ByteArray): ByteArray {
        val hdr = when {
            body.size < 192 -> byteArrayOf((0xC0 or tag).toByte(), body.size.toByte())
            body.size < 8384 -> {
                val l = body.size - 192
                byteArrayOf((0xC0 or tag).toByte(), (0xC0 or (l shr 8)).toByte(), (l and 0xFF).toByte())
            }
            else -> byteArrayOf((0xC0 or tag).toByte(), 0xFF.toByte()) + uint32(body.size)
        }
        return hdr + body
    }

    private fun uint32(v: Int): ByteArray =
        byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
}
