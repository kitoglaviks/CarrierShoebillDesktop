package com.carrierpony.core

import com.pgpony.android.crypto.EcdsaKeygen
import com.pgpony.android.crypto.KeyAlgorithm
import com.pgpony.android.crypto.S2kPolicy
import com.pgpony.android.crypto.pqc.*
import org.bouncycastle.bcpg.*
import org.bouncycastle.crypto.generators.*
import org.bouncycastle.crypto.params.*
import org.bouncycastle.openpgp.*
import org.bouncycastle.openpgp.api.*
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation
import org.bouncycastle.openpgp.operator.bc.*
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.SecureRandom
import java.util.Date

enum class Signing(val title: String, val curve: KeyAlgorithm? = null, val bits: Int = 0) {
    ED("Ed25519 v6"), ED448("Ed448 v6"), DSA65("ML-DSA-65 + Ed25519"), DSA87("ML-DSA-87 + Ed448"),
    LEGACY("Ed25519 v4"), RSA2048("RSA 2048", bits=2048), RSA3072("RSA 3072", bits=3072),
    RSA4096("RSA 4096", bits=4096),
    N256("NIST P-256", KeyAlgorithm.ECDSA_NIST_P256), N384("NIST P-384", KeyAlgorithm.ECDSA_NIST_P384),
    N521("NIST P-521", KeyAlgorithm.ECDSA_NIST_P521), BP256("brainpoolP256r1", KeyAlgorithm.ECDSA_BRAINPOOL_P256),
    BP384("brainpoolP384r1", KeyAlgorithm.ECDSA_BRAINPOOL_P384), BP512("brainpoolP512r1", KeyAlgorithm.ECDSA_BRAINPOOL_P512),
    K256("secp256k1", KeyAlgorithm.ECDSA_SECP256K1);

    val choices: List<Encryption> get() = when (this) {
        ED -> listOf(Encryption.PQ, Encryption.MAX, Encryption.X25519, Encryption.X448)
        ED448 -> listOf(Encryption.X448, Encryption.X25519)
        DSA65 -> listOf(Encryption.PQ)
        DSA87 -> listOf(Encryption.MAX)
        LEGACY -> listOf(Encryption.CV, Encryption.INTEROP, Encryption.L768, Encryption.L1024, Encryption.LBP)
        else -> listOf(Encryption.MATCH, Encryption.CV)
    }
}

enum class Encryption(val title: String, val suite: CompositeSuite? = null) {
    PQ("ML-KEM-768 + X25519", CompositeSuite.IETF_768),
    MAX("ML-KEM-1024 + X448", CompositeSuite.IETF_1024),
    X25519("X25519"), X448("X448"), CV("Cv25519"), INTEROP("ML-KEM-768 + X25519 v4"),
    L768("LibrePGP · ML-KEM-768 + X25519", CompositeSuite.LIBREPGP_768),
    L1024("LibrePGP · ML-KEM-1024 + X448", CompositeSuite.LIBREPGP_1024),
    LBP("LibrePGP · ML-KEM-768 + brainpoolP256", CompositeSuite.LIBREPGP_768_BP256),
    MATCH("RSA / ECDH");
    val quantum get() = suite != null || this == INTEROP
}

class IdentityOptions(
    val signing: Signing = Signing.ED,
    val encryption: Encryption = signing.choices.first(),
    val days: Int = 0,
    val passphrase: String = ""
) {
    init { require(days in 0..49710 && encryption in signing.choices) }
    private val expiry get() = (days * 86400L).takeIf { it > 0 }
    private val pass get() = passphrase.takeIf { it.isNotEmpty() }

    fun generate(name: String, email: String = "user@carriershoebill.invalid"): CPGeneratedIdentity {
        val user = "$name <$email>"
        val created = Date()
        if (signing == Signing.DSA65 || signing == Signing.DSA87) {
            val suite = if (signing == Signing.DSA65) CompositeSignSuite.MLDSA65_ED25519 else CompositeSignSuite.MLDSA87_ED448
            val plain = CompositePrimaryKeyGen.assemble(user, suite, creationTime=created, expirationSeconds=expiry)
            val pub = CompositeKeyFacade.publicRingOf(plain)
            val secret = pass?.let { try { CompositeKeyFacade.reprotect(plain, null, it.toCharArray()) } finally { plain.fill(0) } } ?: plain
            return finish(secret, pub, CompositeKeyFacade.parse(pub).fingerprintHex)
        }
        var ring = if (signing == Signing.ED || signing == Signing.ED448) v6(user, created) else v4(user, created)
        if (encryption == Encryption.INTEROP) {
            val raw = CompositeKeyGen.addV4Algo35SubkeyRings(ring, pass, creationTime=created, expirationSeconds=expiry)
            return finish(raw.secretRaw, raw.publicRaw, raw.primaryFingerprintHex)
        }
        encryption.suite?.let {
            ring = CompositeKeyGen.addCompositeSubkey(ring, it, pass, creationTime=created, expirationSeconds=expiry)
        }
        return finish(ring.encoded, CompositeKeyGen.publicRingOf(ring).encoded, CPKeyInfo.bytesToHex(ring.publicKey.fingerprint))
    }

    private fun finish(sec: ByteArray, pub: ByteArray, fp: String): CPGeneratedIdentity {
        val out = ByteArrayOutputStream()
        ArmoredOutputStream(out).clean().use { it.write(pub) }
        val armored = String(out.toByteArray(), Charsets.US_ASCII)
        check(CPKeyInfo.primaryFingerprint(armored) == fp.uppercase())
        return CPGeneratedIdentity(fp.uppercase(), sec, armored)
    }

    private fun v6(user: String, date: Date): PGPSecretKeyRing {
        fun flags(mask: Int) = SignatureParameters.Callback.Util.modifyHashedSubpackets(
            SignatureSubpacketsFunction { packets ->
                packets.removePacketsOfType(SignatureSubpacketTags.KEY_EXPIRE_TIME)
                expiry?.let { packets.setKeyExpirationTime(false, it) }
                packets.removePacketsOfType(SignatureSubpacketTags.KEY_FLAGS)
                packets.setKeyFlags(true, mask)
                packets
            })
        val primary = flags(PGPKeyFlags.CAN_SIGN or PGPKeyFlags.CAN_CERTIFY)
        val generator = OpenPGPKeyGenerator(BcOpenPGPImplementation(), 6, false, date)
            .withPrimaryKey(KeyPairGeneratorCallback { gen ->
                if (signing == Signing.ED448) gen.generateEd448KeyPair() else gen.generateEd25519KeyPair()
            }, primary)
        if (encryption.suite == null) {
            generator.addEncryptionSubkey(KeyPairGeneratorCallback { gen ->
                if (encryption == Encryption.X448) gen.generateX448KeyPair() else gen.generateX25519KeyPair()
            }, flags(PGPKeyFlags.CAN_ENCRYPT_COMMS or PGPKeyFlags.CAN_ENCRYPT_STORAGE))
        }
        var ring = generator.addUserId(user, primary).build().getPGPSecretKeyRing()
        val chars = pass?.toCharArray() ?: return ring
        try {
            for (key in ring.secretKeys.asSequence().toList()) {
                val seal = BcAEADSecretKeyEncryptorBuilder(AEADAlgorithmTags.OCB, SymmetricKeyAlgorithmTags.AES_256,
                    S2K.Argon2Params.memoryConstrainedParameters()).setSecureRandom(SecureRandom())
                    .build(chars, key.publicKey.publicKeyPacket)
                ring = PGPSecretKeyRing.insertSecretKey(ring, PGPSecretKey.copyWithNewPassword(key, null, seal))
            }
        } finally { chars.fill('\u0000') }
        return ring
    }

    private fun v4(user: String, date: Date): PGPSecretKeyRing {
        val r = SecureRandom()
        val curve = signing.curve?.let { requireNotNull(EcdsaKeygen.curveFor(it)) }
        fun rsa() = BcPGPKeyPair(4, PublicKeyAlgorithmTags.RSA_GENERAL, RSAKeyPairGenerator().apply {
            init(RSAKeyGenerationParameters(BigInteger.valueOf(65537L), r, signing.bits, 128))
        }.generateKeyPair(), date)
        val master = when {
            curve != null -> BcPGPKeyPair(4, PublicKeyAlgorithmTags.ECDSA, EcdsaKeygen.generateKeyPair(curve,r), date)
            signing.bits > 0 -> rsa()
            else -> BcPGPKeyPair(4, PublicKeyAlgorithmTags.EDDSA_LEGACY,
                Ed25519KeyPairGenerator().apply { init(Ed25519KeyGenerationParameters(r)) }.generateKeyPair(), date)
        }
        fun flags(mask: Int) = PGPSignatureSubpacketGenerator().apply {
            setIssuerFingerprint(false, master.publicKey)
            setKeyFlags(false, mask)
            expiry?.let { setKeyExpirationTime(false, it) }
        }
        val self = flags(PGPKeyFlags.CAN_SIGN or PGPKeyFlags.CAN_CERTIFY)
        self.setPreferredSymmetricAlgorithms(false, intArrayOf(9,8,7))
        self.setPreferredHashAlgorithms(false, intArrayOf(10,9,8))
        val gen = PGPKeyRingGenerator(PGPSignature.POSITIVE_CERTIFICATION, master, user,
            BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA1), self.generate(), null,
            BcPGPContentSignerBuilder(master.publicKey.algorithm, curve?.hashAlgorithm ?: HashAlgorithmTags.SHA256),
            pass?.let { S2kPolicy.v4EncryptorBuilder().build(it.toCharArray()) })
        if (!encryption.quantum) {
            val enc = when {
                encryption == Encryption.CV -> BcPGPKeyPair(4, PublicKeyAlgorithmTags.ECDH,
                    X25519KeyPairGenerator().apply { init(X25519KeyGenerationParameters(r)) }.generateKeyPair(), date)
                curve != null -> BcPGPKeyPair(4, PublicKeyAlgorithmTags.ECDH, EcdsaKeygen.kdfParameters(curve),
                    EcdsaKeygen.generateKeyPair(curve,r), date)
                else -> rsa()
            }
            gen.addSubKey(enc, flags(PGPKeyFlags.CAN_ENCRYPT_COMMS or PGPKeyFlags.CAN_ENCRYPT_STORAGE).generate(), null)
        }
        return gen.generateSecretKeyRing()
    }
}
