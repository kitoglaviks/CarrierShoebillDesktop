package com.pgpony.android.crypto
sealed class PGPCryptoError(message: String) : Exception(message) {
    class KeyGenerationFailed(msg: String) : PGPCryptoError("Key generation failed: $msg")
    class EncryptionFailed(msg: String) : PGPCryptoError("Encryption failed: $msg")
    class DecryptionFailed(msg: String) : PGPCryptoError("Decryption failed: $msg")
    /** item 23 (#55): a truncated or corrupted message (e.g. an incomplete paste). */
    class MessageIncomplete : PGPCryptoError("The message looks incomplete. Make sure you copied the whole block, from BEGIN to END.")
    class SigningFailed(msg: String) : PGPCryptoError("Signing failed: $msg")
    class VerificationFailed(msg: String) : PGPCryptoError("Verification failed: $msg")
    class KeyNotFound : PGPCryptoError("Key not found in keyring")
    class InvalidKeyData : PGPCryptoError("Invalid key data")
    class ImportFailed(msg: String) : PGPCryptoError("Key import failed: $msg")
    class ExportFailed(msg: String) : PGPCryptoError("Key export failed: $msg")
    // Finding A/B (11A/11B): a message bounded out by a resource ceiling
    // (Argon2 memory, decompression size/depth) surfaces as this typed error
    // rather than a crash or an OOM kill.
    class ResourceLimitExceeded(msg: String) : PGPCryptoError("Message exceeds a safety limit: $msg")
    class PassphraseRequired : PGPCryptoError("Passphrase is required for this key")
    class InvalidPassphrase : PGPCryptoError("Incorrect passphrase")
    // Raised when a decrypted message's integrity protection is absent or fails
    // (SEIPDv1 MDC mismatch, SEIPDv2 AEAD tag mismatch, or a legacy unprotected
    // packet). Kept distinct from DecryptionFailed so the symmetric-path
    // wrong-passphrase remapping never masks a genuine tamper/no-MDC result.
    class IntegrityCheckFailed(msg: String) : PGPCryptoError(msg)

    /**
     * 4.1.0 - nothing on the ring opened the message's session-key packets.
     *
     * Split out of [DecryptionFailed] because the UI has something useful to
     * do with it. [hiddenRecipient] is true when the message carried a
     * wildcard PKESK (`gpg -R`): the recipient is undisclosed, so the keys
     * were TRIALLED rather than looked up, and a card-backed key - which has
     * no local private material to trial with - is the only candidate left to
     * offer the user. Sibling of DecryptionFailed rather than a subclass, so
     * the symmetric wrong-passphrase remapping in [decrypt] leaves it alone;
     * any existing `catch (e: Exception)` behaves exactly as before.
     */
    class NoMatchingKey(val hiddenRecipient: Boolean = false) : PGPCryptoError(
        if (hiddenRecipient)
            "Decryption failed: this message hides its recipient, and none of your keys opened it"
        else
            "Decryption failed: No matching decryption key found"
    )
}
internal fun enforceArgon2Policy(s2k: org.bouncycastle.bcpg.S2K?) {
    if (s2k == null) return
    if (s2k.type != org.bouncycastle.bcpg.S2K.ARGON_2) return
    val m = s2k.memorySizeExponent
    val passes = s2k.passes
    val parallelism = s2k.parallelism
    if (m > SecurityLimits.ARGON2_MAX_MEM_EXP)
        throw PGPCryptoError.ResourceLimitExceeded("Argon2 memory 2^$m KiB exceeds policy")
    if (passes > SecurityLimits.ARGON2_MAX_PASSES)
        throw PGPCryptoError.ResourceLimitExceeded("Argon2 passes $passes exceeds policy")
    if (parallelism > SecurityLimits.ARGON2_MAX_PARALLELISM)
        throw PGPCryptoError.ResourceLimitExceeded("Argon2 parallelism $parallelism exceeds policy")
    // Device-relative guard: a value under the hard ceiling can still OOM a
    // small-heap phone. Never reject at or below our own encrypt parameters
    // (ARGON2_SELF_MEM_EXP), so no legitimate message is turned away.
    val requestedKiB = 1L shl m
    val budgetKiB = (Runtime.getRuntime().maxMemory() / 1024.0 * SecurityLimits.kdfHeapFraction).toLong()
    if (m > SecurityLimits.ARGON2_SELF_MEM_EXP && requestedKiB > budgetKiB)
        throw PGPCryptoError.ResourceLimitExceeded("Argon2 memory 2^$m KiB will not fit this device")
}
