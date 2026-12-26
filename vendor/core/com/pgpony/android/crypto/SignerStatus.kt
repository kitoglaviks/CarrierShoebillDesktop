// CarrierShoebill: selected JVM routines from PGPony Android (Apache-2.0).
// SignerStatus.kt
// PGPony Android — 4.5.0 (item 11 / Finding C): signer trust evaluation.
//
// A cryptographically valid signature is not the same as a trustworthy one.
// RevocationService and KeyExpirationService can PRODUCE revocations and
// expiries but nothing CONSULTS them at verify time, so a signature from a
// revoked, expired, or non-signing key still shows a green "Verified".
//
// SignerEvaluator closes that gap: after the crypto check passes, it grades
// the signer key and returns a SignerStatus. Only VERIFIED means "valid AND
// the key is good"; every other non-INVALID value is a valid signature whose
// key should not be trusted. The guiding constraint (hardening plan) is that
// no legitimate message may start being rejected, so a key with no key-flags
// subpacket at all is treated as sign-capable, and a key that expired only
// AFTER it signed stays VERIFIED (its signature was valid when made).
//
// 4.6.0 (item 17.1): the grade now runs on the certificate's verified view
// (CertificateBindings). A subkey only speaks for a primary when a verified
// 0x18 binding from that primary exists and, because it signs, a verified
// 0x19 back-signature from the subkey; revocations and expiry are read only
// from signatures that verified. When the same signing key appears on more
// than one ring, the ring it is validly bound to is the one graded (and the
// one whose identity is shown), so a key grafted onto another certificate
// cannot borrow that certificate's name. The data signature itself must pass
// SignaturePolicy (document type, digest, creation time).
//
// 3.0.0 (checkpoint 5d-1): the grade is taken at the signature's time from
// every verified self-signature (CertificateBindings.Report.signerValidityAt),
// not only from the newest one: a signature older than its key is
// PREDATES_KEY, one made while no self-signature made the certificate valid is
// NOT_VALID_AT_TIME, and a soft revocation (superseded, retired) no longer
// reaches back to signatures made before it. Hard revocations still do.
//
// The signer is graded by the exact key the signature verified under, matched
// by fingerprint, so another certificate holding a key with the same 64-bit
// key ID can never lend its grade or its identity. A data signature whose own
// expiration time has passed is EXPIRED_SIGNATURE. A certificate whose primary
// algorithm has no verifier here vouches for no subkey (only its primary).

package com.pgpony.android.crypto

import org.bouncycastle.openpgp.PGPKeyFlags
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSignature
import java.util.Date

enum class SignerStatus {
    /** No signature present. */
    NONE,
    /** Cryptographically valid AND the signer key is unrevoked, unexpired, sign-flagged. */
    VERIFIED,
    /** Valid signature, but the signer key (or its primary) is revoked. */
    REVOKED_KEY,
    /** Valid signature, but the signer key was already expired when it signed. */
    EXPIRED_KEY,
    /** Valid signature from a key whose key flags exclude signing. */
    NOT_SIGNING_KEY,
    /** Signer key is not in the supplied keyrings. */
    UNKNOWN_SIGNER,
    /** The cryptographic check failed. */
    INVALID,
    /** 4.6.0: the signing subkey is not validly bound to any certificate that
     *  carries it (no verified 0x18 binding, or no verified 0x19 back-signature). */
    UNBOUND_SIGNER,
    /** 4.6.0: the signature uses a digest, version or creation time that the
     *  verify policy no longer accepts (see SignaturePolicy). */
    WEAK_SIGNATURE,
    /** 3.0.0: the signature claims to be older than the key that made it. */
    PREDATES_KEY,
    /** 3.0.0: a valid signature from a weak key (RSA under 2048 bits, DSA),
     *  reported only when KeyPolicy.strict is set; otherwise such a signature
     *  is VERIFIED and the caller shows the weak-key warning. */
    WEAK_KEY,
    /** 3.0.0: no self-signature made the signer's certificate valid at the
     *  time of the signature (a binding that had expired, say). */
    NOT_VALID_AT_TIME,
    /** The data signature's own expiration time (subpacket 3) has passed. */
    EXPIRED_SIGNATURE
}
