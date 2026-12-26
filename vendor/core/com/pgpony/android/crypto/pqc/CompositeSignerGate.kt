// CarrierShoebill: selected JVM routines from PGPony Android (Apache-2.0).
package com.pgpony.android.crypto.pqc
import com.pgpony.android.crypto.CertificateBindings
import com.pgpony.android.crypto.SignaturePolicy
import com.pgpony.android.crypto.SignerStatus
import java.util.Date
object CompositeSignerGate {
    fun policyStatus(sigBody: ByteArray, nowMs: Long = System.currentTimeMillis()): SignerStatus? {
        val s = CertificateBindings.sigOrNull(sigBody) ?: return SignerStatus.INVALID
        if (s.version != 6) return SignerStatus.INVALID
        if (s.type != CompositeSigPacket.TYPE_BINARY && s.type != CompositeSigPacket.TYPE_TEXT) return SignerStatus.INVALID
        if (CompositeSignSuite.forAlgId(s.pkAlg) == null) return SignerStatus.INVALID
        val created = s.createdMs ?: return SignerStatus.WEAK_SIGNATURE
        if (s.hasCriticalUnknown) return SignerStatus.WEAK_SIGNATURE
        if (SignaturePolicy.isFromTheFuture(Date(created), Date(nowMs))) return SignerStatus.WEAK_SIGNATURE
        if (SignaturePolicy.isExpiredAt(created, s.sigExpirySeconds ?: 0L, nowMs)) return SignerStatus.EXPIRED_SIGNATURE
        if (!SignaturePolicy.isAcceptableDataDigest(s.hashAlg, created)) return SignerStatus.WEAK_SIGNATURE
        return null
    }

}
