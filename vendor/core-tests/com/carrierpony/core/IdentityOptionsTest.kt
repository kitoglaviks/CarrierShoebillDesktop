package com.carrierpony.core

import org.junit.Assert.*
import org.junit.Test

class IdentityOptionsTest {
    @Test fun softwareProfiles() {
        val data = "login challenge".toByteArray()
        for (s in Signing.entries) for (enc in s.choices) {
            val label = "$s / $enc"
            val g = IdentityOptions(s,enc,days=7).generate("Test")
            val pub = requireNotNull(CPArmor.dearmor(g.armoredPublicKey))
            assertTrue(label,CPContactKey.inspect(pub) is CPContactKey.Result.Usable)
            assertEquals(label,enc.quantum,ShoebillKeys.quantum(g.armoredPublicKey))
            val sig = CPMessenger.detachedSignature(data,g.secretKey)
            assertTrue(label,CPMessenger.verifyDetached(sig,data,g.armoredPublicKey))
            assertFalse(label,CPMessenger.verifyDetached(sig,data + 0.toByte(),g.armoredPublicKey))
            val cipher = CPMessenger.signAndEncrypt(data,g.secretKey,null,pub)
            val res = CPMessenger.decryptAndVerify(cipher,g.secretKey) { if (it==g.fingerprint) pub else null }
            assertArrayEquals(label,data,res.plaintext)
        }
    }

    @Test fun protectedKeys() {
        for (s in listOf(Signing.ED,Signing.DSA65,Signing.LEGACY)) {
            val key = IdentityOptions(s,passphrase="sample").generate("Protected")
            val data = "sample".toByteArray()
            val pub = requireNotNull(CPArmor.dearmor(key.armoredPublicKey))
            val cipher = CPMessenger.signAndEncrypt(data,key.secretKey,"sample",pub)
            assertArrayEquals(data,CPMessenger.decryptAndVerify(cipher,key.secretKey,"sample") { pub }.plaintext)
            assertTrue(runCatching { CPMessenger.detachedSignature(data,key.secretKey,"wrong") }.isFailure)
        }
    }
}
