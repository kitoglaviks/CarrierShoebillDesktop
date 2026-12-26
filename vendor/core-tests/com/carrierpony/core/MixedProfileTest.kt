package com.carrierpony.core

import org.junit.Assert.*
import org.junit.Test

class MixedProfileTest {
    @Test fun classicalAndQuantumConversation() {
        val people = listOf(Signing.LEGACY,Signing.ED,Signing.DSA65,Signing.DSA87).map {
            IdentityOptions(it).generate(it.name)
        }
        for (writer in people) for (reader in people) {
            if (writer === reader) continue
            val data = "Reply from ${writer.fingerprint} to ${reader.fingerprint}".toByteArray()
            val pub = requireNotNull(CPArmor.dearmor(reader.armoredPublicKey))
            val cipher = CPMessenger.signAndEncrypt(data,writer.secretKey,null,pub)
            val actual = CPMessenger.decryptAndVerify(cipher,reader.secretKey) {
                if (it == writer.fingerprint) CPArmor.dearmor(writer.armoredPublicKey) else null
            }
            assertEquals(writer.fingerprint,actual.senderFingerprint)
            assertArrayEquals(data,actual.plaintext)
        }
    }

    @Test fun protectedCompositeImport() {
        for (s in listOf(Signing.ED,Signing.DSA65,Signing.DSA87)) {
            val identity = IdentityOptions(s,passphrase="sample").generate("Protected")
            val pub = CPKeyImport.transferablePublicFromSecret(identity.secretKey)
            assertEquals(identity.fingerprint,CPKeyInfo.primaryFingerprint(pub))
            assertTrue(CPKeyImport.needsPassphrase(identity.secretKey))
            assertEquals(identity.fingerprint,CPKeyInfo.primaryFingerprint(identity.secretKey))
            CPKeyImport.validate(identity.secretKey,"sample")
        }
    }
}
