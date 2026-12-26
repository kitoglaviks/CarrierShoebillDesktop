package com.carrierpony.app

import com.carrierpony.app.attachments.ChunkTransfer
import com.carrierpony.app.crypto.*
import com.carrierpony.app.messaging.*
import com.carrierpony.app.envelope.Manifest
import com.carrierpony.app.envelope.Threading
import com.carrierpony.core.IdentityOptions
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import javax.crypto.Cipher

class ShoebillTest {
    @Test fun replacementRemovalAndReplay() {
        val peer = requireNotNull(Fingerprint.from("B".repeat(40)))
        val message = ChatMessage("id","thread",peer,MessageDirection.OUTGOING,"text",emptyList(),10,50,true)
        val first = message.withReaction("A",Reaction("👍",1,"a"))
        val second = first.withReaction("A",Reaction("🔥",2,"b")).withReaction("B",Reaction("👍",1,"c"))
        assertEquals(2,second.reactions.size)
        assertEquals("🔥",second.reactions["A"]?.emoji)
        val removed = second.withReaction("A",Reaction("",3,"d"))
        assertSame(removed,removed.withReaction("A",Reaction("🔥",2,"b")))
        assertSame(removed,removed.withReaction("A",Reaction("other",4,"e")))
        val json = JSONObject().put("reactions",Reaction.write(removed.reactions))
        assertEquals(removed.reactions, Reaction.read(JSONObject(json.toString())))
    }

    @Test fun privateReplyAndReaction() {
        val a = IdentityOptions().generate("A")
        val b = IdentityOptions().generate("B")
        val alice = PublicKey(requireNotNull(Fingerprint.from(a.fingerprint)),a.armoredPublicKey)
        val bob = PublicKey(requireNotNull(Fingerprint.from(b.fingerprint)),b.armoredPublicKey)
        val send = EnvelopeFactory(PonyCryptoEngine(alice.fingerprint,a.secretKey,alice.armored) { bob })
        val read = EnvelopeFactory(PonyCryptoEngine(bob.fingerprint,b.secretKey,bob.armored) { alice })
        val thread = Threading.pairwise(a.fingerprint,b.fingerprint)
        val target = "PRIVATE-MESSAGE-ID"
        val first = OutgoingMessage(thread,"text",expiresAt=200,replyTo=target)
        val second = OutgoingMessage(thread,expiresAt=200,reactionTo=target,emoji="👍",revision=100)
        for (msg in listOf(first,second)) {
            val cipher = send.build(msg,bob)
            assertFalse(String(cipher,Charsets.UTF_8).contains(target))
            val opened = read.open(cipher)
            assertEquals(alice.fingerprint,opened.sender)
            assertEquals(msg.replyTo,opened.manifest.replyTo)
            assertEquals(msg.reactionTo,opened.manifest.reactionTo)
            assertEquals(msg.emoji,opened.manifest.emoji)
        }
    }

    @Test fun authenticatedFileBlocks() {
        val key = ByteArray(32) { it.toByte() }
        val bytes = "private".toByteArray()
        val block = ChunkTransfer.crypt(Cipher.ENCRYPT_MODE,key,"id",511,ChunkTransfer.MAX,bytes)
        fun open(i: Int = 511, id: String = "id", size: Long = ChunkTransfer.MAX) =
            ChunkTransfer.crypt(Cipher.DECRYPT_MODE,key,id,i,size,block)
        assertArrayEquals(bytes,open())
        assertTrue(runCatching { open(510) }.isFailure)
        assertTrue(runCatching { open(id="other") }.isFailure)
        assertTrue(runCatching { open(size=100) }.isFailure)
        block[0] = block[0].inc()
        assertTrue(runCatching { open() }.isFailure)
        val part = Manifest.Part("blob",size=ChunkTransfer.MAX)
        val msg = Manifest(1,"message","a","b",sentAt=1,expiresAt=2,parts=listOf(part))
        assertTrue(msg.validSizes())
        assertFalse(msg.copy(parts=listOf(part,part)).validSizes())
    }
}
