package com.carrierpony.app.messaging

import org.json.JSONObject

/** The actor always comes from the authenticated signature, never from the wire fields. */
data class Reaction(val emoji: String, val revision: Long, val event: String) {
    companion object {
        val choices = "👍 👎 ❤️ 🔥 🥰 👏 😁 🤔 🤯 😱 🤬 😢 🎉 🤩 🤮 💩 🙏 👌 🕊️ 🤡 🥱 🥴 😍 🐳 ❤️‍🔥 🌚 🤣 ⚡ 💯 🖕 😈 😴 😭 🤓 👀 🤝".split(' ')
        fun read(parent: JSONObject): Map<String,Reaction> {
            val obj = parent.optJSONObject("reactions") ?: return emptyMap()
            return obj.keys().asSequence().associateWith { actor ->
                val row = obj.getJSONObject(actor)
                Reaction(row.getString("emoji"), row.getLong("revision"), row.getString("event"))
            }
        }
        fun write(values: Map<String,Reaction>) = JSONObject().apply {
            for ((actor, state) in values) put(actor, JSONObject().put("emoji",state.emoji)
                .put("revision",state.revision).put("event",state.event))
        }
    }
}

fun ChatMessage.withReaction(actor: String, next: Reaction): ChatMessage {
    if (next.revision <= 0 || (next.emoji.isNotEmpty() && next.emoji !in Reaction.choices)) return this
    val current = reactions[actor]
    if (current != null && (current.revision > next.revision ||
            (current.revision == next.revision && current.event >= next.event))) return this
    // Empty emoji is a tombstone so late or duplicate deliveries cannot undo a removal.
    return copy(reactions = reactions + (actor to next))
}

fun ChatMessage.snippet() = (text?.takeIf { it.isNotBlank() } ?: attachments.firstOrNull()?.filename.orEmpty())
    .replace('\n', ' ').take(120)
