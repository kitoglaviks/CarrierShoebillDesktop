package com.carrierpony.desktop

import androidx.compose.foundation.*
import kotlinx.coroutines.launch
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.carrierpony.app.messaging.*
import com.carrierpony.app.AppConfig
import com.carrierpony.core.*

internal class KeyForm {
    var signing by mutableStateOf(Signing.ED)
    var encryption by mutableStateOf(Encryption.PQ)
    var days by mutableStateOf("")
    var pass by mutableStateOf("")
    var again by mutableStateOf("")
    val valid get() = (days.isEmpty() || (days.toIntOrNull() ?: -1) in 0..49710) && pass == again
    fun options() = IdentityOptions(signing,encryption,days.toIntOrNull() ?: 0,pass)
    fun select(value: Signing) {
        signing = value
        encryption = value.choices.first()
    }
}

@Composable
private fun Choice(label: String, value: String, options: List<String>, choose: (Int) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    Box {
        OutlinedButton(onClick = { expanded = true }, modifier = Modifier.fillMaxWidth()) {
            Text(label, style = MaterialTheme.typography.labelMedium)
            Spacer(Modifier.weight(1f))
            Text("$value  ▾")
        }
        DropdownMenu(expanded, { expanded = false }, modifier = Modifier.heightIn(max = 320.dp)) {
            options.forEachIndexed { index, text ->
                DropdownMenuItem(text = { Text(text) }, onClick = { choose(index); expanded = false })
            }
        }
    }
}

@Composable
internal fun KeyFields(f: KeyForm) {
    var advanced by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        if (advanced) {
            Choice(tr("cs_sign"),f.signing.title,Signing.entries.map { it.title }) { f.select(Signing.entries[it]) }
            val enc = f.signing.choices
            fun title(e: Encryption) = if (e == Encryption.MATCH) f.signing.title else e.title
            Choice(tr("cs_enc"),title(f.encryption),enc.map(::title)) { f.encryption = enc[it] }
        } else {
            val profiles = listOf("Post-Quantum", "Post-Quantum Full", "Post-Quantum Max", "Modern", "Classic")
            val ix = when (f.signing) {
                Signing.DSA65 -> 1
                Signing.DSA87 -> 2
                Signing.LEGACY -> 4
                else -> if (f.encryption == Encryption.X25519) 3 else 0
            }
            Choice(tr("cs_profile"),profiles[ix],profiles) {
                f.select(listOf(Signing.ED, Signing.DSA65, Signing.DSA87, Signing.ED, Signing.LEGACY)[it])
                if (it == 3) f.encryption = Encryption.X25519
            }
            Text(f.signing.title + "  ·  " + f.encryption.title, style=MaterialTheme.typography.bodySmall)
        }
        TextButton(onClick={ if (advanced) f.select(Signing.ED); advanced = !advanced }) {
            Text(if (advanced) tr("cs_simple") else tr("cs_advanced"))
        }
        if (!f.encryption.quantum) Text(tr("cs_classic"), style=MaterialTheme.typography.bodySmall)
        OutlinedTextField(f.days, { f.days = it.filter(Char::isDigit).take(5) },
            label={ Text(tr("cs_days")) }, singleLine=true, modifier=Modifier.fillMaxWidth(),
            isError=(f.days.toIntOrNull() ?: 0)>49710)
        SecretInput(f.pass,{ f.pass=it },tr("cs_pass"))
        if (f.pass.isNotEmpty() || f.again.isNotEmpty()) {
            SecretInput(f.again,{ f.again=it },tr("cs_repeat"))
            if (f.again.isNotEmpty() && f.pass != f.again) Text(tr("cs_mismatch"), color=MaterialTheme.colorScheme.error)
        }
    }
}

@Composable
internal fun SecretInput(value: String, change: (String)->Unit, label: String) {
    OutlinedTextField(value, change, singleLine=true, label={ Text(label) },
        visualTransformation=PasswordVisualTransformation(), modifier=Modifier.fillMaxWidth())
}

@Composable
internal fun RelaySetup(accept: (String,String)->Unit) {
    var url by remember { mutableStateOf("") }
    var invite by remember { mutableStateOf("") }
    Surface(modifier=Modifier.fillMaxSize()) {
        Box(Modifier.fillMaxSize().padding(24.dp),contentAlignment=Alignment.Center) {
            Column(Modifier.widthIn(max=450.dp).verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(12.dp)) {
                Text("CarrierShoebill",style=MaterialTheme.typography.headlineMedium)
                Text(tr("cs_relay"))
                OutlinedTextField(url,{url=it},label={Text("HTTPS")},placeholder={Text("https://relay.example.org")},
                    modifier=Modifier.fillMaxWidth(),singleLine=true)
                SecretInput(invite,{invite=it},tr("cs_invite"))
                Button(onClick={accept(url.trim(),invite.trim())},enabled=AppConfig.isValidRelayURL(url),
                    modifier=Modifier.fillMaxWidth()) { Text(tr("common_continue")) }
            }
        }
    }
}

@Composable
internal fun ClassicalWarning(keys: List<String>) {
    val warning by produceState(false,keys) {
        value = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            keys.any { !ShoebillKeys.quantum(it) }
        }
    }
    if (warning) {
        Text(tr("cs_warn"), style=MaterialTheme.typography.bodySmall,
            modifier=Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceVariant).padding(10.dp))
    }
}

internal class Interactions(
    val store: ChatStore, val target: ChatMessage?, val highlighted: Boolean, val reply: (() -> Unit)?,
    val jump: (ChatMessage)->Unit, val react: (String)->Unit
)

@Composable
internal fun ReplyStrip(message: ChatMessage?, onClick: ()->Unit, dismiss: Boolean = false) {
    if (message == null || message.expiresAt <= System.currentTimeMillis()/1000) return
    Surface(color=MaterialTheme.colorScheme.surfaceVariant,shape=RoundedCornerShape(10.dp),
        modifier=Modifier.padding(vertical=3.dp).clickable(onClick=onClick)) {
        Row(Modifier.widthIn(max=330.dp).padding(horizontal=10.dp,vertical=6.dp),verticalAlignment=Alignment.CenterVertically) {
            Text("↩  ",style=MaterialTheme.typography.titleMedium)
            Text(message.snippet(), maxLines=2, overflow=TextOverflow.Ellipsis, modifier=Modifier.weight(1f,false),
                style=MaterialTheme.typography.bodyMedium)
            if (dismiss) TextButton(onClick=onClick) { Text("✕") }
        }
    }
}

@Composable
internal fun ReactionBar(message: ChatMessage, actions: Interactions) {
    val selected = message.reactions.filterValues { it.emoji.isNotEmpty() }
    if (selected.isEmpty()) return
    var names by remember { mutableStateOf<String?>(null) }
    Row(Modifier.widthIn(max=320.dp).horizontalScroll(rememberScrollState()),horizontalArrangement=Arrangement.spacedBy(5.dp)) {
        selected.entries.groupBy { it.value.emoji }.forEach { (emoji,actors) ->
            Box {
                Surface(shape=RoundedCornerShape(14.dp),color=MaterialTheme.colorScheme.surfaceVariant,
                    modifier=Modifier.padding(vertical=3.dp).clickable { names = emoji }) {
                    Text("$emoji ${actors.size}",modifier=Modifier.padding(horizontal=9.dp,vertical=4.dp))
                }
                DropdownMenu(names==emoji,{ names=null }) {
                    DropdownMenuItem(text={ Text(if (actors.any { it.key==actions.store.identityFingerprint.hex }) tr("cs_remove") else tr("cs_react")) },
                        onClick={ names=null; actions.react(emoji) })
                    actors.forEach { (actor,_) ->
                        Text(actions.store.reactionLabel(actor),Modifier.padding(12.dp))
                    }
                }
            }
        }
    }
}

@Composable
internal fun Emojis(actions: Interactions, close: () -> Unit) {
    Column(Modifier.padding(6.dp)) {
        Reaction.choices.chunked(6).forEach { row ->
            Row {
                row.forEach { emoji ->
                    Box(Modifier.size(42.dp).clickable { close(); actions.react(emoji) },contentAlignment=Alignment.Center) {
                        Text(emoji,style=MaterialTheme.typography.titleMedium)
                    }
                }
            }
        }
    }
}

@Composable
internal fun Modifier.interaction(actions: Interactions): Modifier {
    val threshold = with(LocalDensity.current) { 64.dp.toPx() }
    val highlighted = if (actions.highlighted) background(MaterialTheme.colorScheme.primary.copy(alpha=0.25f)) else this
    if (actions.reply == null) return highlighted
    val current by rememberUpdatedState(actions.reply)
    return highlighted.pointerInput(threshold) {
        var offset = 0f
        detectHorizontalDragGestures(onDragStart={ offset = 0f },
            onDragEnd={ if (kotlin.math.abs(offset) >= threshold) current?.invoke() }) { _,dx -> offset+=dx }
    }
}

internal class ThreadActions {
    var replyId by mutableStateOf<String?>(null)
    var highlight by mutableStateOf<String?>(null)
    fun takeReply() = replyId.also { replyId = null }
}

@Composable
internal fun threadActions(key: String, messages: List<ChatMessage>, store: ChatStore,
    state: ThreadActions, list: androidx.compose.foundation.lazy.LazyListState,
    position: (ChatMessage)->Int): (ChatMessage, Boolean)->Interactions {
    val index = remember(key, messages) { messages.associateBy { it.id } }
    val scope = rememberCoroutineScope()
    LaunchedEffect(state.highlight) {
        if (state.highlight != null) { kotlinx.coroutines.delay(1400); state.highlight = null }
    }
    return { msg, allow ->
        Interactions(store, msg.replyTo?.let(index::get), state.highlight == msg.id,
            if (allow) ({ state.replyId = msg.id }) else null,
            { target -> scope.launch {
                val pos = position(target)
                if (pos >= 0) { list.animateScrollToItem(pos); state.highlight = target.id }
            } },
            { emoji -> scope.launch { store.react(msg,emoji) } })
    }
}
