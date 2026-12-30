package com.exact.calculator.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Message
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.exact.calculator.core.DecryptedMessageResult
import com.exact.calculator.core.EncodingFormat
import com.exact.calculator.core.SyncedContact
import com.exact.calculator.core.TextCodec
import com.exact.calculator.core.VaultRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultScreen(
    repository: VaultRepository,
    isFirstSetupUnlock: Boolean,
    onLockNow: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }

    var activeNavTab by remember { mutableIntStateOf(0) }
    var contacts by remember { mutableStateOf(repository.getContacts()) }
    var selectedContactId by remember { mutableStateOf(contacts.firstOrNull()?.id) }
    var showSyncSheet by remember { mutableStateOf(false) }
    var showWelcomeBanner by remember { mutableStateOf(isFirstSetupUnlock || repository.shouldShowFirstRunWelcome()) }

    // Messaging state
    var isEncryptMode by remember { mutableStateOf(true) }
    var selectedFormat by remember { mutableStateOf(repository.getDefaultFormat()) }
    var plainInput by remember { mutableStateOf("") }
    var encryptedOutput by remember { mutableStateOf("") }
    var cachedWireBytes by remember { mutableStateOf<ByteArray?>(null) }
    var cipherInput by remember { mutableStateOf("") }
    var lastDecryptedCipher by remember { mutableStateOf("") }
    var decryptedResult by remember { mutableStateOf<DecryptedMessageResult?>(null) }
    var decryptError by remember { mutableStateOf<String?>(null) }

    DisposableEffect(Unit) {
        onDispose {
            cachedWireBytes?.fill(0)
            cachedWireBytes = null
        }
    }

    // Security settings dialogs
    var showChangePinDialog by remember { mutableStateOf(false) }
    var showPanicPinDialog by remember { mutableStateOf(false) }
    var showWipeConfirmDialog by remember { mutableStateOf(false) }
    var contactToDelete by remember { mutableStateOf<SyncedContact?>(null) }

    val selectedContact = remember(contacts, selectedContactId) {
        contacts.firstOrNull { it.id == selectedContactId } ?: contacts.firstOrNull()
    }

    fun showToast(msg: String) {
        scope.launch { snackbarHostState.showSnackbar(msg, duration = SnackbarDuration.Short) }
    }

    fun copyText(text: String) {
        copySensitiveToClipboard(context, "sms", text)
        showToast("در کلیپ‌بورد کپی شد")
    }

    fun clearClipboard() {
        clearSystemClipboard(context)
        showToast("کلیپ‌بورد پاک شد")
    }

    fun pasteText(): String {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        return cm.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
    }

    fun sendViaSmsApp(body: String) {
        val intent = Intent(Intent.ACTION_SENDTO).apply {
            data = Uri.parse("smsto:")
            putExtra("sms_body", body)
        }
        runCatching { context.startActivity(intent) }
            .onFailure {
                val share = Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_TEXT, body)
                }
                runCatching { context.startActivity(Intent.createChooser(share, "ارسال پیام رمزگذاری‌شده")) }
            }
    }

    if (showSyncSheet) {
        SyncContactDialog(
            repository = repository,
            onContactSynced = { newContact ->
                contacts = repository.getContacts()
                selectedContactId = newContact.id
                showSyncSheet = false
                showToast("«${newContact.name}» با موفقیت سینک شد • کد تایید: ${newContact.safetyCode}")
            },
            onDismiss = { showSyncSheet = false }
        )
    }

    IncognitoKeyboardScope {
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
        Scaffold(
            snackbarHost = { SnackbarHost(snackbarHostState) },
            topBar = {
                TopAppBar(
                    title = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Rounded.EnhancedEncryption,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(22.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Text("پیام‌رسان رمزنگاری آفلاین", fontWeight = FontWeight.Bold, fontSize = 18.sp)
                        }
                    },
                    actions = {
                        FilledTonalButton(
                            onClick = onLockNow,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                            modifier = Modifier.padding(end = 8.dp)
                        ) {
                            Icon(Icons.Rounded.Lock, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("قفل", fontSize = 13.sp)
                        }
                    }
                )
            },
            bottomBar = {
                NavigationBar {
                    NavigationBarItem(
                        selected = activeNavTab == 0,
                        onClick = { activeNavTab = 0 },
                        icon = { Icon(Icons.AutoMirrored.Rounded.Message, contentDescription = null) },
                        label = { Text("پیامک") }
                    )
                    NavigationBarItem(
                        selected = activeNavTab == 1,
                        onClick = { activeNavTab = 1 },
                        icon = { Icon(Icons.Rounded.People, contentDescription = null) },
                        label = { Text("مخاطبین (${contacts.size})") }
                    )
                    NavigationBarItem(
                        selected = activeNavTab == 2,
                        onClick = { activeNavTab = 2 },
                        icon = { Icon(Icons.Rounded.Shield, contentDescription = null) },
                        label = { Text("امنیت") }
                    )
                }
            }
        ) { innerPadding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                if (showWelcomeBanner) {
                    Surface(
                        color = MaterialTheme.colorScheme.primaryContainer,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 8.dp)
                    ) {
                        Row(
                            modifier = Modifier.padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                Icons.Rounded.CheckCircle,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onPrimaryContainer
                            )
                            Spacer(Modifier.width(10.dp))
                            Text(
                                text = "رمز ماشین‌حساب ثبت شد. از این پس هر زمان این عدد را زده و = را بزنید وارد این فضا می‌شوید.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                                modifier = Modifier.weight(1f)
                            )
                            IconButton(onClick = {
                                showWelcomeBanner = false
                                repository.markWelcomeSeen()
                            }) {
                                Icon(Icons.Rounded.Close, contentDescription = "بستن")
                            }
                        }
                    }
                }

                when (activeNavTab) {
                    // TAB 0: ENCRYPT & DECRYPT SMS
                    0 -> {
                        Column(
                            modifier = Modifier
                                .fillMaxSize()
                                .verticalScroll(rememberScrollState())
                                .padding(horizontal = 16.dp, vertical = 8.dp),
                            verticalArrangement = Arrangement.spacedBy(14.dp)
                        ) {
                            // Mode Switcher
                            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                                SegmentedButton(
                                    selected = isEncryptMode,
                                    onClick = { isEncryptMode = true },
                                    shape = SegmentedButtonDefaults.itemShape(0, 2),
                                    icon = { Icon(Icons.Rounded.Lock, null, modifier = Modifier.size(16.dp)) }
                                ) { Text("رمزگذاری پیام") }

                                SegmentedButton(
                                    selected = !isEncryptMode,
                                    onClick = { isEncryptMode = false },
                                    shape = SegmentedButtonDefaults.itemShape(1, 2),
                                    icon = { Icon(Icons.Rounded.LockOpen, null, modifier = Modifier.size(16.dp)) }
                                ) { Text("رمزگشایی پیام") }
                            }

                            if (contacts.isEmpty()) {
                                Surface(
                                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                    shape = RoundedCornerShape(18.dp),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Column(
                                        modifier = Modifier.padding(24.dp),
                                        horizontalAlignment = Alignment.CenterHorizontally,
                                        verticalArrangement = Arrangement.spacedBy(12.dp)
                                    ) {
                                        Icon(
                                            Icons.Rounded.QrCode2,
                                            contentDescription = null,
                                            modifier = Modifier.size(48.dp),
                                            tint = MaterialTheme.colorScheme.primary
                                        )
                                        Text(
                                            text = "هنوز مخاطبی همگام‌سازی نشده است",
                                            style = MaterialTheme.typography.titleMedium,
                                            fontWeight = FontWeight.Bold
                                        )
                                        Text(
                                            text = "برای شروع، با QR کد، هش یا عبارت مشترک با طرف مقابل سینک شوید.",
                                            style = MaterialTheme.typography.bodyMedium,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            textAlign = TextAlign.Center
                                        )
                                        Button(onClick = { showSyncSheet = true }) {
                                            Icon(Icons.Rounded.PersonAdd, null)
                                            Spacer(Modifier.width(6.dp))
                                            Text("همگام‌سازی مخاطب جدید")
                                        }
                                    }
                                }
                            } else if (isEncryptMode) {
                                // Contact picker chips
                                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(
                                        text = "مخاطب گیرنده:",
                                        style = MaterialTheme.typography.labelLarge,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .horizontalScroll(rememberScrollState()),
                                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                                    ) {
                                        contacts.forEach { c ->
                                            FilterChip(
                                                selected = c.id == selectedContact?.id,
                                                onClick = {
                                                    selectedContactId = c.id
                                                    cachedWireBytes?.fill(0)
                                                    cachedWireBytes = null
                                                    encryptedOutput = ""
                                                },
                                                label = { Text(c.name) },
                                                leadingIcon = {
                                                    Icon(Icons.Rounded.Person, null, modifier = Modifier.size(16.dp))
                                                }
                                            )
                                        }
                                        AssistChip(
                                            onClick = { showSyncSheet = true },
                                            label = { Text("جدید") },
                                            leadingIcon = { Icon(Icons.Rounded.Add, null, modifier = Modifier.size(16.dp)) }
                                        )
                                    }
                                }

                                // Encoding format selector (Persian Letters / Persian Words / Compact Latin)
                                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(
                                        text = "قالب خروجی پیامک:",
                                        style = MaterialTheme.typography.labelLarge,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .horizontalScroll(rememberScrollState()),
                                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                                    ) {
                                        EncodingFormat.entries.forEach { fmt ->
                                            FilterChip(
                                                selected = selectedFormat == fmt,
                                                onClick = {
                                                    selectedFormat = fmt
                                                    repository.setDefaultFormat(fmt)
                                                    val existingWire = cachedWireBytes
                                                    if (existingWire != null) {
                                                        encryptedOutput = TextCodec.encode(existingWire, fmt)
                                                    } else if (plainInput.isNotBlank() && selectedContact != null) {
                                                        val wire = repository.encryptRawForContact(
                                                            selectedContact.id,
                                                            plainInput.trim()
                                                        )
                                                        cachedWireBytes = wire
                                                        encryptedOutput = TextCodec.encode(wire, fmt)
                                                    }
                                                },
                                                label = { Text(fmt.labelFa) }
                                            )
                                        }
                                    }
                                    Text(
                                        text = selectedFormat.subtitleFa,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }

                                OutlinedTextField(
                                    value = plainInput,
                                    onValueChange = {
                                        plainInput = it
                                        cachedWireBytes?.fill(0)
                                        cachedWireBytes = null
                                    },
                                    label = { Text("متن پیام شما") },
                                    placeholder = { Text("پیام محرمانه خود را بنویسید...") },
                                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                                    minLines = 3,
                                    maxLines = 6,
                                    modifier = Modifier.fillMaxWidth()
                                )

                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                                ) {
                                    Button(
                                        enabled = plainInput.isNotBlank() && selectedContact != null,
                                        onClick = {
                                            selectedContact?.let { contact ->
                                                cachedWireBytes?.fill(0)
                                                val wire = repository.encryptRawForContact(
                                                    contact.id,
                                                    plainInput.trim()
                                                )
                                                cachedWireBytes = wire
                                                encryptedOutput = TextCodec.encode(wire, selectedFormat)
                                            }
                                        },
                                        modifier = Modifier.weight(1f).height(50.dp)
                                    ) {
                                        Icon(Icons.Rounded.EnhancedEncryption, null)
                                        Spacer(Modifier.width(8.dp))
                                        Text("رمزگذاری")
                                    }
                                    if (plainInput.isNotEmpty() || encryptedOutput.isNotEmpty()) {
                                        OutlinedButton(
                                            onClick = {
                                                plainInput = ""
                                                encryptedOutput = ""
                                                cachedWireBytes?.fill(0)
                                                cachedWireBytes = null
                                            },
                                            modifier = Modifier.height(50.dp)
                                        ) {
                                            Icon(Icons.Rounded.DeleteOutline, contentDescription = "پاک")
                                        }
                                    }
                                }

                                if (encryptedOutput.isNotEmpty()) {
                                    val (chars, smsParts) = TextCodec.estimateSmsSegments(encryptedOutput)
                                    Surface(
                                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                        shape = RoundedCornerShape(16.dp),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Column(
                                            modifier = Modifier.padding(14.dp),
                                            verticalArrangement = Arrangement.spacedBy(10.dp)
                                        ) {
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.SpaceBetween,
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Text(
                                                    text = "متن رمزگذاری‌شده (${selectedFormat.labelFa})",
                                                    style = MaterialTheme.typography.labelLarge,
                                                    color = MaterialTheme.colorScheme.primary
                                                )
                                                Text(
                                                    text = "$chars کاراکتر • $smsParts پیامک",
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                                )
                                            }

                                            Surface(
                                                color = MaterialTheme.colorScheme.surface,
                                                shape = RoundedCornerShape(12.dp),
                                                modifier = Modifier.fillMaxWidth()
                                            ) {
                                                Text(
                                                    text = encryptedOutput,
                                                    style = MaterialTheme.typography.bodyMedium,
                                                    fontFamily = if (selectedFormat == EncodingFormat.COMPACT_LATIN)
                                                        FontFamily.Monospace else FontFamily.Default,
                                                    modifier = Modifier.padding(12.dp)
                                                )
                                            }

                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                                            ) {
                                                FilledTonalButton(
                                                    onClick = { copyText(encryptedOutput) },
                                                    modifier = Modifier.weight(1f)
                                                ) {
                                                    Icon(Icons.Rounded.ContentCopy, null, modifier = Modifier.size(18.dp))
                                                    Spacer(Modifier.width(6.dp))
                                                    Text("کپی متن")
                                                }
                                                Button(
                                                    onClick = { sendViaSmsApp(encryptedOutput) },
                                                    modifier = Modifier.weight(1f)
                                                ) {
                                                    Icon(Icons.AutoMirrored.Rounded.Send, null, modifier = Modifier.size(18.dp))
                                                    Spacer(Modifier.width(6.dp))
                                                    Text("ارسال پیامک")
                                                }
                                            }
                                        }
                                    }
                                }
                            } else {
                                // DECRYPT MODE (Auto-detects contact & encoding!)
                                Text(
                                    text = "متن رمزگذاری‌شده (حروف فارسی، کلمات فارسی یا لاتین) را جای‌گذاری کنید؛ برنامه به‌صورت خودکار فرستنده و فرمت را تشخیص می‌دهد.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )

                                OutlinedTextField(
                                    value = cipherInput,
                                    onValueChange = { cipherInput = it; decryptError = null },
                                    label = { Text("پیامک رمزگذاری‌شده دریافتی") },
                                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                                    minLines = 4,
                                    maxLines = 7,
                                    trailingIcon = {
                                        IconButton(onClick = {
                                            val pasted = pasteText()
                                            if (pasted.isNotBlank()) {
                                                cipherInput = pasted
                                                decryptError = null
                                                val norm = pasted.trim()
                                                if (norm == lastDecryptedCipher && decryptedResult != null) {
                                                    return@IconButton
                                                }
                                                val res = repository.decryptAuto(pasted, selectedContact?.id)
                                                if (res != null) {
                                                    decryptedResult = res
                                                    lastDecryptedCipher = norm
                                                } else {
                                                    decryptedResult = null
                                                    lastDecryptedCipher = ""
                                                    decryptError = "پیام قابل رمزگشایی نیست یا با هیچ مخاطب سینک‌شده‌ای تطابق ندارد."
                                                }
                                            }
                                        }) {
                                            Icon(Icons.Rounded.ContentPaste, contentDescription = "جای‌گذاری")
                                        }
                                    },
                                    modifier = Modifier.fillMaxWidth()
                                )

                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                                ) {
                                    Button(
                                        enabled = cipherInput.isNotBlank(),
                                        onClick = {
                                            val norm = cipherInput.trim()
                                            if (norm == lastDecryptedCipher && decryptedResult != null) {
                                                decryptError = null
                                                return@Button
                                            }
                                            val res = repository.decryptAuto(cipherInput, selectedContact?.id)
                                            if (res != null) {
                                                decryptedResult = res
                                                lastDecryptedCipher = norm
                                                decryptError = null
                                            } else {
                                                decryptedResult = null
                                                lastDecryptedCipher = ""
                                                decryptError = "رمزگشایی ناموفق بود. مطمئن شوید کل متن پیامک را کپی کرده‌اید و با فرستنده سینک هستید."
                                            }
                                        },
                                        modifier = Modifier.weight(1f).height(50.dp)
                                    ) {
                                        Icon(Icons.Rounded.LockOpen, null)
                                        Spacer(Modifier.width(8.dp))
                                        Text("رمزگشایی خودکار")
                                    }
                                    if (cipherInput.isNotEmpty() || decryptedResult != null) {
                                        OutlinedButton(
                                            onClick = {
                                                cipherInput = ""
                                                lastDecryptedCipher = ""
                                                decryptedResult = null
                                                decryptError = null
                                            },
                                            modifier = Modifier.height(50.dp)
                                        ) {
                                            Icon(Icons.Rounded.DeleteOutline, contentDescription = "پاک")
                                        }
                                    }
                                }

                                if (decryptError != null) {
                                    Surface(
                                        color = MaterialTheme.colorScheme.errorContainer,
                                        shape = RoundedCornerShape(12.dp),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text(
                                            text = decryptError!!,
                                            color = MaterialTheme.colorScheme.onErrorContainer,
                                            style = MaterialTheme.typography.bodyMedium,
                                            modifier = Modifier.padding(12.dp)
                                        )
                                    }
                                }

                                decryptedResult?.let { res ->
                                    Surface(
                                        color = MaterialTheme.colorScheme.secondaryContainer,
                                        shape = RoundedCornerShape(16.dp),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Column(
                                            modifier = Modifier.padding(16.dp),
                                            verticalArrangement = Arrangement.spacedBy(10.dp)
                                        ) {
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.SpaceBetween,
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Row(verticalAlignment = Alignment.CenterVertically) {
                                                    Icon(
                                                        Icons.Rounded.VerifiedUser,
                                                        contentDescription = null,
                                                        tint = MaterialTheme.colorScheme.onSecondaryContainer,
                                                        modifier = Modifier.size(18.dp)
                                                    )
                                                    Spacer(Modifier.width(6.dp))
                                                    Text(
                                                        text = "از طرف: ${res.contact.name}",
                                                        fontWeight = FontWeight.Bold,
                                                        color = MaterialTheme.colorScheme.onSecondaryContainer
                                                    )
                                                }
                                                Text(
                                                    text = res.detectedFormat.labelFa,
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = MaterialTheme.colorScheme.onSecondaryContainer.copy(alpha = 0.75f)
                                                )
                                            }
                                            Surface(
                                                color = MaterialTheme.colorScheme.surface,
                                                shape = RoundedCornerShape(12.dp),
                                                modifier = Modifier.fillMaxWidth()
                                            ) {
                                                Text(
                                                    text = res.plaintext,
                                                    style = MaterialTheme.typography.bodyLarge,
                                                    modifier = Modifier.padding(14.dp)
                                                )
                                            }
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.End
                                            ) {
                                                TextButton(onClick = { copyText(res.plaintext) }) {
                                                    Icon(Icons.Rounded.ContentCopy, null, modifier = Modifier.size(16.dp))
                                                    Spacer(Modifier.width(4.dp))
                                                    Text("کپی متن")
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            Spacer(Modifier.height(16.dp))
                        }
                    }

                    // TAB 1: CONTACTS & SYNC
                    1 -> {
                        Column(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(horizontal = 16.dp, vertical = 8.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Button(
                                onClick = { showSyncSheet = true },
                                modifier = Modifier.fillMaxWidth().height(52.dp)
                            ) {
                                Icon(Icons.Rounded.QrCodeScanner, null)
                                Spacer(Modifier.width(8.dp))
                                Text("همگام‌سازی مخاطب جدید (QR / هش / عبارت)")
                            }

                            if (contacts.isEmpty()) {
                                Box(
                                    modifier = Modifier.fillMaxSize(),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(
                                        text = "لیست مخاطبین خالی است",
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            } else {
                                LazyColumn(
                                    verticalArrangement = Arrangement.spacedBy(10.dp),
                                    modifier = Modifier.fillMaxSize()
                                ) {
                                    items(contacts, key = { it.id }) { contact ->
                                        Surface(
                                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                            shape = RoundedCornerShape(16.dp),
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            Row(
                                                modifier = Modifier.padding(14.dp),
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Column(modifier = Modifier.weight(1f)) {
                                                    Text(
                                                        text = contact.name,
                                                        style = MaterialTheme.typography.titleMedium,
                                                        fontWeight = FontWeight.Bold
                                                    )
                                                    Spacer(Modifier.height(2.dp))
                                                    Text(
                                                        text = contact.syncMethod.labelFa,
                                                        style = MaterialTheme.typography.labelSmall,
                                                        color = MaterialTheme.colorScheme.primary
                                                    )
                                                    Spacer(Modifier.height(4.dp))
                                                    Text(
                                                        text = "کد تایید: ${contact.safetyCode}",
                                                        style = MaterialTheme.typography.bodySmall,
                                                        fontFamily = FontFamily.Monospace,
                                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                                    )
                                                }
                                                FilledTonalIconButton(onClick = {
                                                    selectedContactId = contact.id
                                                    isEncryptMode = true
                                                    activeNavTab = 0
                                                }) {
                                                    Icon(Icons.AutoMirrored.Rounded.Message, contentDescription = "ارسال پیام")
                                                }
                                                Spacer(Modifier.width(4.dp))
                                                IconButton(onClick = { contactToDelete = contact }) {
                                                    Icon(
                                                        Icons.Rounded.DeleteOutline,
                                                        contentDescription = "حذف",
                                                        tint = MaterialTheme.colorScheme.error
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // TAB 2: SECURITY SETTINGS
                    2 -> {
                        Column(
                            modifier = Modifier
                                .fillMaxSize()
                                .verticalScroll(rememberScrollState())
                                .padding(horizontal = 16.dp, vertical = 8.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            SecurityActionCard(
                                title = "تغییر رمز ورود ماشین‌حساب",
                                subtitle = "عددی که در ماشین‌حساب وارد کرده و = را می‌زنید",
                                icon = Icons.Rounded.Pin,
                                onClick = { showChangePinDialog = true }
                            )

                            SecurityActionCard(
                                title = if (repository.hasPanicPin()) "تغییر یا حذف رمز اضطراری (فعال)" else "تنظیم رمز اضطراری پاک‌سازی (Panic PIN)",
                                subtitle = "اگر در شرایط اجبار این عدد را در ماشین‌حساب وارد کنید، تمام کلیدها و مخاطبین بی‌صدا پاک می‌شوند",
                                icon = Icons.Rounded.WarningAmber,
                                onClick = { showPanicPinDialog = true }
                            )

                            SecurityActionCard(
                                title = "پاک کردن کلیپ‌بورد سیستم",
                                subtitle = "حذف فوری آخرین متن کپی‌شده از حافظه موقت گوشی",
                                icon = Icons.Rounded.CleaningServices,
                                onClick = { clearClipboard() }
                            )

                            SecurityActionCard(
                                title = "تولید کلید هویت X25519 جدید",
                                subtitle = "فقط روی مخاطبین جدید اثر می‌گذارد؛ مخاطبین فعلی حفظ می‌شوند",
                                icon = Icons.Rounded.Refresh,
                                onClick = {
                                    repository.rotateIdentityKey()
                                    showToast("کلید هویت X25519 جدید ساخته شد")
                                }
                            )

                            Surface(
                                color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.7f),
                                shape = RoundedCornerShape(16.dp),
                                onClick = { showWipeConfirmDialog = true },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Row(
                                    modifier = Modifier.padding(16.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Icon(
                                        Icons.Rounded.DeleteForever,
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.error
                                    )
                                    Spacer(Modifier.width(12.dp))
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = "پاک‌سازی کامل و بازگشت به حالت کارخانه",
                                            fontWeight = FontWeight.Bold,
                                            color = MaterialTheme.colorScheme.onErrorContainer
                                        )
                                        Text(
                                            text = "حذف فوری رمز، کلیدها و تمام مخاطبین",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onErrorContainer
                                        )
                                    }
                                }
                            }

                            Surface(
                                color = MaterialTheme.colorScheme.surfaceContainerLow,
                                shape = RoundedCornerShape(16.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(
                                    modifier = Modifier.padding(14.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp)
                                ) {
                                    Text(
                                        text = "مشخصات امنیتی و پروتکل رمزنگاری",
                                        style = MaterialTheme.typography.labelLarge,
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                    Text(
                                        text = "• رمزنگاری پیام: ChaCha20-Poly1305 (AEAD ۲۵۶ بیتی) با کلید یکتا برای هر پیام (HKDF-SHA256 + نمک ۱۲۸ بیتی تصادفی)\n" +
                                            "• تبادل کلید: X25519 (Curve25519 ECDH) / Argon2id\n" +
                                            "• ذخیره‌سازی محلی: Android Keystore AES-256-GCM\n" +
                                            "• کاملاً آفلاین (بدون دسترسی اینترنت و پیامک) • قفل خودکار در خروج • مسدودسازی اسکرین‌شات",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        lineHeight = 20.sp
                                    )
                                }
                            }
                            Spacer(Modifier.height(16.dp))
                        }
                    }
                }
            }
        }

        // Dialog: Delete contact
        contactToDelete?.let { target ->
            AlertDialog(
                onDismissRequest = { contactToDelete = null },
                title = { Text("حذف «${target.name}»؟") },
                text = { Text("کلید مشترک این مخاطب برای همیشه پاک می‌شود و پیام‌های قبلی او دیگر رمزگشایی نخواهند شد.") },
                confirmButton = {
                    TextButton(onClick = {
                        repository.deleteContact(target.id)
                        contacts = repository.getContacts()
                        if (selectedContactId == target.id) selectedContactId = contacts.firstOrNull()?.id
                        contactToDelete = null
                        showToast("مخاطب حذف شد")
                    }) { Text("حذف", color = MaterialTheme.colorScheme.error) }
                },
                dismissButton = {
                    TextButton(onClick = { contactToDelete = null }) { Text("انصراف") }
                }
            )
        }

        // Dialog: Change unlock PIN
        if (showChangePinDialog) {
            PinInputDialog(
                title = "تغییر رمز ورود ماشین‌حساب",
                description = "یک عدد حداقل ۴ رقمی وارد کنید:",
                allowClear = false,
                onConfirm = { newPin ->
                    scope.launch {
                        runCatching {
                            withContext(Dispatchers.Default) { repository.changePin(newPin) }
                        }.onSuccess {
                            showChangePinDialog = false
                            showToast("رمز ورود تغییر یافت")
                        }.onFailure {
                            showToast(it.message ?: "خطا")
                        }
                    }
                },
                onDismiss = { showChangePinDialog = false }
            )
        }

        // Dialog: Panic PIN
        if (showPanicPinDialog) {
            PinInputDialog(
                title = "رمز اضطراری پاک‌سازی (Panic PIN)",
                description = "اگر این عدد در ماشین‌حساب وارد و = زده شود، همه کلیدها و مخاطبین بی‌صدا نابود می‌شوند:",
                allowClear = repository.hasPanicPin(),
                onConfirm = { pin ->
                    scope.launch {
                        runCatching {
                            withContext(Dispatchers.Default) {
                                repository.setPanicPin(pin.ifBlank { null })
                            }
                        }.onSuccess {
                            showPanicPinDialog = false
                            showToast(if (pin.isBlank()) "رمز اضطراری حذف شد" else "رمز اضطراری ذخیره شد")
                        }.onFailure {
                            showToast(it.message ?: "خطا")
                        }
                    }
                },
                onDismiss = { showPanicPinDialog = false }
            )
        }

        // Dialog: Wipe All
        if (showWipeConfirmDialog) {
            AlertDialog(
                onDismissRequest = { showWipeConfirmDialog = false },
                title = { Text("پاک‌سازی کامل؟") },
                text = { Text("تمام کلیدها، مخاطبین و رمز ماشین‌حساب پاک خواهند شد. آیا مطمئن هستید؟") },
                confirmButton = {
                    TextButton(onClick = {
                        repository.wipeAllCompletely()
                        showWipeConfirmDialog = false
                        onLockNow()
                    }) { Text("پاک‌سازی کامل", color = MaterialTheme.colorScheme.error) }
                },
                dismissButton = {
                    TextButton(onClick = { showWipeConfirmDialog = false }) { Text("انصراف") }
                }
            )
        }
    }
    }
}

@Composable
private fun SecurityActionCard(
    title: String,
    subtitle: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    onClick: () -> Unit
) {
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        shape = RoundedCornerShape(16.dp),
        onClick = onClick,
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(title, fontWeight = FontWeight.SemiBold)
                Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun PinInputDialog(
    title: String,
    description: String,
    allowClear: Boolean,
    onConfirm: (String) -> Unit,
    onDismiss: () -> Unit
) {
    var value by remember { mutableStateOf("") }
    var err by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            IncognitoKeyboardScope {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(description, style = MaterialTheme.typography.bodySmall)
                    OutlinedTextField(
                        value = value,
                        onValueChange = { s ->
                            if (s.all { it in '0'..'9' }) {
                                value = s
                                err = null
                            }
                        },
                        label = { Text("عدد رمز (حداقل ۴ رقم)") },
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Number,
                            autoCorrectEnabled = false
                        ),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (err != null) {
                        Text(err!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        },
        confirmButton = {
            Button(onClick = {
                if (value.length < 4) {
                    err = "حداقل ۴ رقم عددی وارد کنید"
                } else {
                    onConfirm(value)
                }
            }) { Text("ذخیره") }
        },
        dismissButton = {
            Row {
                if (allowClear) {
                    TextButton(onClick = { onConfirm("") }) {
                        Text("غیرفعال کردن", color = MaterialTheme.colorScheme.error)
                    }
                }
                TextButton(onClick = onDismiss) { Text("انصراف") }
            }
        }
    )
}
