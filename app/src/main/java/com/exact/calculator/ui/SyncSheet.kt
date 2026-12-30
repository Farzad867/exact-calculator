package com.exact.calculator.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.exact.calculator.core.CipherEngine
import com.exact.calculator.core.SyncKeyType
import com.exact.calculator.core.SyncedContact
import com.exact.calculator.core.TextCodec
import com.exact.calculator.core.VaultRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SyncContactDialog(
    repository: VaultRepository,
    onContactSynced: (SyncedContact) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var selectedTab by remember { mutableIntStateOf(0) }
    var contactName by remember { mutableStateOf("") }
    var usePersianHashDisplay by remember { mutableStateOf(false) }

    // Tab 0: X25519 Mutual Sync
    val myIdentity = remember { repository.getOrCreateIdentity() }
    val myPubCompact = remember(myIdentity) {
        TextCodec.encodeSyncPayload(SyncKeyType.X25519_PUBLIC, myIdentity.publicKey, persianFormat = false)
    }
    val myPubPersian = remember(myIdentity) {
        TextCodec.encodeSyncPayload(SyncKeyType.X25519_PUBLIC, myIdentity.publicKey, persianFormat = true)
    }
    var peerKeyInput by remember { mutableStateOf("") }

    // Tab 1: Direct 1-scan Shared Key
    var directCreateMode by remember { mutableStateOf(true) }
    var generatedDirectKey by remember { mutableStateOf(CipherEngine.randomBytes(32)) }
    val directCompact = remember(generatedDirectKey) {
        TextCodec.encodeSyncPayload(SyncKeyType.DIRECT_SHARED, generatedDirectKey, persianFormat = false)
    }
    val directPersian = remember(generatedDirectKey) {
        TextCodec.encodeSyncPayload(SyncKeyType.DIRECT_SHARED, generatedDirectKey, persianFormat = true)
    }
    var incomingDirectInput by remember { mutableStateOf("") }

    // Tab 2: Shared Passphrase (Argon2id)
    var passphrase by remember { mutableStateOf("") }
    var roomTag by remember { mutableStateOf("") }
    var isDeriving by remember { mutableStateOf(false) }

    var errorText by remember { mutableStateOf<String?>(null) }
    var statusSnack by remember { mutableStateOf<String?>(null) }
    var showScanner by remember { mutableStateOf(false) }

    fun copyToClipboard(label: String, text: String) {
        copySensitiveToClipboard(context, label, text)
        statusSnack = "کپی شد"
    }

    fun pasteFromClipboard(): String {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        return cm.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
    }

    if (showScanner) {
        QrScannerDialog(
            onScanned = { scanned ->
                showScanner = false
                errorText = null
                val parsed = TextCodec.decodeSyncPayload(scanned)
                if (parsed == null) {
                    errorText = "کد QR نامعتبر است"
                } else {
                    when (parsed.type) {
                        SyncKeyType.X25519_PUBLIC -> {
                            selectedTab = 0
                            peerKeyInput = scanned
                        }
                        SyncKeyType.DIRECT_SHARED -> {
                            selectedTab = 1
                            directCreateMode = false
                            incomingDirectInput = scanned
                        }
                    }
                }
            },
            onDismiss = { showScanner = false }
        )
    }

    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
        ModalBottomSheet(
            onDismissRequest = onDismiss,
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ) {
            IncognitoKeyboardScope {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 32.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "همگام‌سازی مخاطب جدید",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold
                    )
                    FilledTonalButton(onClick = { showScanner = true }) {
                        Icon(Icons.Rounded.QrCodeScanner, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("اسکن QR")
                    }
                }

                // 3 Sync Methods Selector
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    val tabs = listOf("X25519 امن", "QR سریع", "عبارت مشترک")
                    tabs.forEachIndexed { idx, title ->
                        SegmentedButton(
                            selected = selectedTab == idx,
                            onClick = { selectedTab = idx; errorText = null },
                            shape = SegmentedButtonDefaults.itemShape(idx, tabs.size)
                        ) {
                            Text(title, maxLines = 1, fontSize = 12.sp)
                        }
                    }
                }

                OutlinedTextField(
                    value = contactName,
                    onValueChange = { contactName = it; errorText = null },
                    label = { Text("نام مستعار مخاطب") },
                    placeholder = { Text("مثلاً: خانه، علی، همکار") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                when (selectedTab) {
                    // TAB 0: Mutual X25519 Key Agreement
                    0 -> {
                        Surface(
                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                            shape = RoundedCornerShape(16.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(14.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Text(
                                    text = "۱. کلید عمومی شما (قابل ارسال حتی با پیامک عادی)",
                                    style = MaterialTheme.typography.labelLarge,
                                    color = MaterialTheme.colorScheme.primary,
                                    textAlign = TextAlign.Center
                                )
                                QrCodeCard(content = myPubCompact, size = 175.dp)

                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    FilterChip(
                                        selected = !usePersianHashDisplay,
                                        onClick = { usePersianHashDisplay = false },
                                        label = { Text("هش کوتاه") }
                                    )
                                    FilterChip(
                                        selected = usePersianHashDisplay,
                                        onClick = { usePersianHashDisplay = true },
                                        label = { Text("کد فارسی (برای SMS)") }
                                    )
                                }

                                val displayCode = if (usePersianHashDisplay) myPubPersian else myPubCompact
                                Surface(
                                    color = MaterialTheme.colorScheme.surface,
                                    shape = RoundedCornerShape(10.dp),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(
                                        text = displayCode,
                                        fontFamily = if (usePersianHashDisplay) FontFamily.Default else FontFamily.Monospace,
                                        fontSize = 12.sp,
                                        textAlign = TextAlign.Center,
                                        modifier = Modifier.padding(10.dp)
                                    )
                                }

                                OutlinedButton(
                                    onClick = { copyToClipboard("key", displayCode) },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Icon(Icons.Rounded.ContentCopy, null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("کپی کلید عمومی من")
                                }
                            }
                        }

                        Text(
                            text = "۲. کلید عمومی طرف مقابل را وارد یا اسکن کنید:",
                            style = MaterialTheme.typography.labelLarge
                        )

                        OutlinedTextField(
                            value = peerKeyInput,
                            onValueChange = { peerKeyInput = it; errorText = null },
                            label = { Text("کد یا هش کلید عمومی مخاطب") },
                            minLines = 2,
                            maxLines = 4,
                            trailingIcon = {
                                IconButton(onClick = { peerKeyInput = pasteFromClipboard(); errorText = null }) {
                                    Icon(Icons.Rounded.ContentPaste, contentDescription = "جای‌گذاری")
                                }
                            },
                            modifier = Modifier.fillMaxWidth()
                        )

                        Button(
                            onClick = {
                                val decoded = TextCodec.decodeSyncPayload(peerKeyInput)
                                if (decoded == null) {
                                    errorText = "کد واردشده معتبر نیست یا ناقص کپی شده است."
                                } else {
                                    try {
                                        val contact = when (decoded.type) {
                                            SyncKeyType.X25519_PUBLIC ->
                                                repository.addX25519Contact(contactName, decoded.keyBytes)
                                            SyncKeyType.DIRECT_SHARED ->
                                                repository.addDirectKeyContact(contactName, decoded.keyBytes, isCreator = false)
                                        }
                                        onContactSynced(contact)
                                    } catch (e: Exception) {
                                        errorText = e.message ?: "خطا در همگام‌سازی"
                                    }
                                }
                            },
                            modifier = Modifier.fillMaxWidth().height(50.dp)
                        ) {
                            Icon(Icons.Rounded.Sync, null)
                            Spacer(Modifier.width(8.dp))
                            Text("تکمیل همگام‌سازی دوطرفه")
                        }
                    }

                    // TAB 1: One-Scan Direct 256-bit Shared Secret
                    1 -> {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            FilterChip(
                                selected = directCreateMode,
                                onClick = { directCreateMode = true; errorText = null },
                                label = { Text("ساخت و نمایش QR") },
                                modifier = Modifier.weight(1f)
                            )
                            FilterChip(
                                selected = !directCreateMode,
                                onClick = { directCreateMode = false; errorText = null },
                                label = { Text("دریافت کلید طرف مقابل") },
                                modifier = Modifier.weight(1f)
                            )
                        }

                        if (directCreateMode) {
                            Surface(
                                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                shape = RoundedCornerShape(16.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(
                                    modifier = Modifier.padding(14.dp),
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.spacedBy(10.dp)
                                ) {
                                    Text(
                                        text = "طرف مقابل این QR را اسکن کند تا هر دو همزمان سینک شوید (مناسب حضوری)",
                                        style = MaterialTheme.typography.bodySmall,
                                        textAlign = TextAlign.Center
                                    )
                                    QrCodeCard(content = directCompact, size = 185.dp)

                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        FilterChip(
                                            selected = !usePersianHashDisplay,
                                            onClick = { usePersianHashDisplay = false },
                                            label = { Text("هش کوتاه") }
                                        )
                                        FilterChip(
                                            selected = usePersianHashDisplay,
                                            onClick = { usePersianHashDisplay = true },
                                            label = { Text("کد فارسی") }
                                        )
                                    }

                                    val shown = if (usePersianHashDisplay) directPersian else directCompact
                                    Surface(
                                        color = MaterialTheme.colorScheme.surface,
                                        shape = RoundedCornerShape(10.dp),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text(
                                            text = shown,
                                            fontFamily = if (usePersianHashDisplay) FontFamily.Default else FontFamily.Monospace,
                                            fontSize = 12.sp,
                                            textAlign = TextAlign.Center,
                                            modifier = Modifier.padding(10.dp)
                                        )
                                    }

                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                                    ) {
                                        OutlinedButton(
                                            onClick = { generatedDirectKey = CipherEngine.randomBytes(32) },
                                            modifier = Modifier.weight(1f)
                                        ) {
                                            Icon(Icons.Rounded.Refresh, null, modifier = Modifier.size(18.dp))
                                            Spacer(Modifier.width(4.dp))
                                            Text("کلید جدید")
                                        }
                                        OutlinedButton(
                                            onClick = { copyToClipboard("direct", shown) },
                                            modifier = Modifier.weight(1f)
                                        ) {
                                            Icon(Icons.Rounded.ContentCopy, null, modifier = Modifier.size(18.dp))
                                            Spacer(Modifier.width(4.dp))
                                            Text("کپی هش")
                                        }
                                    }
                                }
                            }

                            Button(
                                onClick = {
                                    val contact = repository.addDirectKeyContact(contactName, generatedDirectKey, isCreator = true)
                                    generatedDirectKey.fill(0)
                                    onContactSynced(contact)
                                },
                                modifier = Modifier.fillMaxWidth().height(50.dp)
                            ) {
                                Icon(Icons.Rounded.VerifiedUser, null)
                                Spacer(Modifier.width(8.dp))
                                Text("ذخیره این کلید در گوشی من")
                            }
                        } else {
                            OutlinedTextField(
                                value = incomingDirectInput,
                                onValueChange = { incomingDirectInput = it; errorText = null },
                                label = { Text("هش کلید مشترک (یا اسکن QR)") },
                                minLines = 2,
                                maxLines = 4,
                                trailingIcon = {
                                    IconButton(onClick = { incomingDirectInput = pasteFromClipboard(); errorText = null }) {
                                        Icon(Icons.Rounded.ContentPaste, contentDescription = "جای‌گذاری")
                                    }
                                },
                                modifier = Modifier.fillMaxWidth()
                            )

                            Button(
                                onClick = {
                                    val decoded = TextCodec.decodeSyncPayload(incomingDirectInput)
                                    if (decoded == null) {
                                        errorText = "کلید واردشده نامعتبر یا ناقص است."
                                    } else {
                                        val contact = when (decoded.type) {
                                            SyncKeyType.DIRECT_SHARED ->
                                                repository.addDirectKeyContact(contactName, decoded.keyBytes, isCreator = false)
                                            SyncKeyType.X25519_PUBLIC ->
                                                repository.addX25519Contact(contactName, decoded.keyBytes)
                                        }
                                        onContactSynced(contact)
                                    }
                                },
                                modifier = Modifier.fillMaxWidth().height(50.dp)
                            ) {
                                Icon(Icons.Rounded.Sync, null)
                                Spacer(Modifier.width(8.dp))
                                Text("ذخیره و همگام‌سازی")
                            }
                        }
                    }

                    // TAB 2: Passphrase Argon2id
                    2 -> {
                        Text(
                            text = "اگر امکان اسکن QR ندارید، هر دو نفر یک عبارت رمزی دقیقاً یکسان وارد کنید. کلید ۲۵۶ بیتی با Argon2id ساخته می‌شود.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        OutlinedTextField(
                            value = passphrase,
                            onValueChange = { passphrase = it; errorText = null },
                            label = { Text("عبارت رمزی مشترک (حداقل ۸ کاراکتر)") },
                            keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = roomTag,
                            onValueChange = { roomTag = it },
                            label = { Text("برچسب کانال (اختیاری، مثلاً عدد یا اسم)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Button(
                            enabled = !isDeriving,
                            onClick = {
                                if (passphrase.trim().length < 6) {
                                    errorText = "عبارت رمزی بهتر است حداقل ۶ کاراکتر باشد."
                                    return@Button
                                }
                                isDeriving = true
                                scope.launch {
                                    val contact = withContext(Dispatchers.Default) {
                                        repository.addPassphraseContact(contactName, passphrase, roomTag)
                                    }
                                    isDeriving = false
                                    onContactSynced(contact)
                                }
                            },
                            modifier = Modifier.fillMaxWidth().height(50.dp)
                        ) {
                            if (isDeriving) {
                                CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                                Spacer(Modifier.width(8.dp))
                                Text("در حال ساخت کلید Argon2id...")
                            } else {
                                Icon(Icons.Rounded.Key, null)
                                Spacer(Modifier.width(8.dp))
                                Text("ساخت کلید مشترک")
                            }
                        }
                    }
                }

                if (statusSnack != null) {
                    Text(
                        text = statusSnack!!,
                        color = MaterialTheme.colorScheme.primary,
                        style = MaterialTheme.typography.labelMedium,
                        modifier = Modifier.fillMaxWidth(),
                        textAlign = TextAlign.Center
                    )
                }
                if (errorText != null) {
                    Text(
                        text = errorText!!,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.fillMaxWidth(),
                        textAlign = TextAlign.Center
                    )
                }
            }
            }
        }
    }
}
