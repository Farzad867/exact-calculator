package com.exact.calculator.core

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

enum class SyncMethod(val labelFa: String) {
    X25519("X25519 دوطرفه"),
    DIRECT_KEY("کلید مشترک QR"),
    PASSPHRASE("عبارت مشترک Argon2id")
}

data class SyncedContact(
    val id: String,
    val name: String,
    val sendChainKey: ByteArray,
    val recvChainKey: ByteArray,
    val sendCounter: Int,
    val recvCounter: Int,
    val skippedRecvKeys: MutableMap<Int, ByteArray>,
    val sentSalts: MutableList<String>,
    val syncMethod: SyncMethod,
    val safetyCode: String,
    val createdAt: Long
) {
    fun zeroSensitiveMemory() {
        sendChainKey.fill(0)
        recvChainKey.fill(0)
        skippedRecvKeys.values.forEach { it.fill(0) }
        skippedRecvKeys.clear()
        sentSalts.clear()
    }
}

data class DecryptedMessageResult(
    val plaintext: String,
    val contact: SyncedContact,
    val detectedFormat: EncodingFormat
)

sealed class PinCheckResult {
    data object UnlockedFirstSetup : PinCheckResult()
    data object Unlocked : PinCheckResult()
    data object PanicWiped : PinCheckResult()
    data object NotPin : PinCheckResult()
}

/**
 * Hardened vault repository:
 * - Lazy-loaded: ZERO contacts or private keys exist in RAM while in Calculator mode.
 * - Dual-layer encrypted: vault payload requires BOTH Android Keystore AND Argon2id(Calculator PIN).
 * - Silent exponential backoff rate-limiting on failed PIN guesses.
 * - True cryptographic erasure on Panic PIN (destroys Android Keystore master key).
 * - Forward Secrecy per contact using Signal-style symmetric KDF chain ratchets with bounded
 *   out-of-order skipped-key window (MAX_SKIP = 64) and replay protection.
 */
class VaultRepository(context: Context) {
    companion object {
        private const val MAX_SKIP = 64
        private const val MAX_SKIPPED_CACHE = 64
        private const val MAX_SENT_SALTS = 64
        private const val RATE_LIMIT_THRESHOLD = 5
    }

    private val store = LocalStore(context.applicationContext)

    // Non-secret auth header state (loaded on Calculator startup)
    private var pinSalt: ByteArray? = null
    private var pinHash: ByteArray? = null
    private var encSalt: ByteArray? = null
    private var panicSalt: ByteArray? = null
    private var panicHash: ByteArray? = null
    private var panicHashVersion: Int = 2
    private var failedAttempts: Int = 0
    private var lockoutUntilMs: Long = 0L
    private var decoyMode: Boolean = false
    private var isLegacyV1Pending: Boolean = false

    // Secret unlocked vault state (ONLY present in RAM while Vault is unlocked!)
    private var activeVaultKey: ByteArray? = null
    private var identityPair: IdentityKeyPair? = null
    private val contacts = mutableListOf<SyncedContact>()
    private var defaultFormat: EncodingFormat = EncodingFormat.PERSIAN_LETTERS
    private var hasSeenWelcome: Boolean = false

    init {
        loadAuthHeaderOnly()
    }

    fun isPinConfigured(): Boolean = (pinHash != null && pinSalt != null) || decoyMode

    fun hasPanicPin(): Boolean = panicHash != null && panicSalt != null

    fun shouldShowFirstRunWelcome(): Boolean = !hasSeenWelcome

    fun markWelcomeSeen() {
        if (!hasSeenWelcome) {
            hasSeenWelcome = true
            persistVault()
        }
    }

    fun getDefaultFormat(): EncodingFormat = defaultFormat

    fun setDefaultFormat(format: EncodingFormat) {
        defaultFormat = format
        persistVault()
    }

    /**
     * Immediately zeroes and purges ALL decrypted keys, contacts, and the PIN-derived vault key
     * from RAM when returning to Calculator mode or leaving the app.
     */
    @Synchronized
    fun lockAndClearMemory() {
        activeVaultKey?.fill(0)
        activeVaultKey = null
        identityPair?.privateKey?.fill(0)
        identityPair?.publicKey?.fill(0)
        identityPair = null
        contacts.forEach { it.zeroSensitiveMemory() }
        contacts.clear()
    }

    /**
     * Checks an entered pure-digit expression when the user presses '=' on the calculator.
     * - First run (no PIN configured): registers digits (>=4) as unlock PIN and creates encrypted vault.
     * - Subsequent runs:
     *   - Panic PIN ALWAYS triggers immediate cryptographic erasure (even during rate-limit lockout).
     *   - Normal PIN enforces silent exponential backoff after 5 failed guesses and lazily decrypts
     *     the PIN-bound vault into RAM ONLY on exact match.
     */
    @Synchronized
    fun handleCalculatorEqualsPin(rawExpression: String): PinCheckResult {
        val cleaned = rawExpression.trim()
        if (cleaned.length < 4 || !cleaned.all { it in '0'..'9' }) {
            return PinCheckResult.NotPin
        }

        // First-time setup (fresh install)
        if (!isPinConfigured()) {
            val newPinSalt = CipherEngine.randomBytes(16)
            val newEncSalt = CipherEngine.randomBytes(16)
            pinSalt = newPinSalt
            pinHash = CipherEngine.hashPin(cleaned, newPinSalt)
            encSalt = newEncSalt
            failedAttempts = 0
            lockoutUntilMs = 0L
            decoyMode = false

            activeVaultKey = CipherEngine.deriveVaultKeyFromPin(cleaned, newEncSalt)
            identityPair = CipherEngine.generateX25519KeyPair()
            contacts.clear()
            hasSeenWelcome = false

            persistAuthHeader()
            persistVault()
            return PinCheckResult.UnlockedFirstSetup
        }

        // Panic PIN check runs even if rate-limited so emergency wipe always works immediately
        val pSalt = panicSalt
        val pHash = panicHash
        if (!decoyMode && pSalt != null && pHash != null) {
            val panicMatches = if (panicHashVersion == 1 || isLegacyV1Pending) {
                CipherEngine.verifyPinLegacyV1(cleaned, pSalt, pHash)
            } else {
                CipherEngine.verifyPin(cleaned, pSalt, pHash)
            }
            if (panicMatches) {
                wipeVaultKeepDecoy()
                return PinCheckResult.PanicWiped
            }
        }

        // If wiped via Panic PIN, silently pretend to be a normal calculator forever
        if (decoyMode) {
            return PinCheckResult.NotPin
        }

        // Silent exponential rate-limiting during lockout window
        val now = System.currentTimeMillis()
        if (lockoutUntilMs > now) {
            return PinCheckResult.NotPin
        }

        val uSalt = pinSalt ?: return PinCheckResult.NotPin
        val uHash = pinHash ?: return PinCheckResult.NotPin

        val matches = if (isLegacyV1Pending) {
            CipherEngine.verifyPinLegacyV1(cleaned, uSalt, uHash)
        } else {
            CipherEngine.verifyPin(cleaned, uSalt, uHash)
        }

        if (!matches) {
            recordFailedAttempt(now)
            return PinCheckResult.NotPin
        }

        // Successful PIN verification: reset rate-limit counters and decrypt PIN-bound vault!
        failedAttempts = 0
        lockoutUntilMs = 0L

        if (isLegacyV1Pending) {
            migrateLegacyV1ToV2(cleaned)
        } else {
            val eSalt = encSalt ?: return PinCheckResult.NotPin
            val derivedKey = CipherEngine.deriveVaultKeyFromPin(cleaned, eSalt)
            activeVaultKey?.fill(0)
            activeVaultKey = derivedKey
            loadVaultIntoMemory(derivedKey)
            ensureIdentityPair()
            persistAuthHeader()
        }

        return PinCheckResult.Unlocked
    }

    @Synchronized
    fun changePin(newPin: String) {
        require(newPin.length >= 4 && newPin.all { it in '0'..'9' }) {
            "رمز باید حداقل ۴ رقم عددی باشد"
        }
        // Prevent accidentally setting the unlock PIN equal to the Panic PIN (which would trigger wipe!)
        val pSalt = panicSalt
        val pHash = panicHash
        if (pSalt != null && pHash != null) {
            val collidesWithPanic = if (panicHashVersion == 1) {
                CipherEngine.verifyPinLegacyV1(newPin, pSalt, pHash)
            } else {
                CipherEngine.verifyPin(newPin, pSalt, pHash)
            }
            if (collidesWithPanic) {
                throw IllegalArgumentException("رمز اصلی نمی‌تواند با رمز اضطراری یکسان باشد")
            }
        }
        val newPinSalt = CipherEngine.randomBytes(16)
        val newEncSalt = CipherEngine.randomBytes(16)
        val newVaultKey = CipherEngine.deriveVaultKeyFromPin(newPin, newEncSalt)

        pinSalt = newPinSalt
        pinHash = CipherEngine.hashPin(newPin, newPinSalt)
        encSalt = newEncSalt
        failedAttempts = 0
        lockoutUntilMs = 0L

        activeVaultKey?.fill(0)
        activeVaultKey = newVaultKey

        persistAuthHeader()
        persistVault()
    }

    @Synchronized
    fun setPanicPin(newPanicPin: String?) {
        if (newPanicPin.isNullOrBlank()) {
            panicSalt = null
            panicHash = null
            panicHashVersion = 2
        } else {
            require(newPanicPin.length >= 4 && newPanicPin.all { it in '0'..'9' }) {
                "رمز اضطراری باید حداقل ۴ رقم عددی باشد"
            }
            val uSalt = pinSalt
            val uHash = pinHash
            if (uSalt != null && uHash != null && CipherEngine.verifyPin(newPanicPin, uSalt, uHash)) {
                throw IllegalArgumentException("رمز اضطراری نمی‌تواند با رمز اصلی یکسان باشد")
            }
            val salt = CipherEngine.randomBytes(16)
            panicSalt = salt
            panicHash = CipherEngine.hashPin(newPanicPin, salt)
            panicHashVersion = 2
        }
        persistAuthHeader()
    }

    fun getOrCreateIdentity(): IdentityKeyPair {
        ensureIdentityPair()
        return identityPair!!
    }

    fun rotateIdentityKey(): IdentityKeyPair {
        identityPair?.privateKey?.fill(0)
        val pair = CipherEngine.generateX25519KeyPair()
        identityPair = pair
        persistVault()
        return pair
    }

    fun getContacts(): List<SyncedContact> = contacts.toList()

    fun addX25519Contact(name: String, peerPublicKey: ByteArray): SyncedContact {
        val id = getOrCreateIdentity()
        val (rootKey, role) = CipherEngine.deriveX25519SharedKeyWithRole(
            myPrivateKey = id.privateKey,
            myPublicKey = id.publicKey,
            peerPublicKey = peerPublicKey
        )
        return try {
            createRatchetedContact(name, rootKey, role, SyncMethod.X25519)
        } finally {
            rootKey.fill(0)
        }
    }

    fun addDirectKeyContact(name: String, sharedKey: ByteArray, isCreator: Boolean = true): SyncedContact {
        require(sharedKey.size == 32) { "کلید مشترک نامعتبر است" }
        val role = if (isCreator) 0 else 1
        return createRatchetedContact(name, sharedKey, role, SyncMethod.DIRECT_KEY)
    }

    fun addPassphraseContact(name: String, passphrase: String, roomTag: String): SyncedContact {
        val rootKey = CipherEngine.derivePassphraseKey(passphrase, roomTag)
        return try {
            createRatchetedContact(name, rootKey, role = -1, method = SyncMethod.PASSPHRASE)
        } finally {
            rootKey.fill(0)
        }
    }

    private fun createRatchetedContact(
        name: String,
        rootKey: ByteArray,
        role: Int,
        method: SyncMethod
    ): SyncedContact {
        val trimmedName = name.trim().ifEmpty { "مخاطب ${contacts.size + 1}" }
        val chains = CipherEngine.deriveInitialRatchetChains(rootKey, role)
        val safetyCode = CipherEngine.computeSafetyCode(rootKey)

        val contact = SyncedContact(
            id = UUID.randomUUID().toString(),
            name = trimmedName,
            sendChainKey = chains.sendChainKey,
            recvChainKey = chains.recvChainKey,
            sendCounter = 0,
            recvCounter = 0,
            skippedRecvKeys = linkedMapOf(),
            sentSalts = mutableListOf(),
            syncMethod = method,
            safetyCode = safetyCode,
            createdAt = System.currentTimeMillis()
        )
        contacts.add(0, contact)
        persistVault()
        return contact
    }

    fun deleteContact(contactId: String) {
        val removed = contacts.filter { it.id == contactId }
        removed.forEach { it.zeroSensitiveMemory() }
        contacts.removeAll { it.id == contactId }
        persistVault()
    }

    /**
     * Encrypts plaintext using the contact's Forward-Secrecy send ratchet chain,
     * immediately advancing and destroying the used chain/message key.
     * Returns raw wire bytes so UI format toggles can re-encode the same message without
     * unnecessarily advancing the ratchet multiple times.
     */
    fun encryptRawForContact(contactId: String, plaintext: String): ByteArray {
        val idx = contacts.indexOfFirst { it.id == contactId }
        require(idx >= 0) { "مخاطب یافت نشد" }
        val contact = contacts[idx]

        val step = CipherEngine.ratchetStep(contact.sendChainKey)
        return try {
            val wire = CipherEngine.encrypt(plaintext, step.messageKey)
            // Forward Secrecy: immediately destroy previous send chain key & advance
            contact.sendChainKey.fill(0)
            val updatedSalts = contact.sentSalts.toMutableList()
            val saltTag = TextCodec.encodeBase64Url(wire.copyOfRange(0, 16))
            updatedSalts.add(saltTag)
            while (updatedSalts.size > MAX_SENT_SALTS) updatedSalts.removeAt(0)

            contacts[idx] = contact.copy(
                sendChainKey = step.nextChainKey,
                sendCounter = contact.sendCounter + 1,
                sentSalts = updatedSalts
            )
            persistVault()
            wire
        } finally {
            step.messageKey.fill(0)
        }
    }

    fun encryptForContact(contact: SyncedContact, plaintext: String, format: EncodingFormat): String {
        val wire = encryptRawForContact(contact.id, plaintext)
        return TextCodec.encode(wire, format)
    }

    /**
     * Auto-detects encoding format (Persian words, Persian letters, or Base64URL)
     * and attempts Forward-Secrecy decryption across all synced contacts (handling
     * out-of-order and dropped SMSes up to MAX_SKIP = 64 steps ahead).
     */
    fun decryptAuto(encodedInput: String, preferredContactId: String? = null): DecryptedMessageResult? {
        val decoded = TextCodec.decodeAuto(encodedInput) ?: return null
        val (wireBytes, format) = decoded
        if (wireBytes.size < 33) return null

        val saltTag = TextCodec.encodeBase64Url(wireBytes.copyOfRange(0, 16))

        val orderedIndices = contacts.indices.sortedByDescending { contacts[it].id == preferredContactId }

        for (idx in orderedIndices) {
            val contact = contacts[idx]

            // Prevent self-replay in symmetric passphrase mode
            if (contact.sentSalts.contains(saltTag)) {
                continue
            }

            // 1) Try cached out-of-order skipped message keys first
            var matchedSkippedKeyId: Int? = null
            var decryptedPlain: String? = null
            for ((msgNum, skippedKey) in contact.skippedRecvKeys) {
                val attempt = CipherEngine.decrypt(wireBytes, skippedKey)
                if (attempt != null) {
                    matchedSkippedKeyId = msgNum
                    decryptedPlain = attempt
                    break
                }
            }
            if (matchedSkippedKeyId != null && decryptedPlain != null) {
                contact.skippedRecvKeys.remove(matchedSkippedKeyId)?.fill(0)
                persistVault()
                return DecryptedMessageResult(
                    plaintext = decryptedPlain,
                    contact = contact,
                    detectedFormat = format
                )
            }

            // 2) Trial-advance a temporary copy of recvChainKey up to MAX_SKIP steps ahead
            var tmpChain = contact.recvChainKey.copyOf()
            val newlySkipped = ArrayList<Pair<Int, ByteArray>>()
            var matchedStepOffset = -1
            var matchedNextChain: ByteArray? = null

            try {
                for (offset in 0 until MAX_SKIP) {
                    val step = CipherEngine.ratchetStep(tmpChain)
                    val attempt = CipherEngine.decrypt(wireBytes, step.messageKey)
                    if (attempt != null) {
                        decryptedPlain = attempt
                        matchedStepOffset = offset
                        matchedNextChain = step.nextChainKey
                        step.messageKey.fill(0)
                        break
                    } else {
                        newlySkipped.add((contact.recvCounter + offset) to step.messageKey)
                        tmpChain.fill(0)
                        tmpChain = step.nextChainKey
                    }
                }
            } finally {
                tmpChain.fill(0)
            }

            if (matchedStepOffset >= 0 && matchedNextChain != null && decryptedPlain != null) {
                // Permanently advance recvChainKey & destroy old chain key (Forward Secrecy!)
                contact.recvChainKey.fill(0)
                val updatedSkipped = LinkedHashMap<Int, ByteArray>(contact.skippedRecvKeys)
                for ((num, keyBytes) in newlySkipped) {
                    updatedSkipped[num] = keyBytes
                }
                while (updatedSkipped.size > MAX_SKIPPED_CACHE) {
                    val oldestKey = updatedSkipped.keys.first()
                    updatedSkipped.remove(oldestKey)?.fill(0)
                }

                val updatedContact = contact.copy(
                    recvChainKey = matchedNextChain,
                    recvCounter = contact.recvCounter + matchedStepOffset + 1,
                    skippedRecvKeys = updatedSkipped
                )
                contacts[idx] = updatedContact
                persistVault()
                return DecryptedMessageResult(
                    plaintext = decryptedPlain,
                    contact = updatedContact,
                    detectedFormat = format
                )
            } else {
                // Failed match: zero all temporary candidate keys
                newlySkipped.forEach { it.second.fill(0) }
            }
        }
        return null
    }

    /**
     * Full factory wipe: zeroes RAM and cryptographically erases files + Android Keystore master key.
     */
    fun wipeAllCompletely() {
        lockAndClearMemory()
        pinSalt = null
        pinHash = null
        encSalt = null
        panicSalt = null
        panicHash = null
        failedAttempts = 0
        lockoutUntilMs = 0L
        decoyMode = false
        isLegacyV1Pending = false
        hasSeenWelcome = false
        store.wipeAllAndDeleteKeystoreKey()
    }

    /**
     * Panic PIN cryptographic wipe:
     * 1. Zeroes all keys in RAM.
     * 2. Deletes calc_state.dat AND deletes the old Android Keystore master key (making all
     *    previous flash blocks permanently unrecoverable).
     * 3. Writes a decoy calc_prefs.dat under a brand-new Keystore key with decoyMode=true so
     *    first-run PIN setup can never be re-triggered.
     */
    private fun wipeVaultKeepDecoy() {
        lockAndClearMemory()
        panicSalt = null
        panicHash = null
        failedAttempts = 0
        lockoutUntilMs = 0L
        isLegacyV1Pending = false
        decoyMode = true
        pinSalt = CipherEngine.randomBytes(16)
        pinHash = CipherEngine.randomBytes(32)
        encSalt = CipherEngine.randomBytes(16)
        hasSeenWelcome = true

        val decoyHeader = serializeAuthHeader().toByteArray(Charsets.UTF_8)
        try {
            store.cryptographicPanicReset(decoyHeader)
        } finally {
            decoyHeader.fill(0)
        }
    }

    private fun recordFailedAttempt(nowMs: Long) {
        failedAttempts++
        if (failedAttempts >= RATE_LIMIT_THRESHOLD) {
            val exponent = (failedAttempts - RATE_LIMIT_THRESHOLD).coerceAtMost(6)
            val delaySeconds = when (exponent) {
                0 -> 30L
                1 -> 60L
                2 -> 120L
                3 -> 300L
                4 -> 900L
                else -> 1800L
            }
            lockoutUntilMs = nowMs + (delaySeconds * 1000L)
        }
        if (!isLegacyV1Pending) {
            persistAuthHeader()
        }
    }

    private fun ensureIdentityPair() {
        if (identityPair == null) {
            identityPair = CipherEngine.generateX25519KeyPair()
            persistVault()
        }
    }

    private fun serializeAuthHeader(): String {
        val obj = JSONObject()
        obj.put("v", 2)
        pinSalt?.let { obj.put("ps", TextCodec.encodeBase64Url(it)) }
        pinHash?.let { obj.put("ph", TextCodec.encodeBase64Url(it)) }
        encSalt?.let { obj.put("es", TextCodec.encodeBase64Url(it)) }
        panicSalt?.let { obj.put("ds", TextCodec.encodeBase64Url(it)) }
        panicHash?.let { obj.put("dh", TextCodec.encodeBase64Url(it)) }
        obj.put("fa", failedAttempts)
        obj.put("lu", lockoutUntilMs)
        obj.put("dm", decoyMode)
        obj.put("dv", panicHashVersion)
        return obj.toString()
    }

    private fun persistAuthHeader() {
        val bytes = serializeAuthHeader().toByteArray(Charsets.UTF_8)
        try {
            store.writeAuthHeader(bytes)
        } finally {
            bytes.fill(0)
        }
    }

    private fun persistVault() {
        val vaultKey = activeVaultKey ?: return
        val root = JSONObject()
        root.put("v", 2)
        identityPair?.let {
            root.put("ik_priv", TextCodec.encodeBase64Url(it.privateKey))
            root.put("ik_pub", TextCodec.encodeBase64Url(it.publicKey))
        }
        root.put("fmt", defaultFormat.name)
        root.put("seen", hasSeenWelcome)

        val arr = JSONArray()
        for (c in contacts) {
            val obj = JSONObject()
            obj.put("id", c.id)
            obj.put("n", c.name)
            obj.put("sk", TextCodec.encodeBase64Url(c.sendChainKey))
            obj.put("rk", TextCodec.encodeBase64Url(c.recvChainKey))
            obj.put("sc", c.sendCounter)
            obj.put("rc", c.recvCounter)
            obj.put("m", c.syncMethod.name)
            obj.put("s", c.safetyCode)
            obj.put("t", c.createdAt)

            val skipObj = JSONObject()
            for ((num, keyBytes) in c.skippedRecvKeys) {
                skipObj.put(num.toString(), TextCodec.encodeBase64Url(keyBytes))
            }
            obj.put("skip", skipObj)

            val saltsArr = JSONArray()
            for (s in c.sentSalts) saltsArr.put(s)
            obj.put("ss", saltsArr)

            arr.put(obj)
        }
        root.put("c", arr)

        val bytes = root.toString().toByteArray(Charsets.UTF_8)
        try {
            store.writeVaultDoubleEncrypted(bytes, vaultKey)
        } finally {
            bytes.fill(0)
        }
    }

    private fun loadAuthHeaderOnly() {
        val headerBytes = store.readAuthHeader()
        if (headerBytes != null) {
            try {
                val root = JSONObject(String(headerBytes, Charsets.UTF_8))
                pinSalt = root.optString("ps").takeIf { it.isNotEmpty() }?.let { TextCodec.decodeBase64Url(it) }
                pinHash = root.optString("ph").takeIf { it.isNotEmpty() }?.let { TextCodec.decodeBase64Url(it) }
                encSalt = root.optString("es").takeIf { it.isNotEmpty() }?.let { TextCodec.decodeBase64Url(it) }
                panicSalt = root.optString("ds").takeIf { it.isNotEmpty() }?.let { TextCodec.decodeBase64Url(it) }
                panicHash = root.optString("dh").takeIf { it.isNotEmpty() }?.let { TextCodec.decodeBase64Url(it) }
                panicHashVersion = root.optInt("dv", 2)
                failedAttempts = root.optInt("fa", 0)
                lockoutUntilMs = root.optLong("lu", 0L)
                decoyMode = root.optBoolean("dm", false)
                isLegacyV1Pending = false
            } catch (_: Exception) {
                // Ignore corrupted header
            } finally {
                headerBytes.fill(0)
            }
            return
        }

        // Check for legacy v1.0 store (read ONLY PIN hashes without retaining keys in RAM)
        val legacyBytes = store.readLegacyV1Store() ?: return
        try {
            val root = JSONObject(String(legacyBytes, Charsets.UTF_8))
            pinSalt = root.optString("ps").takeIf { it.isNotEmpty() }?.let { TextCodec.decodeBase64Url(it) }
            pinHash = root.optString("ph").takeIf { it.isNotEmpty() }?.let { TextCodec.decodeBase64Url(it) }
            panicSalt = root.optString("ds").takeIf { it.isNotEmpty() }?.let { TextCodec.decodeBase64Url(it) }
            panicHash = root.optString("dh").takeIf { it.isNotEmpty() }?.let { TextCodec.decodeBase64Url(it) }
            panicHashVersion = 1
            isLegacyV1Pending = (pinHash != null && pinSalt != null)
        } catch (_: Exception) {
            // Ignore corrupted legacy store
        } finally {
            legacyBytes.fill(0)
        }
    }

    private fun migrateLegacyV1ToV2(verifiedPin: String) {
        val legacyBytes = store.readLegacyV1Store()
        val newPinSalt = CipherEngine.randomBytes(16)
        val newEncSalt = CipherEngine.randomBytes(16)
        val newVaultKey = CipherEngine.deriveVaultKeyFromPin(verifiedPin, newEncSalt)

        pinSalt = newPinSalt
        pinHash = CipherEngine.hashPin(verifiedPin, newPinSalt)
        encSalt = newEncSalt
        isLegacyV1Pending = false
        activeVaultKey?.fill(0)
        activeVaultKey = newVaultKey

        if (legacyBytes != null) {
            try {
                val root = JSONObject(String(legacyBytes, Charsets.UTF_8))
                val priv = root.optString("ik_priv").takeIf { it.isNotEmpty() }?.let { TextCodec.decodeBase64Url(it) }
                val pub = root.optString("ik_pub").takeIf { it.isNotEmpty() }?.let { TextCodec.decodeBase64Url(it) }
                if (priv != null && pub != null && priv.size == 32 && pub.size == 32) {
                    identityPair = IdentityKeyPair(priv, pub)
                }
                defaultFormat = runCatching {
                    EncodingFormat.valueOf(root.optString("fmt", EncodingFormat.PERSIAN_LETTERS.name))
                }.getOrDefault(EncodingFormat.PERSIAN_LETTERS)
                hasSeenWelcome = root.optBoolean("seen", false)

                contacts.clear()
                val arr = root.optJSONArray("c")
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        val obj = arr.getJSONObject(i)
                        val oldKey = TextCodec.decodeBase64Url(obj.getString("k")) ?: continue
                        val method = runCatching { SyncMethod.valueOf(obj.getString("m")) }
                            .getOrDefault(SyncMethod.DIRECT_KEY)
                        val chains = CipherEngine.deriveInitialRatchetChains(oldKey, role = -1)
                        contacts.add(
                            SyncedContact(
                                id = obj.getString("id"),
                                name = obj.getString("n"),
                                sendChainKey = chains.sendChainKey,
                                recvChainKey = chains.recvChainKey,
                                sendCounter = 0,
                                recvCounter = 0,
                                skippedRecvKeys = linkedMapOf(),
                                sentSalts = mutableListOf(),
                                syncMethod = method,
                                safetyCode = obj.optString("s", CipherEngine.computeSafetyCode(oldKey)),
                                createdAt = obj.optLong("t", System.currentTimeMillis())
                            )
                        )
                        oldKey.fill(0)
                    }
                }
            } catch (_: Exception) {
                // Best-effort migration
            } finally {
                legacyBytes.fill(0)
            }
        }
        ensureIdentityPair()
        persistAuthHeader()
        persistVault()
    }

    private fun loadVaultIntoMemory(vaultKey: ByteArray) {
        val bytes = store.readVaultDoubleEncrypted(vaultKey) ?: return
        try {
            val root = JSONObject(String(bytes, Charsets.UTF_8))
            val priv = root.optString("ik_priv").takeIf { it.isNotEmpty() }?.let { TextCodec.decodeBase64Url(it) }
            val pub = root.optString("ik_pub").takeIf { it.isNotEmpty() }?.let { TextCodec.decodeBase64Url(it) }
            if (priv != null && pub != null && priv.size == 32 && pub.size == 32) {
                identityPair = IdentityKeyPair(priv, pub)
            }

            defaultFormat = runCatching {
                EncodingFormat.valueOf(root.optString("fmt", EncodingFormat.PERSIAN_LETTERS.name))
            }.getOrDefault(EncodingFormat.PERSIAN_LETTERS)

            hasSeenWelcome = root.optBoolean("seen", false)

            contacts.forEach { it.zeroSensitiveMemory() }
            contacts.clear()
            val arr = root.optJSONArray("c")
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    val obj = arr.getJSONObject(i)
                    val sk = TextCodec.decodeBase64Url(obj.optString("sk")) ?: continue
                    val rk = TextCodec.decodeBase64Url(obj.optString("rk")) ?: continue
                    val method = runCatching { SyncMethod.valueOf(obj.getString("m")) }
                        .getOrDefault(SyncMethod.DIRECT_KEY)

                    val skipMap = LinkedHashMap<Int, ByteArray>()
                    val skipObj = obj.optJSONObject("skip")
                    if (skipObj != null) {
                        val keys = skipObj.keys()
                        while (keys.hasNext()) {
                            val kStr = keys.next()
                            val num = kStr.toIntOrNull() ?: continue
                            val kBytes = TextCodec.decodeBase64Url(skipObj.optString(kStr)) ?: continue
                            skipMap[num] = kBytes
                        }
                    }

                    val salts = mutableListOf<String>()
                    val saltsArr = obj.optJSONArray("ss")
                    if (saltsArr != null) {
                        for (j in 0 until saltsArr.length()) {
                            salts.add(saltsArr.getString(j))
                        }
                    }

                    contacts.add(
                        SyncedContact(
                            id = obj.getString("id"),
                            name = obj.getString("n"),
                            sendChainKey = sk,
                            recvChainKey = rk,
                            sendCounter = obj.optInt("sc", 0),
                            recvCounter = obj.optInt("rc", 0),
                            skippedRecvKeys = skipMap,
                            sentSalts = salts,
                            syncMethod = method,
                            safetyCode = obj.optString("s", ""),
                            createdAt = obj.optLong("t", System.currentTimeMillis())
                        )
                    )
                }
            }
        } catch (_: Exception) {
            // Corrupted vault safely ignored
        } finally {
            bytes.fill(0)
        }
    }
}
