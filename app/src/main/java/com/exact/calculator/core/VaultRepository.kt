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
    val sharedKey: ByteArray,
    val syncMethod: SyncMethod,
    val safetyCode: String,
    val createdAt: Long
)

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
 * Manages encrypted persistence of unlock PIN hash, optional panic wipe PIN hash,
 * X25519 identity keypair, and synced contacts.
 */
class VaultRepository(context: Context) {
    private val store = LocalStore(context.applicationContext)

    private var pinSalt: ByteArray? = null
    private var pinHash: ByteArray? = null
    private var panicSalt: ByteArray? = null
    private var panicHash: ByteArray? = null
    private var identityPair: IdentityKeyPair? = null
    private val contacts = mutableListOf<SyncedContact>()
    private var defaultFormat: EncodingFormat = EncodingFormat.PERSIAN_LETTERS
    private var hasSeenWelcome: Boolean = false

    init {
        loadFromStore()
    }

    fun isPinConfigured(): Boolean = pinHash != null && pinSalt != null

    fun hasPanicPin(): Boolean = panicHash != null && panicSalt != null

    fun shouldShowFirstRunWelcome(): Boolean = !hasSeenWelcome

    fun markWelcomeSeen() {
        if (!hasSeenWelcome) {
            hasSeenWelcome = true
            persist()
        }
    }

    fun getDefaultFormat(): EncodingFormat = defaultFormat

    fun setDefaultFormat(format: EncodingFormat) {
        defaultFormat = format
        persist()
    }

    /**
     * Checks an entered pure-digit expression when the user presses '=' on the calculator.
     * - If no PIN has ever been set and digits.length >= 4 -> registers it as the unlock PIN!
     * - If PIN is already set -> checks unlock PIN and optional panic PIN silently.
     */
    fun handleCalculatorEqualsPin(rawExpression: String): PinCheckResult {
        val cleaned = rawExpression.trim()
        if (cleaned.length < 4 || !cleaned.all { it in '0'..'9' }) {
            return PinCheckResult.NotPin
        }

        if (!isPinConfigured()) {
            val salt = CipherEngine.randomBytes(16)
            pinSalt = salt
            pinHash = CipherEngine.hashPin(cleaned, salt)
            ensureIdentityPair()
            hasSeenWelcome = false
            persist()
            return PinCheckResult.UnlockedFirstSetup
        }

        val pSalt = panicSalt
        val pHash = panicHash
        if (pSalt != null && pHash != null && CipherEngine.verifyPin(cleaned, pSalt, pHash)) {
            wipeVaultKeepDecoy()
            return PinCheckResult.PanicWiped
        }

        val uSalt = pinSalt!!
        val uHash = pinHash!!
        return if (CipherEngine.verifyPin(cleaned, uSalt, uHash)) {
            ensureIdentityPair()
            PinCheckResult.Unlocked
        } else {
            PinCheckResult.NotPin
        }
    }

    fun changePin(newPin: String) {
        require(newPin.length >= 4 && newPin.all { it in '0'..'9' }) {
            "رمز باید حداقل ۴ رقم عددی باشد"
        }
        val salt = CipherEngine.randomBytes(16)
        pinSalt = salt
        pinHash = CipherEngine.hashPin(newPin, salt)
        persist()
    }

    fun setPanicPin(newPanicPin: String?) {
        if (newPanicPin.isNullOrBlank()) {
            panicSalt = null
            panicHash = null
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
        }
        persist()
    }

    fun getOrCreateIdentity(): IdentityKeyPair {
        ensureIdentityPair()
        return identityPair!!
    }

    fun rotateIdentityKey(): IdentityKeyPair {
        val pair = CipherEngine.generateX25519KeyPair()
        identityPair = pair
        persist()
        return pair
    }

    fun getContacts(): List<SyncedContact> = contacts.toList()

    fun addX25519Contact(name: String, peerPublicKey: ByteArray): SyncedContact {
        val id = getOrCreateIdentity()
        val sharedKey = CipherEngine.deriveX25519SharedKey(
            myPrivateKey = id.privateKey,
            myPublicKey = id.publicKey,
            peerPublicKey = peerPublicKey
        )
        return saveContact(name, sharedKey, SyncMethod.X25519)
    }

    fun addDirectKeyContact(name: String, sharedKey: ByteArray): SyncedContact {
        require(sharedKey.size == 32) { "کلید مشترک نامعتبر است" }
        return saveContact(name, sharedKey.copyOf(), SyncMethod.DIRECT_KEY)
    }

    fun addPassphraseContact(name: String, passphrase: String, roomTag: String): SyncedContact {
        val sharedKey = CipherEngine.derivePassphraseKey(passphrase, roomTag)
        return saveContact(name, sharedKey, SyncMethod.PASSPHRASE)
    }

    private fun saveContact(name: String, sharedKey: ByteArray, method: SyncMethod): SyncedContact {
        val trimmedName = name.trim().ifEmpty { "مخاطب ${contacts.size + 1}" }
        val contact = SyncedContact(
            id = UUID.randomUUID().toString(),
            name = trimmedName,
            sharedKey = sharedKey,
            syncMethod = method,
            safetyCode = CipherEngine.computeSafetyCode(sharedKey),
            createdAt = System.currentTimeMillis()
        )
        contacts.add(0, contact)
        persist()
        return contact
    }

    fun deleteContact(contactId: String) {
        val removed = contacts.filter { it.id == contactId }
        removed.forEach { it.sharedKey.fill(0) }
        contacts.removeAll { it.id == contactId }
        persist()
    }

    fun encryptForContact(contact: SyncedContact, plaintext: String, format: EncodingFormat): String {
        val wire = CipherEngine.encrypt(plaintext, contact.sharedKey)
        return TextCodec.encode(wire, format)
    }

    /**
     * Auto-detects encoding format (Persian words, Persian letters, or Base64URL)
     * and tries decrypting with preferred contact first, then all synced contacts.
     * Zero metadata leaks on the wire!
     */
    fun decryptAuto(encodedInput: String, preferredContactId: String? = null): DecryptedMessageResult? {
        val decoded = TextCodec.decodeAuto(encodedInput) ?: return null
        val (wireBytes, format) = decoded

        val ordered = if (preferredContactId != null) {
            val pref = contacts.filter { it.id == preferredContactId }
            val rest = contacts.filter { it.id != preferredContactId }
            pref + rest
        } else {
            contacts
        }

        for (contact in ordered) {
            val plain = CipherEngine.decrypt(wireBytes, contact.sharedKey)
            if (plain != null) {
                return DecryptedMessageResult(
                    plaintext = plain,
                    contact = contact,
                    detectedFormat = format
                )
            }
        }
        return null
    }

    /**
     * Full panic wipe: zeroes and deletes all contacts, identity keys, and panic PIN,
     * leaving the calculator behaving normally (keeping only a fresh empty state or full wipe).
     */
    fun wipeAllCompletely() {
        contacts.forEach { it.sharedKey.fill(0) }
        contacts.clear()
        identityPair?.privateKey?.fill(0)
        identityPair = null
        pinSalt = null
        pinHash = null
        panicSalt = null
        panicHash = null
        hasSeenWelcome = false
        store.wipeAll()
    }

    private fun wipeVaultKeepDecoy() {
        // On panic PIN entry: destroy all contacts, identity keys, and panic PIN,
        // and replace unlock PIN with unmatchable random hash so nobody can even re-trigger setup!
        contacts.forEach { it.sharedKey.fill(0) }
        contacts.clear()
        identityPair?.privateKey?.fill(0)
        identityPair = null
        panicSalt = null
        panicHash = null
        pinSalt = CipherEngine.randomBytes(16)
        pinHash = CipherEngine.randomBytes(32)
        hasSeenWelcome = true
        persist()
    }

    private fun ensureIdentityPair() {
        if (identityPair == null) {
            identityPair = CipherEngine.generateX25519KeyPair()
            persist()
        }
    }

    private fun persist() {
        val root = JSONObject()
        pinSalt?.let { root.put("ps", TextCodec.encodeBase64Url(it)) }
        pinHash?.let { root.put("ph", TextCodec.encodeBase64Url(it)) }
        panicSalt?.let { root.put("ds", TextCodec.encodeBase64Url(it)) }
        panicHash?.let { root.put("dh", TextCodec.encodeBase64Url(it)) }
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
            obj.put("k", TextCodec.encodeBase64Url(c.sharedKey))
            obj.put("m", c.syncMethod.name)
            obj.put("s", c.safetyCode)
            obj.put("t", c.createdAt)
            arr.put(obj)
        }
        root.put("c", arr)

        store.writeEncrypted(root.toString().toByteArray(Charsets.UTF_8))
    }

    private fun loadFromStore() {
        val bytes = store.readEncrypted() ?: return
        try {
            val root = JSONObject(String(bytes, Charsets.UTF_8))
            pinSalt = root.optString("ps").takeIf { it.isNotEmpty() }?.let { TextCodec.decodeBase64Url(it) }
            pinHash = root.optString("ph").takeIf { it.isNotEmpty() }?.let { TextCodec.decodeBase64Url(it) }
            panicSalt = root.optString("ds").takeIf { it.isNotEmpty() }?.let { TextCodec.decodeBase64Url(it) }
            panicHash = root.optString("dh").takeIf { it.isNotEmpty() }?.let { TextCodec.decodeBase64Url(it) }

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
                    val key = TextCodec.decodeBase64Url(obj.getString("k")) ?: continue
                    val method = runCatching { SyncMethod.valueOf(obj.getString("m")) }
                        .getOrDefault(SyncMethod.DIRECT_KEY)
                    contacts.add(
                        SyncedContact(
                            id = obj.getString("id"),
                            name = obj.getString("n"),
                            sharedKey = key,
                            syncMethod = method,
                            safetyCode = obj.optString("s", CipherEngine.computeSafetyCode(key)),
                            createdAt = obj.optLong("t", System.currentTimeMillis())
                        )
                    )
                }
            }
        } catch (_: Exception) {
            // Corrupted store ignored safely
        }
    }
}
