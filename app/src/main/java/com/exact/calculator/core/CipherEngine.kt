package com.exact.calculator.core

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.zip.Deflater
import java.util.zip.Inflater

data class IdentityKeyPair(
    val privateKey: ByteArray,
    val publicKey: ByteArray
)

data class RatchetStep(
    val messageKey: ByteArray,
    val nextChainKey: ByteArray
)

data class InitialRatchetChains(
    val sendChainKey: ByteArray,
    val recvChainKey: ByteArray
)

/**
 * High-assurance offline cryptographic engine:
 * - Key Exchange: X25519 (Curve25519 ECDH, RFC 7748) + canonical HKDF-SHA256 (RFC 5869)
 * - Forward Secrecy: Signal-style symmetric HMAC-SHA256 KDF chain ratchet (separate directional
 *   send/receive chains; old chain keys and message keys are immediately zeroed and destroyed)
 * - Authenticated Encryption: ChaCha20-Poly1305 (RFC 8439) with 128-bit CSPRNG per-message salt
 *   and HKDF-derived unique 256-bit message key + 96-bit nonce (zero cleartext metadata on wire)
 * - Password/PIN KDF: Argon2id (RFC 9106)
 * - PIN-bound local vault encryption: ChaCha20-Poly1305 wrapping before Android Keystore AES-256-GCM
 */
object CipherEngine {
    private const val SALT_LEN = 16
    private const val TAG_LEN = 16
    private const val MIN_WIRE_LEN = SALT_LEN + 1 + TAG_LEN
    private const val FLAG_RAW_UTF8: Byte = 0x01
    private const val FLAG_DEFLATE_UTF8: Byte = 0x02
    private const val MAX_DECOMPRESSED_BYTES = 65536
    private const val VAULT_NONCE_LEN = 12
    private val SAFETY_MOD = BigInteger.TEN.pow(12)

    private val random = SecureRandom()

    fun randomBytes(size: Int): ByteArray = ByteArray(size).also { random.nextBytes(it) }

    fun generateX25519KeyPair(): IdentityKeyPair {
        val priv = X25519PrivateKeyParameters(random)
        val pub = priv.generatePublicKey()
        return IdentityKeyPair(
            privateKey = priv.encoded,
            publicKey = pub.encoded
        )
    }

    /**
     * Derives an identical 256-bit shared root key on both devices using X25519 ECDH
     * + canonical public-key-bound HKDF-SHA256, along with deterministic directional role (0 or 1).
     */
    fun deriveX25519SharedKeyWithRole(
        myPrivateKey: ByteArray,
        myPublicKey: ByteArray,
        peerPublicKey: ByteArray
    ): Pair<ByteArray, Int> {
        require(myPrivateKey.size == 32 && myPublicKey.size == 32 && peerPublicKey.size == 32) {
            "X25519 keys must be 32 bytes"
        }
        val privParams = X25519PrivateKeyParameters(myPrivateKey, 0)
        val peerPubParams = X25519PublicKeyParameters(peerPublicKey, 0)

        val agreement = X25519Agreement()
        agreement.init(privParams)
        val rawShared = ByteArray(agreement.agreementSize)
        agreement.calculateAgreement(peerPubParams, rawShared, 0)

        // RFC 7748: Reject all-zero shared secret from low-order points
        var nonZero = 0
        for (b in rawShared) nonZero = nonZero or (b.toInt() and 0xFF)
        require(nonZero != 0) { "Invalid low-order peer public key" }

        // Canonical lexicographical order of public keys determines salt & directional role
        val cmp = compareUnsigned(myPublicKey, peerPublicKey)
        val salt = if (cmp <= 0) myPublicKey + peerPublicKey else peerPublicKey + myPublicKey
        val role = if (cmp < 0) 0 else if (cmp > 0) 1 else -1

        val rootKey = try {
            hkdfSha256(
                ikm = rawShared,
                salt = salt,
                info = "ec-x25519-root-v1".toByteArray(Charsets.UTF_8),
                length = 32
            )
        } finally {
            rawShared.fill(0)
        }
        return rootKey to role
    }

    fun deriveX25519SharedKey(
        myPrivateKey: ByteArray,
        myPublicKey: ByteArray,
        peerPublicKey: ByteArray
    ): ByteArray = deriveX25519SharedKeyWithRole(myPrivateKey, myPublicKey, peerPublicKey).first

    /**
     * Derives initial directional Forward-Secrecy ratchet chains from a 32-byte root key.
     * - role == 0: send = chain0, recv = chain1
     * - role == 1: send = chain1, recv = chain0
     * - role == -1 (symmetric passphrase): both start from chainSym (send/recv advance independently)
     */
    fun deriveInitialRatchetChains(rootKey: ByteArray, role: Int): InitialRatchetChains {
        require(rootKey.size == 32) { "Root key must be 32 bytes" }
        val salt = "ec-fs-ratchet-v2".toByteArray(Charsets.UTF_8)
        return when (role) {
            0 -> InitialRatchetChains(
                sendChainKey = hkdfSha256(rootKey, salt, "chain-0".toByteArray(Charsets.UTF_8), 32),
                recvChainKey = hkdfSha256(rootKey, salt, "chain-1".toByteArray(Charsets.UTF_8), 32)
            )
            1 -> InitialRatchetChains(
                sendChainKey = hkdfSha256(rootKey, salt, "chain-1".toByteArray(Charsets.UTF_8), 32),
                recvChainKey = hkdfSha256(rootKey, salt, "chain-0".toByteArray(Charsets.UTF_8), 32)
            )
            else -> {
                val sym = hkdfSha256(rootKey, salt, "chain-sym".toByteArray(Charsets.UTF_8), 32)
                InitialRatchetChains(
                    sendChainKey = sym.copyOf(),
                    recvChainKey = sym
                )
            }
        }
    }

    /**
     * Advances a 32-byte symmetric KDF ratchet chain by one step using one-way HMAC-SHA256:
     *   messageKey   = HMAC-SHA256(chainKey, 0x01)
     *   nextChainKey = HMAC-SHA256(chainKey, 0x02)
     */
    fun ratchetStep(chainKey: ByteArray): RatchetStep {
        require(chainKey.size == 32) { "Chain key must be 32 bytes" }
        val msgKey = hmacSha256(chainKey, byteArrayOf(0x01))
        val nextChain = hmacSha256(chainKey, byteArrayOf(0x02))
        return RatchetStep(messageKey = msgKey, nextChainKey = nextChain)
    }

    /**
     * Derives a 256-bit shared key from a mutually agreed secret passphrase using Argon2id.
     */
    fun derivePassphraseKey(passphrase: String, contextTag: String = ""): ByteArray {
        val normPass = passphrase.trim()
        require(normPass.isNotEmpty()) { "Passphrase cannot be empty" }
        val saltInput = "ec-argon2id-sync-v1:${contextTag.trim().lowercase()}"
        val salt = MessageDigest.getInstance("SHA-256").digest(saltInput.toByteArray(Charsets.UTF_8))

        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(3)
            .withMemoryAsKB(32768) // 32 MiB memory-hard
            .withParallelism(1)
            .withSalt(salt)
            .build()

        val gen = Argon2BytesGenerator()
        gen.init(params)
        val out = ByteArray(32)
        val passBytes = normPass.toByteArray(Charsets.UTF_8)
        return try {
            gen.generateBytes(passBytes, out)
            out
        } finally {
            passBytes.fill(0)
        }
    }

    /**
     * Hashes a calculator unlock PIN (or derives a PIN-bound vault encryption key)
     * with Argon2id (32 MiB, 3 iterations) + random 16-byte salt.
     */
    fun hashPin(pin: String, salt: ByteArray): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(3)
            .withMemoryAsKB(32768)
            .withParallelism(1)
            .withSalt(salt)
            .build()
        val gen = Argon2BytesGenerator()
        gen.init(params)
        val out = ByteArray(32)
        val pinBytes = pin.toByteArray(Charsets.UTF_8)
        return try {
            gen.generateBytes(pinBytes, out)
            out
        } finally {
            pinBytes.fill(0)
        }
    }

    /**
     * Legacy v1 PIN hash (16 MiB, 2 iterations) kept solely for seamless one-time migration.
     */
    fun hashPinLegacyV1(pin: String, salt: ByteArray): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(2)
            .withMemoryAsKB(16384)
            .withParallelism(1)
            .withSalt(salt)
            .build()
        val gen = Argon2BytesGenerator()
        gen.init(params)
        val out = ByteArray(32)
        val pinBytes = pin.toByteArray(Charsets.UTF_8)
        return try {
            gen.generateBytes(pinBytes, out)
            out
        } finally {
            pinBytes.fill(0)
        }
    }

    /**
     * Derives a 256-bit vault encryption key from the user's Calculator PIN with domain separation.
     */
    fun deriveVaultKeyFromPin(pin: String, encSalt: ByteArray): ByteArray {
        val domainPin = "ec-vault-key-v2:$pin"
        return hashPin(domainPin, encSalt)
    }

    fun verifyPin(pin: String, salt: ByteArray, expectedHash: ByteArray): Boolean {
        val computed = hashPin(pin, salt)
        return try {
            MessageDigest.isEqual(computed, expectedHash)
        } finally {
            computed.fill(0)
        }
    }

    fun verifyPinLegacyV1(pin: String, salt: ByteArray, expectedHash: ByteArray): Boolean {
        val computed = hashPinLegacyV1(pin, salt)
        return try {
            MessageDigest.isEqual(computed, expectedHash)
        } finally {
            computed.fill(0)
        }
    }

    /**
     * Encrypts arbitrary local vault bytes with a PIN-derived 256-bit key using ChaCha20-Poly1305.
     * Format: [12-byte random nonce] || [ciphertext + 16-byte Poly1305 tag]
     */
    fun encryptVaultBlob(plaintext: ByteArray, vaultKey: ByteArray): ByteArray {
        require(vaultKey.size == 32) { "Vault key must be 32 bytes" }
        val nonce = randomBytes(VAULT_NONCE_LEN)
        val aad = "ec-local-vault-v2".toByteArray(Charsets.UTF_8)
        val cipher = ChaCha20Poly1305()
        cipher.init(true, AEADParameters(KeyParameter(vaultKey), TAG_LEN * 8, nonce, aad))
        val out = ByteArray(cipher.getOutputSize(plaintext.size))
        val l1 = cipher.processBytes(plaintext, 0, plaintext.size, out, 0)
        val l2 = cipher.doFinal(out, l1)
        val ct = if (l1 + l2 == out.size) out else out.copyOf(l1 + l2)
        return nonce + ct
    }

    /**
     * Decrypts a PIN-bound local vault blob. Returns null if PIN key is wrong or tampered.
     */
    fun decryptVaultBlob(blob: ByteArray, vaultKey: ByteArray): ByteArray? {
        if (vaultKey.size != 32 || blob.size <= VAULT_NONCE_LEN + TAG_LEN) return null
        val nonce = blob.copyOfRange(0, VAULT_NONCE_LEN)
        val ct = blob.copyOfRange(VAULT_NONCE_LEN, blob.size)
        val aad = "ec-local-vault-v2".toByteArray(Charsets.UTF_8)
        return try {
            val cipher = ChaCha20Poly1305()
            cipher.init(false, AEADParameters(KeyParameter(vaultKey), TAG_LEN * 8, nonce, aad))
            val plain = ByteArray(cipher.getOutputSize(ct.size))
            val l1 = cipher.processBytes(ct, 0, ct.size, plain, 0)
            val l2 = cipher.doFinal(plain, l1)
            val total = l1 + l2
            if (total == plain.size) plain else plain.copyOf(total).also { plain.fill(0) }
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Computes a uniform, unbiased 12-digit verification fingerprint (3 groups of 4 digits)
     * using 128 derived bits reduced modulo 10^12 (bias < 2^-88).
     */
    fun computeSafetyCode(rootKey: ByteArray): String {
        val derived = hkdfSha256(
            ikm = rootKey,
            salt = "ec-verify-v2".toByteArray(Charsets.UTF_8),
            info = "safety-code".toByteArray(Charsets.UTF_8),
            length = 16
        )
        val value = BigInteger(1, derived).mod(SAFETY_MOD)
        derived.fill(0)
        val digits = value.toString().padStart(12, '0')
        return "${digits.substring(0, 4)} - ${digits.substring(4, 8)} - ${digits.substring(8, 12)}"
    }

    /**
     * Encrypts plaintext into uniform random-looking wire bytes:
     * [16-byte CSPRNG salt] || [ChaCha20-Poly1305 ciphertext + 16-byte Poly1305 tag]
     */
    fun encrypt(plaintext: String, messageKey: ByteArray): ByteArray {
        require(messageKey.size == 32) { "Message key must be 32 bytes" }

        val utf8 = plaintext.toByteArray(Charsets.UTF_8)
        val compressed = deflateRaw(utf8)
        val payload = if (compressed.size < utf8.size) {
            byteArrayOf(FLAG_DEFLATE_UTF8) + compressed
        } else {
            byteArrayOf(FLAG_RAW_UTF8) + utf8
        }

        val salt = randomBytes(SALT_LEN)
        val keyMaterial = hkdfSha256(
            ikm = messageKey,
            salt = salt,
            info = "ec-chacha20poly1305-v1".toByteArray(Charsets.UTF_8),
            length = 44 // 32-byte key + 12-byte nonce
        )
        val encKey = keyMaterial.copyOfRange(0, 32)
        val nonce = keyMaterial.copyOfRange(32, 44)
        val aad = salt + "ec-v1".toByteArray(Charsets.UTF_8)

        return try {
            val cipher = ChaCha20Poly1305()
            cipher.init(true, AEADParameters(KeyParameter(encKey), TAG_LEN * 8, nonce, aad))
            val ctAndTag = ByteArray(cipher.getOutputSize(payload.size))
            val len1 = cipher.processBytes(payload, 0, payload.size, ctAndTag, 0)
            val len2 = cipher.doFinal(ctAndTag, len1)
            val actualCt = if (len1 + len2 == ctAndTag.size) ctAndTag else ctAndTag.copyOf(len1 + len2)
            salt + actualCt
        } finally {
            utf8.fill(0)
            compressed.fill(0)
            payload.fill(0)
            keyMaterial.fill(0)
            encKey.fill(0)
            nonce.fill(0)
        }
    }

    /**
     * Authenticates and decrypts wire bytes using [messageKey].
     * Returns null if authentication fails (wrong key or tampered message).
     * Explicitly zeroes temporary plaintext/key buffers before returning.
     */
    fun decrypt(wireBytes: ByteArray, messageKey: ByteArray): String? {
        if (messageKey.size != 32 || wireBytes.size < MIN_WIRE_LEN) return null

        val salt = wireBytes.copyOfRange(0, SALT_LEN)
        val ctAndTag = wireBytes.copyOfRange(SALT_LEN, wireBytes.size)
        val keyMaterial = hkdfSha256(
            ikm = messageKey,
            salt = salt,
            info = "ec-chacha20poly1305-v1".toByteArray(Charsets.UTF_8),
            length = 44
        )
        val encKey = keyMaterial.copyOfRange(0, 32)
        val nonce = keyMaterial.copyOfRange(32, 44)
        val aad = salt + "ec-v1".toByteArray(Charsets.UTF_8)

        var plain: ByteArray? = null
        var body: ByteArray? = null
        var inflated: ByteArray? = null
        return try {
            val cipher = ChaCha20Poly1305()
            cipher.init(false, AEADParameters(KeyParameter(encKey), TAG_LEN * 8, nonce, aad))
            plain = ByteArray(cipher.getOutputSize(ctAndTag.size))
            val len1 = cipher.processBytes(ctAndTag, 0, ctAndTag.size, plain, 0)
            val len2 = cipher.doFinal(plain, len1)
            val totalLen = len1 + len2
            if (totalLen < 1) return null

            val flag = plain[0]
            body = plain.copyOfRange(1, totalLen)
            when (flag) {
                FLAG_RAW_UTF8 -> String(body, Charsets.UTF_8)
                FLAG_DEFLATE_UTF8 -> {
                    inflated = inflateRaw(body) ?: return null
                    String(inflated, Charsets.UTF_8)
                }
                else -> null
            }
        } catch (_: Exception) {
            null
        } finally {
            plain?.fill(0)
            body?.fill(0)
            inflated?.fill(0)
            keyMaterial.fill(0)
            encKey.fill(0)
            nonce.fill(0)
        }
    }

    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(ikm, salt, info))
        val out = ByteArray(length)
        hkdf.generateBytes(out, 0, length)
        return out
    }

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val hmac = HMac(SHA256Digest())
        hmac.init(KeyParameter(key))
        hmac.update(data, 0, data.size)
        val out = ByteArray(hmac.macSize)
        hmac.doFinal(out, 0)
        return out
    }

    private fun deflateRaw(input: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.BEST_COMPRESSION, true)
        return try {
            deflater.setInput(input)
            deflater.finish()
            val bos = ByteArrayOutputStream(input.size)
            val buf = ByteArray(512)
            while (!deflater.finished()) {
                val count = deflater.deflate(buf)
                if (count == 0) break
                bos.write(buf, 0, count)
            }
            bos.toByteArray()
        } finally {
            deflater.end()
        }
    }

    private fun inflateRaw(input: ByteArray): ByteArray? {
        val inflater = Inflater(true)
        return try {
            inflater.setInput(input)
            val bos = ByteArrayOutputStream(input.size * 2)
            val buf = ByteArray(512)
            var total = 0
            while (!inflater.finished()) {
                val count = inflater.inflate(buf)
                if (count == 0) {
                    if (inflater.needsInput() || inflater.needsDictionary()) break
                }
                total += count
                if (total > MAX_DECOMPRESSED_BYTES) return null
                bos.write(buf, 0, count)
            }
            bos.toByteArray()
        } catch (_: Exception) {
            null
        } finally {
            inflater.end()
        }
    }

    private fun compareUnsigned(a: ByteArray, b: ByteArray): Int {
        val minLen = minOf(a.size, b.size)
        for (i in 0 until minLen) {
            val av = a[i].toInt() and 0xFF
            val bv = b[i].toInt() and 0xFF
            if (av != bv) return av - bv
        }
        return a.size - b.size
    }
}
