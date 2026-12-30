package com.exact.calculator.core

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.zip.Deflater
import java.util.zip.Inflater

data class IdentityKeyPair(
    val privateKey: ByteArray,
    val publicKey: ByteArray
)

/**
 * High-assurance offline cryptographic engine:
 * - Key Exchange: X25519 (Curve25519 ECDH, RFC 7748) + canonical HKDF-SHA256 (RFC 5869)
 * - Authenticated Encryption: ChaCha20-Poly1305 (RFC 8439) with 128-bit CSPRNG per-message salt
 *   and HKDF-derived unique 256-bit message key + 96-bit nonce (zero cleartext metadata on wire)
 * - Password/PIN KDF: Argon2id (RFC 9106)
 * - Optional lossless raw DEFLATE compression for compact SMS payload size
 */
object CipherEngine {
    private const val SALT_LEN = 16
    private const val TAG_LEN = 16
    private const val MIN_WIRE_LEN = SALT_LEN + 1 + TAG_LEN
    private const val FLAG_RAW_UTF8: Byte = 0x01
    private const val FLAG_DEFLATE_UTF8: Byte = 0x02
    private const val MAX_DECOMPRESSED_BYTES = 65536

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
     * + canonical public-key-bound HKDF-SHA256.
     */
    fun deriveX25519SharedKey(
        myPrivateKey: ByteArray,
        myPublicKey: ByteArray,
        peerPublicKey: ByteArray
    ): ByteArray {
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

        // Canonical lexicographical order of public keys so both sides compute identical salt
        val cmp = compareUnsigned(myPublicKey, peerPublicKey)
        val salt = if (cmp <= 0) myPublicKey + peerPublicKey else peerPublicKey + myPublicKey

        return try {
            hkdfSha256(
                ikm = rawShared,
                salt = salt,
                info = "ec-x25519-root-v1".toByteArray(Charsets.UTF_8),
                length = 32
            )
        } finally {
            rawShared.fill(0)
        }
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
        gen.generateBytes(normPass.toByteArray(Charsets.UTF_8), out)
        return out
    }

    /**
     * Hashes a calculator unlock PIN with Argon2id + random 16-byte salt.
     */
    fun hashPin(pin: String, salt: ByteArray): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(2)
            .withMemoryAsKB(16384) // 16 MiB: fast (~60ms) on ARM64, strong against offline attacks
            .withParallelism(1)
            .withSalt(salt)
            .build()
        val gen = Argon2BytesGenerator()
        gen.init(params)
        val out = ByteArray(32)
        gen.generateBytes(pin.toByteArray(Charsets.UTF_8), out)
        return out
    }

    fun verifyPin(pin: String, salt: ByteArray, expectedHash: ByteArray): Boolean {
        val computed = hashPin(pin, salt)
        return try {
            MessageDigest.isEqual(computed, expectedHash)
        } finally {
            computed.fill(0)
        }
    }

    /**
     * Computes a human-readable 12-digit verification fingerprint (3 groups of 4 digits)
     * so two synced users can verify there is no MITM attack.
     */
    fun computeSafetyCode(sharedKey: ByteArray): String {
        val derived = hkdfSha256(
            ikm = sharedKey,
            salt = "ec-verify-v1".toByteArray(Charsets.UTF_8),
            info = "safety-code".toByteArray(Charsets.UTF_8),
            length = 6
        )
        val g1 = (((derived[0].toInt() and 0xFF) shl 8) or (derived[1].toInt() and 0xFF)) % 10000
        val g2 = (((derived[2].toInt() and 0xFF) shl 8) or (derived[3].toInt() and 0xFF)) % 10000
        val g3 = (((derived[4].toInt() and 0xFF) shl 8) or (derived[5].toInt() and 0xFF)) % 10000
        return String.format("%04d - %04d - %04d", g1, g2, g3)
    }

    /**
     * Encrypts plaintext into uniform random-looking wire bytes:
     * [16-byte CSPRNG salt] || [ChaCha20-Poly1305 ciphertext + 16-byte Poly1305 tag]
     */
    fun encrypt(plaintext: String, sharedKey: ByteArray): ByteArray {
        require(sharedKey.size == 32) { "Shared key must be 32 bytes" }

        val utf8 = plaintext.toByteArray(Charsets.UTF_8)
        val compressed = deflateRaw(utf8)
        val payload = if (compressed.size < utf8.size) {
            byteArrayOf(FLAG_DEFLATE_UTF8) + compressed
        } else {
            byteArrayOf(FLAG_RAW_UTF8) + utf8
        }

        val salt = randomBytes(SALT_LEN)
        val keyMaterial = hkdfSha256(
            ikm = sharedKey,
            salt = salt,
            info = "ec-chacha20poly1305-v1".toByteArray(Charsets.UTF_8),
            length = 44 // 32-byte key + 12-byte nonce
        )
        val msgKey = keyMaterial.copyOfRange(0, 32)
        val nonce = keyMaterial.copyOfRange(32, 44)
        val aad = salt + "ec-v1".toByteArray(Charsets.UTF_8)

        return try {
            val cipher = ChaCha20Poly1305()
            cipher.init(true, AEADParameters(KeyParameter(msgKey), TAG_LEN * 8, nonce, aad))
            val ctAndTag = ByteArray(cipher.getOutputSize(payload.size))
            val len1 = cipher.processBytes(payload, 0, payload.size, ctAndTag, 0)
            val len2 = cipher.doFinal(ctAndTag, len1)
            val actualCt = if (len1 + len2 == ctAndTag.size) ctAndTag else ctAndTag.copyOf(len1 + len2)
            salt + actualCt
        } finally {
            keyMaterial.fill(0)
            msgKey.fill(0)
            nonce.fill(0)
        }
    }

    /**
     * Authenticates and decrypts wire bytes using [sharedKey].
     * Returns null if authentication fails (wrong key or tampered message).
     */
    fun decrypt(wireBytes: ByteArray, sharedKey: ByteArray): String? {
        if (sharedKey.size != 32 || wireBytes.size < MIN_WIRE_LEN) return null

        val salt = wireBytes.copyOfRange(0, SALT_LEN)
        val ctAndTag = wireBytes.copyOfRange(SALT_LEN, wireBytes.size)
        val keyMaterial = hkdfSha256(
            ikm = sharedKey,
            salt = salt,
            info = "ec-chacha20poly1305-v1".toByteArray(Charsets.UTF_8),
            length = 44
        )
        val msgKey = keyMaterial.copyOfRange(0, 32)
        val nonce = keyMaterial.copyOfRange(32, 44)
        val aad = salt + "ec-v1".toByteArray(Charsets.UTF_8)

        return try {
            val cipher = ChaCha20Poly1305()
            cipher.init(false, AEADParameters(KeyParameter(msgKey), TAG_LEN * 8, nonce, aad))
            val plain = ByteArray(cipher.getOutputSize(ctAndTag.size))
            val len1 = cipher.processBytes(ctAndTag, 0, ctAndTag.size, plain, 0)
            val len2 = cipher.doFinal(plain, len1)
            val totalLen = len1 + len2
            if (totalLen < 1) return null

            val flag = plain[0]
            val body = plain.copyOfRange(1, totalLen)
            when (flag) {
                FLAG_RAW_UTF8 -> String(body, Charsets.UTF_8)
                FLAG_DEFLATE_UTF8 -> {
                    val inflated = inflateRaw(body) ?: return null
                    String(inflated, Charsets.UTF_8)
                }
                else -> null
            }
        } catch (_: Exception) {
            null
        } finally {
            keyMaterial.fill(0)
            msgKey.fill(0)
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
