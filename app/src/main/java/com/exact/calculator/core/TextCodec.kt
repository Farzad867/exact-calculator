package com.exact.calculator.core

import java.security.MessageDigest
import java.util.Base64

enum class EncodingFormat(val labelFa: String, val subtitleFa: String) {
    PERSIAN_LETTERS("حروف فارسی", "کوتاه • فقط الفبای فارسی"),
    PERSIAN_WORDS("کلمات فارسی", "شبیه متن عادی • ضدفیلتر"),
    COMPACT_LATIN("فشرده لاتین", "کوتاه‌ترین حالت (۱ پیامک)")
}

enum class SyncKeyType(val tagByte: Byte) {
    X25519_PUBLIC(0xA1.toByte()),
    DIRECT_SHARED(0xB2.toByte())
}

data class DecodedSyncPayload(
    val type: SyncKeyType,
    val keyBytes: ByteArray
)

/**
 * Encodes & decodes arbitrary binary ciphertexts and sync keys in:
 * 1. Persian Base32 (exact 32 standard Persian letters = 5 bits/char, zero padding)
 * 2. Persian Wordlist (256 everyday Persian words = 8 bits/word)
 * 3. URL-safe Base64 (no padding)
 *
 * Automatically detects the encoding format on decode and tolerates telecom/keyboard
 * Arabic-Persian character normalization (ي->ی, ك->ک, آ/أ/إ->ا, ة->ه) and extra whitespace.
 */
object TextCodec {
    // Exact 32 standard Persian alphabet letters (2^5 = 32)
    private const val PERSIAN_ALPHABET = "ابپتثجچحخدذرزژسشصضطظعغفقکگلمنوهی"

    private val PERSIAN_CHAR_TO_VAL: IntArray = IntArray(0x0700) { -1 }.also { table ->
        PERSIAN_ALPHABET.forEachIndexed { idx, ch ->
            table[ch.code] = idx
        }
        // Normalize Arabic / variant forms to their Persian equivalents
        table['آ'.code] = PERSIAN_ALPHABET.indexOf('ا')
        table['أ'.code] = PERSIAN_ALPHABET.indexOf('ا')
        table['إ'.code] = PERSIAN_ALPHABET.indexOf('ا')
        table['ٱ'.code] = PERSIAN_ALPHABET.indexOf('ا')
        table['ي'.code] = PERSIAN_ALPHABET.indexOf('ی')
        table['ى'.code] = PERSIAN_ALPHABET.indexOf('ی')
        table['ئ'.code] = PERSIAN_ALPHABET.indexOf('ی')
        table['ك'.code] = PERSIAN_ALPHABET.indexOf('ک')
        table['ة'.code] = PERSIAN_ALPHABET.indexOf('ه')
        table['ۀ'.code] = PERSIAN_ALPHABET.indexOf('ه')
        table['ؤ'.code] = PERSIAN_ALPHABET.indexOf('و')
    }

    fun encode(data: ByteArray, format: EncodingFormat): String = when (format) {
        EncodingFormat.PERSIAN_LETTERS -> encodePersianBase32(data)
        EncodingFormat.PERSIAN_WORDS -> encodePersianWords(data)
        EncodingFormat.COMPACT_LATIN -> encodeBase64Url(data)
    }

    /**
     * Auto-detects the encoding format and decodes back to raw bytes.
     * Returns pair of (bytes, detectedFormat), or null if input cannot be decoded.
     */
    fun decodeAuto(input: String): Pair<ByteArray, EncodingFormat>? {
        val trimmed = input.trim()
        if (trimmed.isEmpty()) return null

        val hasPersian = trimmed.any { it.code in 0x0600..0x06FF }
        val hasAsciiAlnum = trimmed.any { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' }

        if (hasPersian) {
            // 1) Try Persian Wordlist first if whitespace-separated tokens all match dictionary
            decodePersianWords(trimmed)?.let { return it to EncodingFormat.PERSIAN_WORDS }
            // 2) Fall back to Persian Base32
            decodePersianBase32(trimmed)?.let { return it to EncodingFormat.PERSIAN_LETTERS }
        }

        if (hasAsciiAlnum) {
            decodeBase64Url(trimmed)?.let { return it to EncodingFormat.COMPACT_LATIN }
        }

        return null
    }

    /**
     * Encodes bytes as 5-bit Persian alphabet letters grouped in readable 4-letter chunks
     * separated by spaces (avoids giant unbroken tokens in SMS gateways).
     */
    fun encodePersianBase32(data: ByteArray, groupSize: Int = 4): String {
        if (data.isEmpty()) return ""
        val sb = StringBuilder((data.size * 8 / 5) + data.size / 2 + 8)
        var bitBuffer = 0
        var bitCount = 0
        var emitted = 0

        for (b in data) {
            bitBuffer = (bitBuffer shl 8) or (b.toInt() and 0xFF)
            bitCount += 8
            while (bitCount >= 5) {
                bitCount -= 5
                val idx = (bitBuffer ushr bitCount) and 0x1F
                if (groupSize > 0 && emitted > 0 && emitted % groupSize == 0) {
                    sb.append(' ')
                }
                sb.append(PERSIAN_ALPHABET[idx])
                emitted++
            }
        }
        if (bitCount > 0) {
            val idx = (bitBuffer shl (5 - bitCount)) and 0x1F
            if (groupSize > 0 && emitted > 0 && emitted % groupSize == 0) {
                sb.append(' ')
            }
            sb.append(PERSIAN_ALPHABET[idx])
        }
        return sb.toString()
    }

    fun decodePersianBase32(input: String): ByteArray? {
        val values = ArrayList<Int>(input.length)
        for (ch in input) {
            val code = ch.code
            if (code in 0 until PERSIAN_CHAR_TO_VAL.size) {
                val v = PERSIAN_CHAR_TO_VAL[code]
                if (v >= 0) {
                    values.add(v)
                }
            }
        }
        if (values.isEmpty()) return null

        val outLen = (values.size * 5) / 8
        if (outLen == 0) return null
        val out = ByteArray(outLen)
        var outIdx = 0
        var bitBuffer = 0
        var bitCount = 0

        for (v in values) {
            bitBuffer = (bitBuffer shl 5) or v
            bitCount += 5
            if (bitCount >= 8) {
                bitCount -= 8
                if (outIdx < outLen) {
                    out[outIdx++] = ((bitBuffer ushr bitCount) and 0xFF).toByte()
                }
            }
        }
        return out
    }

    fun encodePersianWords(data: ByteArray): String {
        if (data.isEmpty()) return ""
        val sb = StringBuilder(data.size * 6)
        data.forEachIndexed { idx, b ->
            if (idx > 0) sb.append(' ')
            sb.append(PersianWords.WORDS[b.toInt() and 0xFF])
        }
        return sb.toString()
    }

    fun decodePersianWords(input: String): ByteArray? {
        val rawTokens = input.split(Regex("[\\s\\u060C,.;:!?()\\[\\]«»\"'\\-]+"))
            .map { PersianWords.normalizeWord(it) }
            .filter { it.isNotEmpty() }
        if (rawTokens.size < 4) return null

        val dict = PersianWords.INDEX_BY_NORMALIZED
        val out = ByteArray(rawTokens.size)
        for (i in rawTokens.indices) {
            val byteVal = dict[rawTokens[i]] ?: return null
            out[i] = byteVal.toByte()
        }
        return out
    }

    fun encodeBase64Url(data: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(data)

    fun decodeBase64Url(input: String): ByteArray? {
        val cleaned = input.filter { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' || it == '+' || it == '/' || it == '=' }
        if (cleaned.length < 4) return null
        return try {
            val normalized = cleaned.replace('+', '-').replace('/', '_').trimEnd('=')
            val decoded = Base64.getUrlDecoder().decode(normalized)
            // Enforce canonical Base64 encoding (reject non-zero unused trailing padding bits)
            if (encodeBase64Url(decoded) != normalized) return null
            decoded
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    /**
     * Wraps a 32-byte key (X25519 Public Key or Direct Shared Secret) with a 1-byte type tag
     * and a 2-byte SHA-256 checksum (total 35 bytes) for QR codes and copyable hashes.
     */
    fun encodeSyncPayload(type: SyncKeyType, keyBytes: ByteArray, persianFormat: Boolean = false): String {
        require(keyBytes.size == 32) { "Key must be 32 bytes" }
        val raw = ByteArray(35)
        raw[0] = type.tagByte
        System.arraycopy(keyBytes, 0, raw, 1, 32)
        val digest = MessageDigest.getInstance("SHA-256").digest(raw.copyOfRange(0, 33))
        raw[33] = digest[0]
        raw[34] = digest[1]

        return if (persianFormat) {
            encodePersianBase32(raw, groupSize = 4)
        } else {
            val prefix = if (type == SyncKeyType.X25519_PUBLIC) "P:" else "S:"
            prefix + encodeBase64Url(raw)
        }
    }

    /**
     * Decodes a sync QR code or pasted hash (supports compact P:/S: Base64URL, raw Base64URL,
     * and Persian Base32 key codes) and verifies its 2-byte SHA-256 integrity checksum.
     */
    fun decodeSyncPayload(input: String): DecodedSyncPayload? {
        val trimmed = input.trim()
        if (trimmed.isEmpty()) return null

        val rawBytes: ByteArray? = when {
            trimmed.startsWith("P:") || trimmed.startsWith("S:") ->
                decodeBase64Url(trimmed.substring(2))
            trimmed.any { it.code in 0x0600..0x06FF } ->
                decodePersianBase32(trimmed)
            else ->
                decodeBase64Url(trimmed)
        }

        if (rawBytes == null || rawBytes.size != 35) return null

        val type = SyncKeyType.entries.firstOrNull { it.tagByte == rawBytes[0] } ?: return null
        val expectedDigest = MessageDigest.getInstance("SHA-256").digest(rawBytes.copyOfRange(0, 33))
        if (rawBytes[33] != expectedDigest[0] || rawBytes[34] != expectedDigest[1]) {
            return null
        }

        return DecodedSyncPayload(type = type, keyBytes = rawBytes.copyOfRange(1, 33))
    }

    /**
     * Estimates SMS segment count (UCS-2 for Persian/Unicode vs GSM-7 for ASCII Latin).
     */
    fun estimateSmsSegments(text: String): Pair<Int, Int> {
        val len = text.length
        if (len == 0) return 0 to 0
        val isUnicode = text.any { it.code > 127 }
        val segments = if (isUnicode) {
            if (len <= 70) 1 else (len + 66) / 67
        } else {
            if (len <= 160) 1 else (len + 152) / 153
        }
        return len to segments
    }
}
