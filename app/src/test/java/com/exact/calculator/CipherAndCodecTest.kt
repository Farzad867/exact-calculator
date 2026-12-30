package com.exact.calculator

import com.exact.calculator.core.CipherEngine
import com.exact.calculator.core.EncodingFormat
import com.exact.calculator.core.PersianWords
import com.exact.calculator.core.SyncKeyType
import com.exact.calculator.core.TextCodec
import org.junit.Assert.*
import org.junit.Test

class CipherAndCodecTest {

    @Test
    fun persianWordlistHas256UniqueNormalizedWords() {
        assertEquals(256, PersianWords.WORDS.size)
        assertEquals(256, PersianWords.INDEX_BY_NORMALIZED.size)
    }

    @Test
    fun persianBase32RoundTripAllLengthsAndArabicNormalization() {
        for (len in listOf(1, 2, 3, 4, 5, 7, 16, 33, 35, 64, 127)) {
            val raw = CipherEngine.randomBytes(len)
            val encoded = TextCodec.encodePersianBase32(raw)
            // Must contain ONLY Persian letters and spaces
            assertTrue(encoded.all { it == ' ' || it.code in 0x0600..0x06FF })
            val decoded = TextCodec.decodePersianBase32(encoded)
            assertArrayEquals("Mismatch for len=$len", raw, decoded)

            // Simulate telecom/keyboard Arabic normalization (ی->ي, ک->ك, ه->ة, ا->آ)
            val mangled = encoded
                .replace('ی', 'ي')
                .replace('ک', 'ك')
                .replace('ه', 'ة')
                .replace('ا', 'آ')
            val decodedMangled = TextCodec.decodePersianBase32(mangled)
            assertArrayEquals("Arabic normalization failed for len=$len", raw, decodedMangled)
        }
    }

    @Test
    fun persianWordsRoundTripAll256ByteValues() {
        val allBytes = ByteArray(256) { it.toByte() }
        val encoded = TextCodec.encodePersianWords(allBytes)
        val decoded = TextCodec.decodePersianWords(encoded)
        assertArrayEquals(allBytes, decoded)

        // Simulate Arabic yeh/kaf rewriting and extra newlines
        val mangled = encoded.replace('ی', 'ي').replace('ک', 'ك').replace(" ", "\n")
        assertArrayEquals(allBytes, TextCodec.decodePersianWords(mangled))
    }

    @Test
    fun x25519TwoWaySyncAndEncryptDecryptAllFormats() {
        val alice = CipherEngine.generateX25519KeyPair()
        val bob = CipherEngine.generateX25519KeyPair()

        // Exchange public keys in BOTH compact and Persian SMS format
        val alicePubCompact = TextCodec.encodeSyncPayload(SyncKeyType.X25519_PUBLIC, alice.publicKey, persianFormat = false)
        val bobPubPersian = TextCodec.encodeSyncPayload(SyncKeyType.X25519_PUBLIC, bob.publicKey, persianFormat = true)

        val decodedAlicePub = TextCodec.decodeSyncPayload(alicePubCompact)!!
        val decodedBobPub = TextCodec.decodeSyncPayload(bobPubPersian)!!
        assertEquals(SyncKeyType.X25519_PUBLIC, decodedAlicePub.type)
        assertEquals(SyncKeyType.X25519_PUBLIC, decodedBobPub.type)

        val aliceShared = CipherEngine.deriveX25519SharedKey(alice.privateKey, alice.publicKey, decodedBobPub.keyBytes)
        val bobShared = CipherEngine.deriveX25519SharedKey(bob.privateKey, bob.publicKey, decodedAlicePub.keyBytes)

        assertArrayEquals(aliceShared, bobShared)
        assertEquals(CipherEngine.computeSafetyCode(aliceShared), CipherEngine.computeSafetyCode(bobShared))

        val secretMsg = "سالمم، خونه مادرم هستم. فردا ساعت ۵ تماس می‌گیرم!"
        for (fmt in EncodingFormat.entries) {
            val ct = CipherEngine.encrypt(secretMsg, aliceShared)
            val encodedSms = TextCodec.encode(ct, fmt)

            val (decodedWire, detectedFmt) = TextCodec.decodeAuto(encodedSms)!!
            assertEquals(fmt, detectedFmt)
            val decrypted = CipherEngine.decrypt(decodedWire, bobShared)
            assertEquals(secretMsg, decrypted)
        }
    }

    @Test
    fun tamperedCiphertextOrWrongKeyFailsAuthentication() {
        val key1 = CipherEngine.randomBytes(32)
        val key2 = CipherEngine.randomBytes(32)
        val wire = CipherEngine.encrypt("پیام تست اضطراری", key1)

        // Wrong key must fail
        assertNull(CipherEngine.decrypt(wire, key2))

        // Flipping any single bit must fail Poly1305 verification
        val tampered = wire.copyOf()
        tampered[tampered.size / 2] = (tampered[tampered.size / 2].toInt() xor 0x01).toByte()
        assertNull(CipherEngine.decrypt(tampered, key1))
    }

    @Test
    fun syncPayloadChecksumDetectsCorruption() {
        val key = CipherEngine.randomBytes(32)
        val valid = TextCodec.encodeSyncPayload(SyncKeyType.DIRECT_SHARED, key, persianFormat = false)
        assertNotNull(TextCodec.decodeSyncPayload(valid))

        val corrupted = valid.dropLast(1) + if (valid.last() == 'A') 'B' else 'A'
        assertNull(TextCodec.decodeSyncPayload(corrupted))
    }

    @Test
    fun argon2idPassphraseAndPinVerification() {
        val k1 = CipherEngine.derivePassphraseKey("کوهستان برفی ۱۴۰۵", "42")
        val k2 = CipherEngine.derivePassphraseKey("کوهستان برفی ۱۴۰۵", "42")
        val k3 = CipherEngine.derivePassphraseKey("کوهستان برفی ۱۴۰۵", "99")
        assertArrayEquals(k1, k2)
        assertFalse(k1.contentEquals(k3))

        val salt = CipherEngine.randomBytes(16)
        val hash = CipherEngine.hashPin("1379", salt)
        assertTrue(CipherEngine.verifyPin("1379", salt, hash))
        assertFalse(CipherEngine.verifyPin("1380", salt, hash))
    }
}
