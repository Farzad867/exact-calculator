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
            assertTrue(encoded.all { it == ' ' || it.code in 0x0600..0x06FF })
            val decoded = TextCodec.decodePersianBase32(encoded)
            assertArrayEquals("Mismatch for len=$len", raw, decoded)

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

        val mangled = encoded.replace('ی', 'ي').replace('ک', 'ك').replace(" ", "\n")
        assertArrayEquals(allBytes, TextCodec.decodePersianWords(mangled))
    }

    @Test
    fun x25519TwoWaySyncForwardSecrecyRatchetAndOutOfOrderDelivery() {
        val alice = CipherEngine.generateX25519KeyPair()
        val bob = CipherEngine.generateX25519KeyPair()

        val alicePubCompact = TextCodec.encodeSyncPayload(SyncKeyType.X25519_PUBLIC, alice.publicKey, persianFormat = false)
        val bobPubPersian = TextCodec.encodeSyncPayload(SyncKeyType.X25519_PUBLIC, bob.publicKey, persianFormat = true)

        val decodedAlicePub = TextCodec.decodeSyncPayload(alicePubCompact)!!
        val decodedBobPub = TextCodec.decodeSyncPayload(bobPubPersian)!!

        val (aliceRoot, aliceRole) = CipherEngine.deriveX25519SharedKeyWithRole(alice.privateKey, alice.publicKey, decodedBobPub.keyBytes)
        val (bobRoot, bobRole) = CipherEngine.deriveX25519SharedKeyWithRole(bob.privateKey, bob.publicKey, decodedAlicePub.keyBytes)

        assertArrayEquals(aliceRoot, bobRoot)
        assertNotEquals(aliceRole, bobRole)
        assertEquals(CipherEngine.computeSafetyCode(aliceRoot), CipherEngine.computeSafetyCode(bobRoot))
        assertTrue(Regex("^\\d{4} - \\d{4} - \\d{4}$").matches(CipherEngine.computeSafetyCode(aliceRoot)))

        val aliceChains = CipherEngine.deriveInitialRatchetChains(aliceRoot, aliceRole)
        val bobChains = CipherEngine.deriveInitialRatchetChains(bobRoot, bobRole)

        // Directional chains must mirror each other
        assertArrayEquals(aliceChains.sendChainKey, bobChains.recvChainKey)
        assertArrayEquals(aliceChains.recvChainKey, bobChains.sendChainKey)
        assertFalse(aliceChains.sendChainKey.contentEquals(aliceChains.recvChainKey))

        // Alice sends 3 messages in all 3 encoding formats
        var aSend = aliceChains.sendChainKey
        val s1 = CipherEngine.ratchetStep(aSend); aSend = s1.nextChainKey
        val s2 = CipherEngine.ratchetStep(aSend); aSend = s2.nextChainKey
        val s3 = CipherEngine.ratchetStep(aSend); aSend = s3.nextChainKey

        val m1 = TextCodec.encode(CipherEngine.encrypt("پیام اول: سالمم", s1.messageKey), EncodingFormat.PERSIAN_LETTERS)
        val m2 = TextCodec.encode(CipherEngine.encrypt("پیام دوم: خونه مادرم هستم", s2.messageKey), EncodingFormat.PERSIAN_WORDS)
        val m3 = TextCodec.encode(CipherEngine.encrypt("Message 3: safe!", s3.messageKey), EncodingFormat.COMPACT_LATIN)

        // Forward Secrecy check: advanced chain key CANNOT decrypt m1!
        val futureStep = CipherEngine.ratchetStep(aSend)
        val (wire1, fmt1) = TextCodec.decodeAuto(m1)!!
        assertEquals(EncodingFormat.PERSIAN_LETTERS, fmt1)
        assertNull(CipherEngine.decrypt(wire1, futureStep.messageKey))

        // Simulate Bob receiving m3 FIRST, then m1, then m2 (out-of-order SMS!)
        var bRecv = bobChains.recvChainKey
        val r1 = CipherEngine.ratchetStep(bRecv); bRecv = r1.nextChainKey
        val r2 = CipherEngine.ratchetStep(bRecv); bRecv = r2.nextChainKey
        val r3 = CipherEngine.ratchetStep(bRecv); bRecv = r3.nextChainKey

        val (wire3, fmt3) = TextCodec.decodeAuto(m3)!!
        val (wire2, fmt2) = TextCodec.decodeAuto(m2)!!
        assertEquals(EncodingFormat.COMPACT_LATIN, fmt3)
        assertEquals(EncodingFormat.PERSIAN_WORDS, fmt2)

        assertEquals("Message 3: safe!", CipherEngine.decrypt(wire3, r3.messageKey))
        assertEquals("پیام اول: سالمم", CipherEngine.decrypt(wire1, r1.messageKey))
        assertEquals("پیام دوم: خونه مادرم هستم", CipherEngine.decrypt(wire2, r2.messageKey))
    }

    @Test
    fun pinBoundVaultBlobEncryptionRejectsWrongPinAndTampering() {
        val salt = CipherEngine.randomBytes(16)
        val rightKey = CipherEngine.deriveVaultKeyFromPin("84920137", salt)
        val wrongKey = CipherEngine.deriveVaultKeyFromPin("84920138", salt)

        val secretPayload = """{"contacts":[{"name":"خانه","key":"secret"}]}""".toByteArray()
        val encrypted = CipherEngine.encryptVaultBlob(secretPayload, rightKey)

        // Correct PIN key decrypts identically
        assertArrayEquals(secretPayload, CipherEngine.decryptVaultBlob(encrypted, rightKey))
        // Wrong PIN key fails Poly1305 verification
        assertNull(CipherEngine.decryptVaultBlob(encrypted, wrongKey))
        // 1-bit tamper fails verification
        val tampered = encrypted.copyOf()
        tampered[tampered.lastIndex] = (tampered[tampered.lastIndex].toInt() xor 0x80).toByte()
        assertNull(CipherEngine.decryptVaultBlob(tampered, rightKey))
    }

    @Test
    fun tamperedCiphertextOrWrongKeyFailsAuthentication() {
        val key1 = CipherEngine.randomBytes(32)
        val key2 = CipherEngine.randomBytes(32)
        val wire = CipherEngine.encrypt("پیام تست اضطراری", key1)

        assertNull(CipherEngine.decrypt(wire, key2))

        val tampered = wire.copyOf()
        tampered[tampered.size / 2] = (tampered[tampered.size / 2].toInt() xor 0x01).toByte()
        assertNull(CipherEngine.decrypt(tampered, key1))
    }

    @Test
    fun syncPayloadChecksumDetectsCorruption() {
        val key = CipherEngine.randomBytes(32)
        val valid = TextCodec.encodeSyncPayload(SyncKeyType.DIRECT_SHARED, key, persianFormat = false)
        assertNotNull(TextCodec.decodeSyncPayload(valid))

        val corruptedEnd = valid.dropLast(1) + if (valid.last() == 'A') 'B' else 'A'
        assertNull(TextCodec.decodeSyncPayload(corruptedEnd))

        val chars = valid.toCharArray()
        chars[10] = if (chars[10] == 'A') 'B' else 'A'
        assertNull(TextCodec.decodeSyncPayload(String(chars)))
    }

    @Test
    fun argon2idPassphraseAndPinVerification() {
        val k1 = CipherEngine.derivePassphraseKey("کوهستان برفی ۱۴۰۵", "42")
        val k2 = CipherEngine.derivePassphraseKey("کوهستان برفی ۱۴۰۵", "42")
        val k3 = CipherEngine.derivePassphraseKey("کوهستان برفی ۱۴۰۵", "99")
        assertArrayEquals(k1, k2)
        assertFalse(k1.contentEquals(k3))

        val salt = CipherEngine.randomBytes(16)
        val hash = CipherEngine.hashPin("13792468", salt)
        assertTrue(CipherEngine.verifyPin("13792468", salt, hash))
        assertFalse(CipherEngine.verifyPin("13792469", salt, hash))
    }
}
