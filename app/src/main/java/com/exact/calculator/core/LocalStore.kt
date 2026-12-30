package com.exact.calculator.core

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed Android Keystore AES-256-GCM encrypted file store.
 * Uses an innocuous filename (`calc_state.dat`) so casual inspection reveals no secrets.
 */
class LocalStore(context: Context) {
    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "calc_state_master_v1"
        private const val FILE_NAME = "calc_state.dat"
        private const val GCM_IV_LEN = 12
        private const val GCM_TAG_BITS = 128
    }

    private val storeFile = File(context.filesDir, FILE_NAME)

    private fun getOrCreateMasterKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    fun writeEncrypted(plaintext: ByteArray) {
        val key = getOrCreateMasterKey()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext)

        val tmpFile = File(storeFile.parentFile, "$FILE_NAME.tmp")
        tmpFile.outputStream().use { out ->
            out.write(iv)
            out.write(ciphertext)
            out.flush()
        }
        if (!tmpFile.renameTo(storeFile)) {
            storeFile.writeBytes(iv + ciphertext)
            tmpFile.delete()
        }
    }

    fun readEncrypted(): ByteArray? {
        if (!storeFile.exists()) return null
        return try {
            val raw = storeFile.readBytes()
            if (raw.size <= GCM_IV_LEN + 16) return null
            val iv = raw.copyOfRange(0, GCM_IV_LEN)
            val ct = raw.copyOfRange(GCM_IV_LEN, raw.size)
            val key = getOrCreateMasterKey()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.doFinal(ct)
        } catch (_: Exception) {
            null
        }
    }

    fun wipeAll() {
        if (storeFile.exists()) {
            // Overwrite with zeros before deleting
            runCatching {
                val len = storeFile.length().toInt().coerceAtMost(1024 * 1024)
                if (len > 0) storeFile.writeBytes(ByteArray(len))
            }
            storeFile.delete()
        }
        runCatching {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
        }
    }
}
