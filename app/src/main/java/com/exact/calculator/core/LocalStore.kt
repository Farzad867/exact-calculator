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
 * Dual-layer encrypted local storage:
 * - Auth header (`calc_prefs.dat`): Android Keystore AES-256-GCM (contains ONLY salts,
 *   Argon2id PIN hashes, and rate-limit state — ZERO secret keys or contacts).
 * - Vault payload (`calc_state.dat`): Double-encrypted with:
 *     1) Inner layer: ChaCha20-Poly1305 keyed by Argon2id(Calculator PIN, encSalt)
 *     2) Outer layer: Hardware-backed Android Keystore AES-256-GCM
 *
 * Cryptographic erasure on Panic/Full Wipe deletes the Android Keystore master key itself,
 * rendering any flash wear-leveled blocks permanently unrecoverable.
 */
class LocalStore(context: Context) {
    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "calc_state_master_v1"
        private const val AUTH_FILE_NAME = "calc_prefs.dat"
        private const val VAULT_FILE_NAME = "calc_state.dat"
        private const val GCM_IV_LEN = 12
        private const val GCM_TAG_BITS = 128
    }

    private val authFile = File(context.filesDir, AUTH_FILE_NAME)
    private val vaultFile = File(context.filesDir, VAULT_FILE_NAME)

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

    fun hasAuthHeader(): Boolean = authFile.exists()

    fun hasVaultFile(): Boolean = vaultFile.exists()

    fun writeAuthHeader(plaintext: ByteArray) {
        writeKeystoreFile(authFile, plaintext)
    }

    fun readAuthHeader(): ByteArray? = readKeystoreFile(authFile)

    /**
     * Double-encrypts vault payload: inner PIN-bound ChaCha20-Poly1305 + outer Keystore AES-256-GCM.
     */
    fun writeVaultDoubleEncrypted(plaintext: ByteArray, pinVaultKey: ByteArray) {
        val innerBlob = CipherEngine.encryptVaultBlob(plaintext, pinVaultKey)
        try {
            writeKeystoreFile(vaultFile, innerBlob)
        } finally {
            innerBlob.fill(0)
        }
    }

    /**
     * Decrypts outer Keystore AES-256-GCM layer, then unwraps inner PIN-bound ChaCha20-Poly1305 layer.
     */
    fun readVaultDoubleEncrypted(pinVaultKey: ByteArray): ByteArray? {
        val innerBlob = readKeystoreFile(vaultFile) ?: return null
        return try {
            CipherEngine.decryptVaultBlob(innerBlob, pinVaultKey)
        } finally {
            innerBlob.fill(0)
        }
    }

    /**
     * Reads legacy v1.0 single-layer `calc_state.dat` solely for automatic one-time migration
     * when `calc_prefs.dat` does not yet exist.
     */
    fun readLegacyV1Store(): ByteArray? {
        if (authFile.exists() || !vaultFile.exists()) return null
        return readKeystoreFile(vaultFile)
    }

    /**
     * True cryptographic erasure: zeroes and deletes both files AND deletes the Android Keystore
     * master key so any prior flash blocks on storage become permanently unrecoverable.
     */
    fun wipeAllAndDeleteKeystoreKey() {
        secureDeleteFile(vaultFile)
        secureDeleteFile(authFile)
        deleteKeystoreMasterKey()
    }

    /**
     * Panic wipe erasure: destroys old vault file AND deletes the old Android Keystore master key,
     * then writes a fresh decoy auth header encrypted under a brand-new Keystore key.
     */
    fun cryptographicPanicReset(decoyAuthHeaderPlaintext: ByteArray) {
        secureDeleteFile(vaultFile)
        secureDeleteFile(authFile)
        deleteKeystoreMasterKey()
        // Re-creates a brand-new Keystore key for the decoy header
        writeKeystoreFile(authFile, decoyAuthHeaderPlaintext)
    }

    private fun writeKeystoreFile(target: File, plaintext: ByteArray) {
        val key = getOrCreateMasterKey()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext)

        val tmpFile = File(target.parentFile, "${target.name}.tmp")
        tmpFile.outputStream().use { out ->
            out.write(iv)
            out.write(ciphertext)
            out.flush()
        }
        if (!tmpFile.renameTo(target)) {
            target.writeBytes(iv + ciphertext)
            tmpFile.delete()
        }
    }

    private fun readKeystoreFile(target: File): ByteArray? {
        if (!target.exists()) return null
        return try {
            val raw = target.readBytes()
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

    private fun secureDeleteFile(file: File) {
        if (file.exists()) {
            runCatching {
                val len = file.length().toInt().coerceAtMost(2 * 1024 * 1024)
                if (len > 0) file.writeBytes(CipherEngine.randomBytes(len))
            }
            file.delete()
        }
    }

    private fun deleteKeystoreMasterKey() {
        runCatching {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
        }
    }
}
