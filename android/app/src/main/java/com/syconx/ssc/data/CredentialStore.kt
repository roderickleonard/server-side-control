package com.syconx.ssc.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class Credentials(val baseUrl: String, val token: String)

/**
 * Keeps the panel address and API token on the device. The token is
 * encrypted with an AES key that lives in the Android Keystore and never
 * leaves it; the app's backup rules keep these preferences out of backups.
 */
class CredentialStore(context: Context) {

    private val prefs = context.getSharedPreferences("panel", Context.MODE_PRIVATE)

    fun load(): Credentials? {
        val baseUrl = prefs.getString(KEY_URL, null) ?: return null
        val sealed = prefs.getString(KEY_TOKEN, null) ?: return null
        val token = try {
            decrypt(sealed)
        } catch (e: Exception) {
            // The key is gone (for example after a restore to a new phone):
            // the user has to paste the token again.
            clear()
            return null
        }
        return Credentials(baseUrl, token)
    }

    fun save(credentials: Credentials) {
        prefs.edit()
            .putString(KEY_URL, credentials.baseUrl)
            .putString(KEY_TOKEN, encrypt(credentials.token))
            .apply()
    }

    fun clear() {
        prefs.edit().clear().apply()
        try {
            keyStore().deleteEntry(KEY_ALIAS)
        } catch (_: Exception) {
            // Nothing to delete.
        }
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun secretKey(): SecretKey {
        (keyStore().getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return generator.generateKey()
    }

    private fun encrypt(plain: String): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        val sealed = cipher.iv + cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(sealed, Base64.NO_WRAP)
    }

    private fun decrypt(encoded: String): String {
        val sealed = Base64.decode(encoded, Base64.NO_WRAP)
        require(sealed.size > IV_BYTES) { "sealed token is too short" }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(128, sealed, 0, IV_BYTES))
        return String(cipher.doFinal(sealed, IV_BYTES, sealed.size - IV_BYTES), Charsets.UTF_8)
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val KEY_ALIAS = "panel-token-key"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_BYTES = 12
        const val KEY_URL = "base_url"
        const val KEY_TOKEN = "token"
    }
}
