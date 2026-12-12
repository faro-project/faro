package org.faro_project.android

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Log
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Wraps Faro's secret files (the device key and the inbox key) with a key in the Android Keystore
 * (docs/ANDROID.md §10, AND-6). The Keystore key is AES-256-GCM, non-exportable, and needs no
 * screen unlock, since Faro runs unattended. It lives in StrongBox when the phone has one, else in
 * the TEE. The core asks for it at the one place it reads and writes those files.
 *
 * What is stored is `iv (12 bytes) || ciphertext+tag`. [unwrap] never makes a key: a key that is
 * gone (a reset, a restore to another phone, a lock-screen change that invalidated it) is
 * [Opened.KeyGone], and the core treats the phone as having lost its keys. Only [wrap] makes the key,
 * the first time. A Keystore that merely fails now is [Opened.Failed], which never wipes anything.
 */
class KeystoreWrap(private val context: Context) {
    sealed class Opened {
        class Plain(val bytes: ByteArray) : Opened()
        data object KeyGone : Opened()
        data object Failed : Opened()
    }

    /** `null` when the Keystore can't do it now (nothing is written then). */
    @Synchronized
    fun wrap(plain: ByteArray): ByteArray? = try {
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.ENCRYPT_MODE, existingKey() ?: createKey())
        val iv = cipher.iv
        val sealed = cipher.doFinal(plain)
        iv + sealed
    } catch (e: GeneralSecurityException) {
        Log.w(TAG, "could not wrap a secret: ${e.javaClass.simpleName}")
        null
    } catch (e: RuntimeException) {
        // The Keystore service reports some failures (a busy or restarting daemon) this way.
        Log.w(TAG, "could not wrap a secret: ${e.javaClass.simpleName}")
        null
    } finally {
        plain.fill(0)
    }

    @Synchronized
    fun unwrap(wrapped: ByteArray): Opened {
        if (wrapped.size <= IV_BYTES + TAG_BYTES) return Opened.KeyGone
        return try {
            val key = existingKey() ?: return Opened.KeyGone
            val cipher = Cipher.getInstance(TRANSFORM)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BYTES * 8, wrapped, 0, IV_BYTES))
            Opened.Plain(cipher.doFinal(wrapped, IV_BYTES, wrapped.size - IV_BYTES))
        } catch (_: KeyPermanentlyInvalidatedException) {
            Opened.KeyGone
        } catch (_: UnrecoverableKeyException) {
            Opened.KeyGone
        } catch (_: AEADBadTagException) {
            // A different key made this (the alias was made again), or the file changed.
            Opened.KeyGone
        } catch (e: GeneralSecurityException) {
            Log.w(TAG, "could not unwrap a secret: ${e.javaClass.simpleName}")
            Opened.Failed
        } catch (e: RuntimeException) {
            Log.w(TAG, "could not unwrap a secret: ${e.javaClass.simpleName}")
            Opened.Failed
        }
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    private fun existingKey(): SecretKey? = keyStore().getKey(ALIAS, null) as SecretKey?

    private fun createKey(): SecretKey {
        val strongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        if (strongBox) {
            try {
                return generate(true)
            } catch (_: StrongBoxUnavailableException) {
                // The feature is listed but this chip can't make it now: the TEE will do.
            }
        }
        return generate(false)
    }

    private fun generate(strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            // Faro runs unattended: no unlock may be needed to open its keys.
            .setUserAuthenticationRequired(false)
            .apply { if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) setIsStrongBoxBacked(true) }
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).run {
            init(spec)
            generateKey()
        }
    }

    private companion object {
        const val TAG = "FaroKeystore"
        const val PROVIDER = "AndroidKeyStore"
        const val ALIAS = "faro-secret-wrap-v1"
        const val TRANSFORM = "AES/GCM/NoPadding"
        const val IV_BYTES = 12
        const val TAG_BYTES = 16
    }
}
