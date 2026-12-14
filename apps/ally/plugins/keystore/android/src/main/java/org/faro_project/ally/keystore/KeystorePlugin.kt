// Faro Ally's Android Keystore plugin (docs/ALLY-APP.md §9.3, "On Android").
//
// Four commands, called from Rust only (apps/ally/plugins/keystore/src/lib.rs),
// never by the pages:
//
//   status -> { available }
//       "ready", "not_set_up" or "unavailable": whether a Class 3
//       ("strong") fingerprint or face can be used. Asks nothing.
//   seal { account, secret, context, title, subtitle, description, cancel } -> { iv, sealed }
//       Make the account's key anew, ask for the fingerprint or face, and
//       encrypt the secret with the context as associated data.
//   open { account, iv, sealed, context, title, subtitle, description, cancel } -> { secret }
//       Ask for the fingerprint or face and decrypt.
//   discard { account }
//       Delete the account's key.
//
// Bytes are unpadded base64url. A refusal's code is one of "cancelled",
// "invalidated", "unavailable", "failed" or "prompt" (its message is then
// BiometricPrompt's error code); the Rust side (faro_ally::android_bio)
// decides what each means, and makes and reads the envelope around the IV
// and the box.
//
// The key: AES-256-GCM, alias "bio.<account>", in StrongBox where the phone
// has one and the TEE otherwise. Every use needs its own Class 3 match
// (setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG): no screen-lock
// PIN instead), and enrolling a fingerprint or face, or removing them all,
// makes it useless for good (setInvalidatedByBiometricEnrollment). The
// Keystore uses it only for the cipher in the prompt's CryptoObject, after
// the sensor's match is checked in the TEE.

package org.faro_project.ally.keystore

import android.app.Activity
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.security.GeneralSecurityException
import java.security.InvalidAlgorithmParameterException
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@InvokeArg
class AccountArgs {
  var account: String = ""
}

@InvokeArg
class SealArgs {
  var account: String = ""
  var secret: String = ""
  var context: String = ""
  var title: String = ""
  var subtitle: String = ""
  var description: String = ""
  var cancel: String = ""
}

@InvokeArg
class OpenArgs {
  var account: String = ""
  var iv: String = ""
  var sealed: String = ""
  var context: String = ""
  var title: String = ""
  var subtitle: String = ""
  var description: String = ""
  var cancel: String = ""
}

/** A refusal, with the code the Rust side reads. */
private class Refused(val code: String, message: String) : Exception(message)

@TauriPlugin
class KeystorePlugin(private val activity: Activity) : Plugin(activity) {
  private companion object {
    const val PROVIDER = "AndroidKeyStore"
    const val TRANSFORM = "AES/GCM/NoPadding"
    const val TAG_BITS = 128
    const val B64 = Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP

    fun alias(account: String) = "bio.$account"
  }

  @Command
  fun status(invoke: Invoke) {
    val manager = activity.getSystemService(BiometricManager::class.java)
    val available = when (manager?.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
      BiometricManager.BIOMETRIC_SUCCESS -> "ready"
      BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> "not_set_up"
      else -> "unavailable"
    }
    val answer = JSObject()
    answer.put("available", available)
    invoke.resolve(answer)
  }

  @Command
  fun seal(invoke: Invoke) {
    val args = invoke.parseArgs(SealArgs::class.java)
    val secret = decode(args.secret)
    args.secret = ""
    val cipher = try {
      val key = createKey(alias(args.account))
      Cipher.getInstance(TRANSFORM).apply { init(Cipher.ENCRYPT_MODE, key) }
    } catch (e: Exception) {
      secret.fill(0)
      refuse(invoke, keyRefusal(e, sealing = true))
      return
    }
    val context = decode(args.context)
    ask(invoke, args.title, args.subtitle, args.description, args.cancel, cipher, onEnd = { secret.fill(0) }) { c ->
      c.updateAAD(context)
      val boxed = c.doFinal(secret)
      val answer = JSObject()
      answer.put("iv", encode(c.iv))
      answer.put("sealed", encode(boxed))
      answer
    }
  }

  @Command
  fun open(invoke: Invoke) {
    val args = invoke.parseArgs(OpenArgs::class.java)
    val cipher = try {
      // A key that is gone or invalidated is known here, before the person
      // is asked for anything.
      val key = keyStore().getKey(alias(args.account), null) as SecretKey?
        ?: throw Refused("invalidated", "no key")
      Cipher.getInstance(TRANSFORM).apply {
        init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, decode(args.iv)))
      }
    } catch (e: Exception) {
      refuse(invoke, keyRefusal(e, sealing = false))
      return
    }
    val context = decode(args.context)
    val sealed = decode(args.sealed)
    ask(invoke, args.title, args.subtitle, args.description, args.cancel, cipher, onEnd = {}) { c ->
      c.updateAAD(context)
      val secret = c.doFinal(sealed)
      val answer = JSObject()
      answer.put("secret", encode(secret))
      secret.fill(0)
      answer
    }
  }

  @Command
  fun discard(invoke: Invoke) {
    val args = invoke.parseArgs(AccountArgs::class.java)
    try {
      keyStore().deleteEntry(alias(args.account))
    } catch (_: Exception) {
      // Nothing to report: a key that stays is useless without its copy.
    }
    invoke.resolve()
  }

  /**
   * Show BiometricPrompt for [cipher], and on a match answer with what
   * [finish] makes of the cipher the Keystore has now authorised. Exactly
   * one answer is given, whatever the prompt does.
   */
  private fun ask(
    invoke: Invoke,
    title: String,
    subtitle: String,
    description: String,
    cancel: String,
    cipher: Cipher,
    onEnd: () -> Unit,
    finish: (Cipher) -> JSObject,
  ) {
    val answered = AtomicBoolean(false)
    fun once(answer: () -> Unit) {
      if (answered.compareAndSet(false, true)) {
        try {
          answer()
        } finally {
          onEnd()
        }
      }
    }
    if (activity.isFinishing || activity.isDestroyed) {
      once { refuse(invoke, Refused("unavailable", "no window")) }
      return
    }
    val executor = activity.mainExecutor
    try {
      val builder = BiometricPrompt.Builder(activity)
        .setTitle(title)
        .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        // A face needs no second tap to confirm.
        .setConfirmationRequired(false)
        // With a strong biometric only, Android offers no PIN and needs a
        // button of the app's own. Android's prompt calls this listener,
        // not onAuthenticationError, when it is pressed.
        .setNegativeButton(cancel, executor) { _, _ ->
          once { refuse(invoke, Refused("prompt", BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED.toString())) }
        }
      if (subtitle.isNotEmpty()) builder.setSubtitle(subtitle)
      if (description.isNotEmpty()) builder.setDescription(description)
      builder.build().authenticate(
        BiometricPrompt.CryptoObject(cipher),
        CancellationSignal(),
        executor,
        object : BiometricPrompt.AuthenticationCallback() {
          override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
            once {
              val authorised = result.cryptoObject?.cipher
              if (authorised == null) {
                refuse(invoke, Refused("failed", "no cipher"))
              } else {
                try {
                  invoke.resolve(finish(authorised))
                } catch (e: Exception) {
                  refuse(invoke, cipherRefusal(e))
                }
              }
            }
          }

          override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
            once { refuse(invoke, Refused("prompt", errorCode.toString())) }
          }

          // onAuthenticationFailed: a finger or face that didn't match. The
          // prompt stays and asks again; Android locks out after too many.
        },
      )
    } catch (e: Exception) {
      once { refuse(invoke, Refused("failed", e.javaClass.simpleName)) }
    }
  }

  private fun refuse(invoke: Invoke, r: Refused) = invoke.reject(r.message, r.code)

  /** What went wrong making or opening the key, before the prompt. */
  private fun keyRefusal(e: Exception, sealing: Boolean): Refused = when (e) {
    is Refused -> e
    // Enrolment changed, or the screen lock was removed: the key is
    // useless for good.
    is KeyPermanentlyInvalidatedException ->
      if (sealing) Refused("unavailable", e.javaClass.simpleName) else Refused("invalidated", e.javaClass.simpleName)
    is UnrecoverableKeyException -> Refused("invalidated", e.javaClass.simpleName)
    // No fingerprint or face is enrolled, so the Keystore won't make a key
    // that needs one.
    is InvalidAlgorithmParameterException ->
      if (sealing) Refused("unavailable", e.javaClass.simpleName) else Refused("failed", e.javaClass.simpleName)
    else -> Refused("failed", e.javaClass.simpleName)
  }

  /** What went wrong using the authorised cipher. */
  private fun cipherRefusal(e: Exception): Refused = when (e) {
    // Another key made this copy, or it was sealed for something else.
    is AEADBadTagException -> Refused("invalidated", e.javaClass.simpleName)
    is KeyPermanentlyInvalidatedException -> Refused("invalidated", e.javaClass.simpleName)
    is GeneralSecurityException -> Refused("failed", e.javaClass.simpleName)
    else -> Refused("failed", e.javaClass.simpleName)
  }

  private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

  /** The account's key, made anew: any earlier one, and its copy, are useless after. */
  private fun createKey(alias: String): SecretKey {
    keyStore().deleteEntry(alias)
    if (activity.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)) {
      try {
        return generate(alias, true)
      } catch (_: StrongBoxUnavailableException) {
        // The feature is listed but this chip can't make it now: the TEE will do.
      }
    }
    return generate(alias, false)
  }

  private fun generate(alias: String, strongBox: Boolean): SecretKey {
    val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(256)
      .setUserAuthenticationRequired(true)
      // Every use needs its own Class 3 match; no screen-lock PIN instead.
      .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
      .setInvalidatedByBiometricEnrollment(true)
      .setIsStrongBoxBacked(strongBox)
      .build()
    return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).run {
      init(spec)
      generateKey()
    }
  }

  private fun decode(s: String): ByteArray = Base64.decode(s, B64)

  private fun encode(b: ByteArray): String = Base64.encodeToString(b, B64)
}
