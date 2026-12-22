package io.prodify.app.data

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

// Account and encryption: spec/ENCRYPTION.md. Reference: the "local account and encryption" section of src/app.js.

data class Account(
    val name: String,
    val encrypted: Boolean,
    val iterations: Int,
    val salt: String,
    val key: String,
    val recoveryIterations: Int,
    val recoverySalt: String,
    val recoveryKey: String,
    val created: String,
    val keyId: String,
) {
    companion object {
        const val PATH = "prodify-account.md"

        fun parse(text: String?): Account? {
            if (text == null) return null
            fun g(k: String) = Regex("^" + Regex.escape(k) + ":[ \\t]*(.*)$", RegexOption.MULTILINE).find(text)?.groupValues?.get(1)?.trim() ?: ""
            if (g("prodify-account") != "1") return null
            return Account(
                name = g("name"), encrypted = g("encrypted") == "true",
                iterations = g("iterations").toIntOrNull()?.takeIf { it > 0 } ?: 600_000,
                salt = g("salt"), key = g("key"),
                recoveryIterations = g("recovery-iterations").toIntOrNull()?.takeIf { it > 0 } ?: 100_000,
                recoverySalt = g("recovery-salt"), recoveryKey = g("recovery-key"),
                created = g("created"), keyId = g("key-id"),
            )
        }
    }
}

object Crypto {
    const val TEXT_HEADER = "PRODIFY-ENCRYPTED v1"
    private val BYTES_MAGIC = byteArrayOf(80, 82, 68, 69, 78, 67, 49, 10) // "PRDENC1\n"
    private val random = SecureRandom()
    private val b64 = Base64.getEncoder()
    private val unb64 = Base64.getDecoder()

    fun base64(b: ByteArray): String = b64.encodeToString(b)
    fun unbase64(s: String): ByteArray = unb64.decode(s)
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    private fun sha256(vararg parts: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").apply { parts.forEach { update(it) } }.digest()

    /** PBKDF2-HMAC-SHA256 over the UTF-8 bytes of the secret (what WebCrypto does), 32 bytes out. */
    fun pbkdf2(secret: ByteArray, salt: ByteArray, iterations: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(secret, "HmacSHA256")) }
        mac.update(salt)
        mac.update(byteArrayOf(0, 0, 0, 1))
        var u = mac.doFinal()
        val out = u.copyOf()
        repeat(iterations - 1) {
            u = mac.doFinal(u)
            for (i in out.indices) out[i] = (out[i].toInt() xor u[i].toInt()).toByte()
        }
        return out
    }

    // ---------- AES-256-GCM: IV (12 bytes) ‖ ciphertext ‖ tag ----------

    fun seal(key: ByteArray, plain: ByteArray): ByteArray {
        val iv = ByteArray(12).also(random::nextBytes)
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv)) }
        return iv + c.doFinal(plain)
    }

    /** Opens a sealed box; throws when the key is wrong or the data was changed. */
    fun open(key: ByteArray, box: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, box, 0, 12))
        }
        return c.doFinal(box, 12, box.size - 12)
    }

    // ---------- the account ----------

    fun normalizeRecoveryKey(s: String) = s.uppercase().replace(Regex("[^A-Z0-9]"), "")

    /** The data key, or null when the password (or recovery key) is wrong. */
    fun unlock(account: Account, secret: String, recovery: Boolean = false): ByteArray? = try {
        val s = if (recovery) normalizeRecoveryKey(secret) else secret
        val k = pbkdf2(s.toByteArray(), unbase64(if (recovery) account.recoverySalt else account.salt),
            if (recovery) account.recoveryIterations else account.iterations)
        open(k, unbase64(if (recovery) account.recoveryKey else account.key))
    } catch (e: Exception) {
        null
    }

    fun keyId(dataKey: ByteArray): String = hex(sha256("prodify-key-id:".toByteArray(), dataKey).copyOf(8))

    /** The keyed hash that hides a file name (cloud object ids, app storage). */
    fun nameHash(dataKey: ByteArray, path: String): String {
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(sha256("prodify-names:".toByteArray(), dataKey), "HmacSHA256")) }
        return hex(mac.doFinal(path.toByteArray()).copyOf(16))
    }

    fun cloudId(dataKey: ByteArray, path: String) = if (path == Account.PATH) "account" else "r/" + nameHash(dataKey, path)

    /** What Prodify Cloud gets instead of the password. */
    fun cloudVerifier(password: String, email: String): String =
        hex(pbkdf2(password.toByteArray(), ("prodify-cloud-login:" + email.trim().lowercase()).toByteArray(), 300_000))

    // ---------- files ----------

    fun isEncryptedText(t: String) = t.startsWith("$TEXT_HEADER\n")
    fun isEncryptedBytes(b: ByteArray) = b.size > 8 && BYTES_MAGIC.indices.all { b[it] == BYTES_MAGIC[it] }

    fun encryptText(dataKey: ByteArray, text: String): String =
        "$TEXT_HEADER\n" + base64(seal(dataKey, text.toByteArray())).chunked(76).joinToString("") { it + "\n" }

    fun decryptText(dataKey: ByteArray, t: String): String =
        String(open(dataKey, unbase64(t.substring(TEXT_HEADER.length + 1).replace(Regex("\\s+"), ""))), Charsets.UTF_8)

    fun encryptBytes(dataKey: ByteArray, b: ByteArray): ByteArray = BYTES_MAGIC + seal(dataKey, b)
    fun decryptBytes(dataKey: ByteArray, b: ByteArray): ByteArray = open(dataKey, b.copyOfRange(8, b.size))
}
