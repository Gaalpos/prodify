package io.prodify.app.data

import java.io.File

/** Where the Markdown files live. Paths are relative and use "/" (spec/FORMATS.md). Raw text is as stored. */
interface FileStore {
    fun readAll(): Map<String, String>
    fun write(path: String, raw: String)
    fun delete(path: String)
}

/**
 * A folder on the device. For now the app's own folder; a folder picked with the system picker (so Syncthing and
 * the like can sync it) comes later as a second FileStore.
 */
class DirectoryStore(private val root: File) : FileStore {
    override fun readAll(): Map<String, String> {
        if (!root.isDirectory) return emptyMap()
        return root.walkTopDown()
            .onEnter { it == root || !it.name.startsWith(".") }
            .filter { it.isFile && it.name.endsWith(".md") && !it.name.startsWith(".") }
            .associate { it.relativeTo(root).invariantSeparatorsPath to it.readText() }
    }

    override fun write(path: String, raw: String) {
        val f = File(root, path)
        f.parentFile?.mkdirs()
        // Written next to the file first, so a crash never leaves half a file.
        val tmp = File(f.parentFile, ".${f.name}.tmp")
        tmp.writeText(raw)
        if (!tmp.renameTo(f)) { f.delete(); tmp.renameTo(f) }
    }

    override fun delete(path: String) {
        File(root, path).delete()
    }
}

/**
 * The person's files as plain text, whatever the store holds. Mirrors FS / DISK in src/app.js: reads decrypt,
 * writes encrypt when the account asks for it (never the account file itself), and only changed files are written.
 */
class Vault(private val store: FileStore) {
    sealed interface State {
        data object Empty : State
        data class Locked(val account: Account) : State
        data class Open(val files: Map<String, String>) : State
    }

    private var raw: Map<String, String> = emptyMap()
    private var plain: MutableMap<String, String> = mutableMapOf()
    private var account: Account? = null
    private var dataKey: ByteArray? = null

    var state: State = State.Empty
        private set

    fun load(): State {
        raw = store.readAll()
        account = Account.parse(raw[Account.PATH])
        val acct = account
        state = if (acct != null && dataKey == null && raw.values.any(Crypto::isEncryptedText)) State.Locked(acct) else decryptAll()
        return state
    }

    /** Unlocks with the account password (or the recovery key). False when it's wrong. */
    fun unlock(secret: String, recovery: Boolean = false): Boolean {
        val acct = account ?: return false
        val key = Crypto.unlock(acct, secret, recovery) ?: return false
        dataKey = key
        state = decryptAll()
        return true
    }

    private fun decryptAll(): State {
        val key = dataKey
        plain = raw.mapNotNull { (k, v) ->
            when {
                !Crypto.isEncryptedText(v) -> k to v
                key != null -> runCatching { k to Crypto.decryptText(key, v) }.getOrNull()
                else -> null
            }
        }.toMap().toMutableMap()
        return State.Open(plain.toMap())
    }

    /** Writes the changed files (null deletes one) and returns the new state. */
    fun update(changes: Map<String, String?>): State {
        val acct = account
        val key = dataKey
        for ((path, text) in changes) {
            if (text == null) {
                store.delete(path); plain.remove(path); continue
            }
            if (plain[path] == text) continue
            val out = if (acct?.encrypted == true && key != null && path != Account.PATH) Crypto.encryptText(key, text) else text
            store.write(path, out)
            plain[path] = text
        }
        state = State.Open(plain.toMap())
        return state
    }
}
