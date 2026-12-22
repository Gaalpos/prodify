package io.prodify.app

import android.app.Application
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.prodify.app.data.DirectoryStore
import io.prodify.app.data.Task
import io.prodify.app.data.Tasks
import io.prodify.app.data.Vault
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.time.LocalDate

/** The app's state: the data folder (through Vault) and what the screens show from it. */
class AppViewModel(app: Application) : AndroidViewModel(app) {
    sealed interface Ui {
        data object Loading : Ui
        data class Locked(val name: String, val wrong: Boolean = false, val busy: Boolean = false) : Ui
        data class Ready(val files: Map<String, String>) : Ui
    }

    // The app's own folder for now. Picking a shared folder (Syncthing…) and Prodify Cloud come next (spec/PARITY.md).
    private val vault = Vault(DirectoryStore(File(app.filesDir, "Prodify")))

    var ui: Ui by mutableStateOf<Ui>(Ui.Loading)
        private set

    init {
        viewModelScope.launch { show(withContext(Dispatchers.IO) { vault.load() }) }
    }

    private fun show(s: Vault.State) {
        ui = when (s) {
            is Vault.State.Locked -> Ui.Locked(s.account.name)
            is Vault.State.Open -> Ui.Ready(s.files)
            Vault.State.Empty -> Ui.Ready(emptyMap())
        }
    }

    /** PBKDF2 with 600,000 rounds takes a moment, so it runs off the main thread while a LoadingIndicator shows. */
    fun unlock(secret: String, recovery: Boolean) {
        val locked = ui as? Ui.Locked ?: return
        ui = locked.copy(busy = true, wrong = false)
        viewModelScope.launch {
            val ok = withContext(Dispatchers.Default) { vault.unlock(secret, recovery) }
            if (ok) show(vault.state) else ui = locked.copy(busy = false, wrong = true)
        }
    }

    private val today get() = LocalDate.now().toString()

    fun tasks(): List<Task> = (ui as? Ui.Ready)?.files?.get(Tasks.PATH)?.let(Tasks::parse).orEmpty()

    // Edits run one at a time, each on the file as the previous one left it, so quick taps never undo each other.
    private val edits = Mutex()

    private fun editTasks(change: (List<Task>) -> List<Task>) {
        viewModelScope.launch {
            val s = edits.withLock {
                withContext(Dispatchers.IO) {
                    val current = (vault.state as? Vault.State.Open)?.files?.get(Tasks.PATH)?.let(Tasks::parse).orEmpty()
                    vault.update(mapOf(Tasks.PATH to Tasks.write(change(current))))
                }
            }
            show(s)
        }
    }

    fun toggleTask(index: Int) = editTasks { ts -> if (index in ts.indices) Tasks.toggle(ts, index, today) else ts }

    fun addTask(title: String) {
        if (title.isBlank()) return
        editTasks { ts -> ts + Task(done = false, title = title.trim(), added = today) }
    }
}
