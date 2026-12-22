@file:OptIn(ExperimentalMaterial3ExpressiveApi::class, ExperimentalMaterial3Api::class)

package io.prodify.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.LargeFlexibleTopAppBar
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MediumFloatingActionButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import io.prodify.app.AppViewModel
import io.prodify.app.R
import io.prodify.app.data.Task
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle

@Composable
fun TasksScreen(vm: AppViewModel, modifier: Modifier = Modifier) {
    val tasks = vm.tasks()
    val open = tasks.count { !it.done }
    val today = LocalDate.now()
    val scroll = TopAppBarDefaults.exitUntilCollapsedScrollBehavior()
    var adding by rememberSaveable { mutableStateOf(false) }

    Scaffold(
        modifier = modifier.nestedScroll(scroll.nestedScrollConnection),
        contentWindowInsets = WindowInsets(0, 0, 0, 0),
        topBar = {
            LargeFlexibleTopAppBar(
                title = { Text(stringResource(R.string.nav_tasks)) },
                subtitle = { Text(pluralStringResource(R.plurals.open_tasks, open, open)) },
                scrollBehavior = scroll,
            )
        },
        floatingActionButton = {
            MediumFloatingActionButton(onClick = { adding = true }) {
                Icon(Icons.Rounded.Add, contentDescription = stringResource(R.string.add_task))
            }
        },
    ) { padding ->
        if (tasks.isEmpty()) {
            Empty(Modifier.padding(padding))
        } else {
            // Open tasks first, each group in file order (the index is the task's place in tasks.md).
            val rows = tasks.withIndex().sortedBy { it.value.done }
            LazyColumn(Modifier.fillMaxSize(), contentPadding = padding) {
                items(rows, key = { it.index }) { (i, t) ->
                    TaskRow(t, today, onToggle = { vm.toggleTask(i) }, modifier = Modifier.animateItem())
                }
            }
        }
    }

    if (adding) AddTaskDialog(onAdd = { vm.addTask(it); adding = false }, onDismiss = { adding = false })
}

@Composable
private fun TaskRow(t: Task, today: LocalDate, onToggle: () -> Unit, modifier: Modifier = Modifier) {
    val colors = MaterialTheme.colorScheme
    val due = dueLabel(t, today)
    val subs = if (t.subtasks.isEmpty()) null else "${t.subtasks.count { it.done }}/${t.subtasks.size}"
    val dot = priorityColor(t.priority)
    ListItem(
        modifier = modifier,
        leadingContent = { Checkbox(checked = t.done, onCheckedChange = { onToggle() }) },
        headlineContent = {
            Text(
                t.title,
                color = if (t.done) colors.onSurfaceVariant else colors.onSurface,
                textDecoration = if (t.done) TextDecoration.LineThrough else null,
            )
        },
        supportingContent = if (due == null && subs == null) null else {
            {
                Text(
                    listOfNotNull(due?.first, subs).joinToString(" · "),
                    color = if (due?.second == true) colors.error else colors.onSurfaceVariant,
                )
            }
        },
        // Priority as a small dot (no stripes or glows).
        trailingContent = if (dot == null) null else {
            { Box(Modifier.size(10.dp).background(dot, CircleShape)) }
        },
    )
}

/** "Due today", "Tomorrow", "Overdue · Jan 3" or a date; the flag says it's overdue. */
@Composable
private fun dueLabel(t: Task, today: LocalDate): Pair<String, Boolean>? {
    if (t.due.isEmpty() || t.done) return null
    val d = runCatching { LocalDate.parse(t.due) }.getOrNull() ?: return null
    val date = d.format(DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM))
    return when {
        d.isBefore(today) -> "${stringResource(R.string.overdue)} · $date" to true
        d == today -> stringResource(R.string.due_today) to false
        d == today.plusDays(1) -> stringResource(R.string.tomorrow) to false
        else -> date to false
    }
}

@Composable
private fun priorityColor(p: String): Color? = when (p) {
    "high" -> MaterialTheme.colorScheme.error
    "medium" -> MaterialTheme.colorScheme.tertiary
    "low" -> MaterialTheme.colorScheme.outline
    else -> null
}

@Composable
private fun Empty(modifier: Modifier) {
    Column(modifier.fillMaxSize(), horizontalAlignment = Alignment.CenterHorizontally) {
        Icon(
            Icons.Rounded.CheckCircle, contentDescription = null,
            tint = MaterialTheme.colorScheme.primary, modifier = Modifier.padding(top = 96.dp, bottom = 16.dp).size(56.dp),
        )
        Text(stringResource(R.string.no_tasks), style = MaterialTheme.typography.titleMedium)
    }
}

@Composable
private fun AddTaskDialog(onAdd: (String) -> Unit, onDismiss: () -> Unit) {
    var title by rememberSaveable { mutableStateOf("") }
    val focus = remember { FocusRequester() }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.new_task)) },
        text = {
            OutlinedTextField(
                value = title,
                onValueChange = { title = it },
                singleLine = true,
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences, imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = { onAdd(title) }),
                modifier = Modifier.fillMaxWidth().focusRequester(focus),
            )
            LaunchedEffect(Unit) { focus.requestFocus() }
        },
        confirmButton = { TextButton(onClick = { onAdd(title) }, enabled = title.isNotBlank()) { Text(stringResource(R.string.add)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}
