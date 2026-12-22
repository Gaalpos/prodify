@file:OptIn(ExperimentalMaterial3ExpressiveApi::class)

package io.prodify.app.ui

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AutoStories
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.rounded.AutoStories
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.MoreHoriz
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.ShortNavigationBar
import androidx.compose.material3.ShortNavigationBarItem
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import io.prodify.app.AppViewModel
import io.prodify.app.R
import io.prodify.app.ui.screens.ComingSoonScreen
import io.prodify.app.ui.screens.TasksScreen
import io.prodify.app.ui.screens.UnlockScreen

/** The tab bar sections. The desktop app's other sections live under More until they come to Android. */
enum class Section(@param:StringRes val label: Int, val icon: ImageVector, val selectedIcon: ImageVector) {
    Home(R.string.nav_home, Icons.Outlined.Home, Icons.Rounded.Home),
    Tasks(R.string.nav_tasks, Icons.Outlined.CheckCircle, Icons.Rounded.CheckCircle),
    Notes(R.string.nav_notes, Icons.Outlined.Description, Icons.Rounded.Description),
    Journal(R.string.nav_journal, Icons.Outlined.AutoStories, Icons.Rounded.AutoStories),
    More(R.string.nav_more, Icons.Rounded.MoreHoriz, Icons.Rounded.MoreHoriz),
}

@Composable
fun ProdifyRoot(vm: AppViewModel) {
    when (val ui = vm.ui) {
        AppViewModel.Ui.Loading -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { LoadingIndicator() }
        is AppViewModel.Ui.Locked -> UnlockScreen(ui, vm::unlock)
        is AppViewModel.Ui.Ready -> Sections(vm)
    }
}

@Composable
private fun Sections(vm: AppViewModel) {
    var section by rememberSaveable { mutableStateOf(Section.Tasks) }
    Scaffold(
        containerColor = MaterialTheme.colorScheme.surface,
        // Each section draws its own top app bar, which takes care of the status bar.
        contentWindowInsets = WindowInsets(0, 0, 0, 0),
        bottomBar = {
            ShortNavigationBar {
                Section.entries.forEach { s ->
                    val selected = s == section
                    ShortNavigationBarItem(
                        selected = selected,
                        onClick = { section = s },
                        icon = { Icon(if (selected) s.selectedIcon else s.icon, contentDescription = null) },
                        label = { Text(stringResource(s.label)) },
                    )
                }
            }
        },
    ) { padding ->
        val m = Modifier.padding(padding)
        when (section) {
            Section.Tasks -> TasksScreen(vm, m)
            else -> ComingSoonScreen(stringResource(section.label), section.selectedIcon, m)
        }
    }
}
