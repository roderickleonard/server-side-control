package com.syconx.ssc.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.syconx.ssc.R
import com.syconx.ssc.data.Pm2Process
import com.syconx.ssc.ui.theme.StatusColors
import java.util.Locale

@Composable
fun ProcessesScreen(viewModel: PanelViewModel) {
    val state by viewModel.pm2.collectAsState()
    LaunchedEffect(Unit) { if (state.data == null) viewModel.loadPm2() }

    LoadableScreen(state, onRefresh = viewModel::loadPm2) { pm2 ->
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                CountCard(stringResource(R.string.pm2_online), pm2.online, StatusColors.ok, Modifier.weight(1f))
                CountCard(stringResource(R.string.pm2_stopped), pm2.stopped, StatusColors.idle, Modifier.weight(1f))
                CountCard(stringResource(R.string.pm2_errored), pm2.errored, StatusColors.bad, Modifier.weight(1f))
            }
        }
        if (pm2.errors.isNotEmpty()) {
            item {
                SectionCard(stringResource(R.string.pm2_unreadable)) {
                    pm2.errors.forEach { InfoRow(it.user, it.error) }
                }
            }
        }
        if (pm2.processes.isEmpty() && pm2.errors.isEmpty()) {
            item { EmptyNote(stringResource(R.string.pm2_none)) }
        }
        items(pm2.processes, key = { "${it.user}/${it.id}" }) { ProcessCard(it) }
    }
}

@Composable
private fun CountCard(label: String, count: Int, color: Color, modifier: Modifier) {
    Card(modifier) {
        Column(Modifier.padding(12.dp)) {
            Text(count.toString(), style = MaterialTheme.typography.headlineSmall, color = color, fontWeight = FontWeight.SemiBold)
            Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun ProcessCard(process: Pm2Process) {
    val context = LocalContext.current
    val color = when (process.status) {
        "online", "launching" -> StatusColors.ok
        "errored" -> StatusColors.bad
        else -> StatusColors.idle
    }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                StatusDot(color)
                Text(
                    process.name,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Tag(process.status, color = color.copy(alpha = 0.15f), textColor = color)
            }
            Text(
                listOf(process.site.ifBlank { null }, process.user).filterNotNull().joinToString(" · "),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                stringResource(
                    R.string.pm2_stats,
                    String.format(Locale.ROOT, "%.0f", process.cpu),
                    formatBytes(context, process.memoryBytes),
                    process.restarts,
                ),
                style = MaterialTheme.typography.bodyMedium,
            )
            if (process.uptimeSinceMs > 0 && color == StatusColors.ok) {
                Text(
                    stringResource(R.string.pm2_up_since, relativeTime(process.uptimeSinceMs / 1000)),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}
