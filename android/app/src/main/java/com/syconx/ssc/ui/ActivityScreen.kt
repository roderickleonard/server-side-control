package com.syconx.ssc.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.syconx.ssc.R
import com.syconx.ssc.data.AuditEntry
import com.syconx.ssc.ui.theme.StatusColors

@Composable
fun ActivityScreen(viewModel: PanelViewModel) {
    val state by viewModel.audit.collectAsState()
    val failuresOnly by viewModel.auditFailuresOnly.collectAsState()
    LaunchedEffect(Unit) { if (state.data == null) viewModel.loadAudit() }

    LoadableScreen(state, onRefresh = viewModel::loadAudit) { entries ->
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(
                    selected = !failuresOnly,
                    onClick = { viewModel.setAuditFailuresOnly(false) },
                    label = { Text(stringResource(R.string.activity_all)) },
                )
                FilterChip(
                    selected = failuresOnly,
                    onClick = { viewModel.setAuditFailuresOnly(true) },
                    label = { Text(stringResource(R.string.activity_failures)) },
                )
            }
        }
        if (entries.isEmpty()) {
            item { EmptyNote(stringResource(R.string.activity_none)) }
        }
        items(entries, key = { it.id }) { AuditRow(it) }
    }
}

@Composable
private fun AuditRow(entry: AuditEntry) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                StatusDot(if (entry.failed) StatusColors.bad else StatusColors.ok)
                Text(
                    entry.action,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    relativeTime(entry.createdAt),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Text(
                listOf(entry.actor, entry.target).filter { it.isNotBlank() }.distinct().joinToString(" → "),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}
