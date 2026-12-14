package com.syconx.ssc.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.syconx.ssc.R
import com.syconx.ssc.data.UpgradablePackage
import com.syconx.ssc.data.Updates
import com.syconx.ssc.ui.theme.StatusColors

@Composable
fun UpdatesScreen(viewModel: PanelViewModel) {
    val state by viewModel.updates.collectAsState()
    LaunchedEffect(Unit) { if (state.data == null) viewModel.loadUpdates() }

    // Pulling down asks the server to check again instead of using its cache.
    LoadableScreen(state, onRefresh = { viewModel.loadUpdates(fresh = true) }) { updates ->
        item { SummaryCard(updates) }
        item {
            SectionCard(stringResource(R.string.updates_kernel)) {
                InfoRow(stringResource(R.string.updates_running), updates.runningKernel, monospace = true)
                InfoRow(
                    stringResource(R.string.updates_latest),
                    updates.latestKernel.ifBlank { updates.runningKernel },
                    monospace = true,
                )
                InfoRow(stringResource(R.string.updates_livepatch), updates.livepatch.ifBlank { stringResource(R.string.state_off) })
                InfoRow(
                    stringResource(R.string.updates_auto),
                    when {
                        !updates.autoUpdatesInstalled -> stringResource(R.string.updates_auto_missing)
                        updates.autoUpdatesEnabled -> stringResource(R.string.state_on)
                        else -> stringResource(R.string.state_off)
                    },
                )
                if (updates.scheduledRebootAt > 0) {
                    InfoRow(stringResource(R.string.updates_scheduled_reboot), relativeTime(updates.scheduledRebootAt))
                }
                InfoRow(stringResource(R.string.updates_checked), relativeTime(updates.collectedAt))
            }
        }
        if (updates.rebootRisks.isNotEmpty()) {
            item {
                SectionCard(stringResource(R.string.updates_reboot_risks)) {
                    updates.rebootRisks.forEach { risk ->
                        InfoRow(
                            risk.user,
                            stringResource(
                                if (!risk.startupEnabled) R.string.updates_risk_no_startup else R.string.updates_risk_unsaved,
                                risk.online,
                            ),
                        )
                    }
                }
            }
        }
        if (updates.servicesNeedingRestart.isNotEmpty()) {
            item {
                SectionCard(stringResource(R.string.updates_restart_services)) {
                    Text(updates.servicesNeedingRestart.joinToString(", "), style = MaterialTheme.typography.bodyMedium)
                }
            }
        }
        updates.notes.forEach { note -> item { ErrorCard(note) } }
        item {
            Text(
                pluralStringResource(R.plurals.updates_packages, updates.packages.size, updates.packages.size),
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.padding(top = 8.dp),
            )
        }
        if (updates.packages.isEmpty()) {
            item { EmptyNote(stringResource(R.string.updates_up_to_date)) }
        }
        items(updates.packages, key = { it.name }) { PackageRow(it) }
    }
}

@Composable
private fun SummaryCard(updates: Updates) {
    val critical = updates.rebootRequired || updates.securityCount > 0
    Card(
        colors = CardDefaults.cardColors(
            containerColor = if (critical) MaterialTheme.colorScheme.tertiaryContainer else MaterialTheme.colorScheme.surfaceContainer,
        ),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(updates.os, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (updates.securityCount > 0) {
                    Tag(
                        pluralStringResource(R.plurals.updates_security, updates.securityCount, updates.securityCount),
                        color = StatusColors.bad.copy(alpha = 0.15f),
                        textColor = StatusColors.bad,
                    )
                }
                if (updates.cveCount > 0) {
                    Tag(pluralStringResource(R.plurals.updates_cves, updates.cveCount, updates.cveCount))
                }
                if (updates.kernelPending) Tag(stringResource(R.string.updates_kernel_pending))
            }
            if (updates.rebootRequired) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatusDot(StatusColors.warn)
                    Text(stringResource(R.string.updates_reboot_required), style = MaterialTheme.typography.bodyMedium)
                }
            }
            if (!critical && updates.packages.isEmpty()) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatusDot(StatusColors.ok)
                    Text(stringResource(R.string.updates_up_to_date), style = MaterialTheme.typography.bodyMedium)
                }
            }
        }
    }
}

@Composable
private fun PackageRow(pkg: UpgradablePackage) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    pkg.name,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                if (pkg.security) Tag(stringResource(R.string.updates_tag_security), color = StatusColors.bad.copy(alpha = 0.15f), textColor = StatusColors.bad)
                if (pkg.kernel) Tag(stringResource(R.string.updates_tag_kernel))
            }
            Text(
                "${pkg.installed} → ${pkg.candidate}",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (pkg.cves.isNotEmpty()) {
                Text(
                    pkg.cves.take(4).joinToString(", ") + if (pkg.cves.size > 4) " +${pkg.cves.size - 4}" else "",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}
