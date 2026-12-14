package com.syconx.ssc.ui

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Card
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.syconx.ssc.R
import com.syconx.ssc.data.Site
import com.syconx.ssc.ui.theme.StatusColors

@Composable
fun SitesScreen(viewModel: PanelViewModel) {
    val state by viewModel.sites.collectAsState()
    var query by rememberSaveable { mutableStateOf("") }
    var expanded by rememberSaveable { mutableStateOf("") }

    LaunchedEffect(Unit) { if (state.data == null) viewModel.loadSites() }

    LoadableScreen(state, onRefresh = viewModel::loadSites) { sites ->
        item {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                placeholder = { Text(stringResource(R.string.sites_search, sites.size)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        }
        val needle = query.trim().lowercase()
        val shown = if (needle.isEmpty()) sites else sites.filter {
            it.domain.lowercase().contains(needle) || it.name.lowercase().contains(needle) ||
                it.owner.lowercase().contains(needle) || it.runtime.lowercase().contains(needle)
        }
        if (shown.isEmpty()) {
            item { EmptyNote(stringResource(if (sites.isEmpty()) R.string.sites_none else R.string.sites_no_match)) }
        }
        items(shown, key = { it.name }) { site ->
            SiteCard(site, open = expanded == site.name) {
                expanded = if (expanded == site.name) "" else site.name
            }
        }
    }
}

@Composable
private fun SiteCard(site: Site, open: Boolean, onToggle: () -> Unit) {
    Card(Modifier.fillMaxWidth().animateContentSize().clickable(onClick = onToggle)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Column(Modifier.weight(1f)) {
                    Text(
                        site.domain.ifBlank { site.name },
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        site.owner,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Tag(runtimeLabel(site))
            }
            if (open) {
                InfoRow(stringResource(R.string.site_name), site.name)
                InfoRow(stringResource(R.string.site_root), site.root, monospace = true)
                if (site.upstreamUrl.isNotBlank()) InfoRow(stringResource(R.string.site_upstream), site.upstreamUrl, monospace = true)
                if (site.database.isNotBlank()) InfoRow(stringResource(R.string.site_database), site.database)
                InfoRow(
                    stringResource(R.string.site_auto_deploy),
                    if (site.autoDeploy) stringResource(R.string.site_auto_deploy_on, site.autoDeployBranch.ifBlank { "main" })
                    else stringResource(R.string.state_off),
                )
                if (site.backupScheduleHours > 0 || site.backupLastRun > 0) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        StatusDot(
                            when (site.backupStatus) {
                                "success" -> StatusColors.ok
                                "failed", "failure", "error" -> StatusColors.bad
                                else -> StatusColors.idle
                            },
                        )
                        Text(
                            stringResource(R.string.site_backup, relativeTime(site.backupLastRun), site.backupStatus.ifBlank { "—" }),
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                }
                InfoRow(stringResource(R.string.site_created), relativeTime(site.createdAt))
            }
        }
    }
}

private fun runtimeLabel(site: Site): String = when {
    site.runtime == "php" && site.phpVersion.isNotBlank() -> "PHP ${site.phpVersion}"
    site.runtime == "node" && site.nodeVersion.isNotBlank() -> "Node ${site.nodeVersion}"
    site.runtime.isNotBlank() -> site.runtime.replace('_', ' ').replaceFirstChar { it.uppercase() }
    else -> "—"
}
