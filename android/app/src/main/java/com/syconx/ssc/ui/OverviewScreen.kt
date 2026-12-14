package com.syconx.ssc.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import com.syconx.ssc.R
import com.syconx.ssc.data.Credentials
import com.syconx.ssc.data.LiveSample
import com.syconx.ssc.ui.theme.StatusColors
import kotlinx.coroutines.delay
import java.util.Locale

private const val LIVE_POLL_MS = 5_000L

@Composable
fun OverviewScreen(viewModel: PanelViewModel, credentials: Credentials) {
    val state by viewModel.overview.collectAsState()
    val samples by viewModel.samples.collectAsState()
    val liveSupported by viewModel.liveSupported.collectAsState()
    val context = LocalContext.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle

    LaunchedEffect(Unit) { if (state.data == null) viewModel.loadOverview() }
    // Live numbers refresh only while the app is on screen.
    LaunchedEffect(lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                viewModel.pollLive()
                delay(LIVE_POLL_MS)
            }
        }
    }

    LoadableScreen(state, onRefresh = viewModel::loadOverview) { overview ->
        val host = overview.host
        item {
            SectionCard(stringResource(R.string.overview_server)) {
                InfoRow(stringResource(R.string.overview_os), host.os)
                InfoRow(stringResource(R.string.overview_uptime), host.uptime)
                InfoRow(stringResource(R.string.overview_cpu_cores), host.cpuCores.toString())
                InfoRow(
                    stringResource(R.string.overview_load),
                    String.format(Locale.ROOT, "%.2f · %.2f · %.2f", host.load1, host.load5, host.load15),
                )
                InfoRow(stringResource(R.string.overview_sites), overview.sites.toString())
            }
        }
        item {
            SectionCard(stringResource(R.string.overview_usage)) {
                UsageBar(
                    stringResource(R.string.overview_memory),
                    host.memFraction,
                    stringResource(R.string.overview_memory_detail, host.memUsedMb / 1024.0, host.memTotalMb / 1024.0),
                )
                UsageBar(
                    stringResource(R.string.overview_disk),
                    host.diskFraction,
                    stringResource(R.string.overview_disk_detail, host.diskUsedGb, host.diskTotalGb),
                )
            }
        }
        item {
            SectionCard(stringResource(R.string.overview_live)) {
                if (!liveSupported) {
                    EmptyNote(stringResource(R.string.overview_live_unsupported))
                } else if (samples.size < 2) {
                    EmptyNote(stringResource(R.string.overview_live_waiting))
                } else {
                    val last = samples.last()
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                        LegendValue(stringResource(R.string.overview_cpu), "%.0f%%".format(Locale.ROOT, last.cpu), MaterialTheme.colorScheme.primary)
                        LegendValue(stringResource(R.string.overview_memory), "%.0f%%".format(Locale.ROOT, last.mem), StatusColors.warn)
                    }
                    LiveChart(samples, MaterialTheme.colorScheme.primary, StatusColors.warn)
                    InfoRow(
                        stringResource(R.string.overview_network),
                        stringResource(R.string.overview_network_detail, formatBytes(context, last.rx.toLong()), formatBytes(context, last.tx.toLong())),
                    )
                }
            }
        }
        item {
            SectionCard(stringResource(R.string.overview_connection)) {
                InfoRow(stringResource(R.string.overview_panel), credentials.baseUrl)
                InfoRow(stringResource(R.string.overview_token), overview.tokenLabel)
                InfoRow(stringResource(R.string.overview_access), stringResource(R.string.overview_access_read_only))
            }
        }
    }
}

@Composable
private fun LegendValue(label: String, value: String, color: Color) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        StatusDot(color)
        Text("$label $value", style = MaterialTheme.typography.bodyMedium)
    }
}

/** CPU and memory percent over the last few minutes, 0–100 % on the y axis. */
@Composable
private fun LiveChart(samples: List<LiveSample>, cpuColor: Color, memColor: Color) {
    val grid = MaterialTheme.colorScheme.outlineVariant
    Canvas(Modifier.fillMaxWidth().height(140.dp)) {
        val first = samples.first().at
        val span = (samples.last().at - first).coerceAtLeast(1L).toFloat()
        val dash = PathEffect.dashPathEffect(floatArrayOf(6f, 6f))
        listOf(0f, 0.5f, 1f).forEach { level ->
            val y = size.height * (1f - level)
            drawLine(grid, Offset(0f, y), Offset(size.width, y), strokeWidth = 1f, pathEffect = if (level == 0f) null else dash)
        }
        fun line(value: (LiveSample) -> Double, color: Color) {
            val path = Path()
            samples.forEachIndexed { index, sample ->
                val x = (sample.at - first) / span * size.width
                val y = size.height * (1f - (value(sample) / 100.0).coerceIn(0.0, 1.0).toFloat())
                if (index == 0) path.moveTo(x, y) else path.lineTo(x, y)
            }
            drawPath(path, color, style = Stroke(width = 3f))
        }
        line({ it.mem }, memColor)
        line({ it.cpu }, cpuColor)
    }
}
