package com.syconx.ssc.data

import org.json.JSONArray
import org.json.JSONObject

// Models for the panel's read-only API (/api/v1). Parsing is lenient: a
// missing field falls back to an empty value so a newer panel that adds or
// drops a field does not break the app.

data class HostInfo(
    val hostname: String,
    val os: String,
    val uptime: String,
    val cpuCores: Int,
    val memTotalMb: Long,
    val memUsedMb: Long,
    val diskTotalGb: Long,
    val diskUsedGb: Long,
    val load1: Double,
    val load5: Double,
    val load15: Double,
) {
    val memFraction: Float get() = fraction(memUsedMb, memTotalMb)
    val diskFraction: Float get() = fraction(diskUsedGb, diskTotalGb)
}

data class Overview(
    val appName: String,
    val tokenLabel: String,
    val account: String,
    val host: HostInfo,
    val sites: Int,
    val serverTime: Long,
)

data class LiveSample(
    val at: Long,
    val cpu: Double,
    val mem: Double,
    val memUsedMb: Long,
    val load1: Double,
    val rx: Double,
    val tx: Double,
)

data class Live(
    val supported: Boolean,
    val intervalMs: Long,
    val samples: List<LiveSample>,
    val host: HostInfo,
)

data class Site(
    val name: String,
    val domain: String,
    val owner: String,
    val runtime: String,
    val phpVersion: String,
    val nodeVersion: String,
    val upstreamUrl: String,
    val root: String,
    val database: String,
    val autoDeploy: Boolean,
    val autoDeployBranch: String,
    val backupStatus: String,
    val backupLastRun: Long,
    val backupScheduleHours: Int,
    val createdAt: Long,
)

data class Pm2Process(
    val user: String,
    val id: Int,
    val name: String,
    val status: String,
    val pid: Int,
    val cpu: Double,
    val memoryBytes: Long,
    val restarts: Int,
    val uptimeSinceMs: Long,
    val execMode: String,
    val cwd: String,
    val nodeVersion: String,
    val site: String,
)

data class Pm2Error(val user: String, val error: String)

data class Pm2Overview(
    val processes: List<Pm2Process>,
    val errors: List<Pm2Error>,
    val online: Int,
    val stopped: Int,
    val errored: Int,
)

data class UpgradablePackage(
    val name: String,
    val installed: String,
    val candidate: String,
    val security: Boolean,
    val kernel: Boolean,
    val cves: List<String>,
    val urgency: String,
)

data class Pm2BootStatus(
    val user: String,
    val online: Int,
    val startupEnabled: Boolean,
    val saved: Boolean,
    val unsaved: List<String>,
)

data class Updates(
    val os: String,
    val runningKernel: String,
    val latestKernel: String,
    val kernelPending: Boolean,
    val rebootRequired: Boolean,
    val rebootPackages: List<String>,
    val listsUpdatedAt: Long,
    val packages: List<UpgradablePackage>,
    val securityCount: Int,
    val cveCount: Int,
    val livepatch: String,
    val servicesNeedingRestart: List<String>,
    val microcodePending: Boolean,
    val autoUpdatesEnabled: Boolean,
    val autoUpdatesInstalled: Boolean,
    val autoUpdatesLastRun: String,
    val scheduledRebootAt: Long,
    val rebootRisks: List<Pm2BootStatus>,
    val notes: List<String>,
    val collectedAt: Long,
)

data class AuditEntry(
    val id: Long,
    val actor: String,
    val action: String,
    val target: String,
    val outcome: String,
    val metadata: String,
    val createdAt: Long,
) {
    val failed: Boolean get() = outcome == "failure"
}

private fun fraction(used: Long, total: Long): Float =
    if (total <= 0) 0f else (used.toFloat() / total.toFloat()).coerceIn(0f, 1f)

private fun JSONObject.str(key: String): String = if (isNull(key)) "" else optString(key, "")

private fun JSONArray?.strings(): List<String> =
    if (this == null) emptyList() else (0 until length()).map { optString(it, "") }.filter { it.isNotBlank() }

private inline fun <T> JSONArray?.objects(map: (JSONObject) -> T): List<T> =
    if (this == null) emptyList() else (0 until length()).mapNotNull { optJSONObject(it)?.let(map) }

object PanelJson {
    fun host(o: JSONObject?): HostInfo {
        val j = o ?: JSONObject()
        return HostInfo(
            hostname = j.str("hostname"),
            os = j.str("os"),
            uptime = j.str("uptime"),
            cpuCores = j.optInt("cpu_cores"),
            memTotalMb = j.optLong("mem_total_mb"),
            memUsedMb = j.optLong("mem_used_mb"),
            diskTotalGb = j.optLong("disk_total_gb"),
            diskUsedGb = j.optLong("disk_used_gb"),
            load1 = j.optDouble("load1", 0.0),
            load5 = j.optDouble("load5", 0.0),
            load15 = j.optDouble("load15", 0.0),
        )
    }

    fun overview(j: JSONObject) = Overview(
        appName = j.str("app_name"),
        tokenLabel = j.str("token_label"),
        account = j.str("account"),
        host = host(j.optJSONObject("host")),
        sites = j.optInt("sites"),
        serverTime = j.optLong("server_time"),
    )

    fun live(j: JSONObject) = Live(
        supported = j.optBoolean("supported"),
        intervalMs = j.optLong("interval_ms", 2000),
        samples = j.optJSONArray("samples").objects {
            LiveSample(
                at = it.optLong("t"),
                cpu = it.optDouble("cpu", 0.0),
                mem = it.optDouble("mem", 0.0),
                memUsedMb = it.optLong("mem_used_mb"),
                load1 = it.optDouble("load1", 0.0),
                rx = it.optDouble("rx", 0.0),
                tx = it.optDouble("tx", 0.0),
            )
        },
        host = host(j.optJSONObject("host")),
    )

    fun sites(j: JSONObject): List<Site> = j.optJSONArray("sites").objects {
        Site(
            name = it.str("name"),
            domain = it.str("domain"),
            owner = it.str("owner"),
            runtime = it.str("runtime"),
            phpVersion = it.str("php_version"),
            nodeVersion = it.str("node_version"),
            upstreamUrl = it.str("upstream_url"),
            root = it.str("root"),
            database = it.str("database"),
            autoDeploy = it.optBoolean("auto_deploy"),
            autoDeployBranch = it.str("auto_deploy_branch"),
            backupStatus = it.str("backup_status"),
            backupLastRun = it.optLong("backup_last_run"),
            backupScheduleHours = it.optInt("backup_schedule_hours"),
            createdAt = it.optLong("created_at"),
        )
    }.sortedBy { it.domain.ifBlank { it.name }.lowercase() }

    fun pm2(j: JSONObject) = Pm2Overview(
        processes = j.optJSONArray("processes").objects {
            Pm2Process(
                user = it.str("user"),
                id = it.optInt("id"),
                name = it.str("name"),
                status = it.str("status"),
                pid = it.optInt("pid"),
                cpu = it.optDouble("cpu", 0.0),
                memoryBytes = it.optLong("memory_bytes"),
                restarts = it.optInt("restarts"),
                uptimeSinceMs = it.optLong("uptime_since_ms"),
                execMode = it.str("exec_mode"),
                cwd = it.str("cwd"),
                nodeVersion = it.str("node_version"),
                site = it.str("site"),
            )
        },
        errors = j.optJSONArray("errors").objects { Pm2Error(it.str("user"), it.str("error").trim()) },
        online = j.optInt("online"),
        stopped = j.optInt("stopped"),
        errored = j.optInt("errored"),
    )

    fun updates(j: JSONObject): Updates {
        val auto = j.optJSONObject("auto_updates") ?: JSONObject()
        val reboot = j.optJSONObject("scheduled_reboot")
        val packages = j.optJSONArray("packages").objects {
            UpgradablePackage(
                name = it.str("name"),
                installed = it.str("installed"),
                candidate = it.str("candidate"),
                security = it.optBoolean("security"),
                kernel = it.optBoolean("kernel"),
                cves = it.optJSONArray("cves").strings(),
                urgency = it.str("urgency"),
            )
        }
        return Updates(
            os = j.str("os"),
            runningKernel = j.str("running_kernel"),
            latestKernel = j.str("latest_kernel"),
            kernelPending = j.optBoolean("kernel_pending"),
            rebootRequired = j.optBoolean("reboot_required"),
            rebootPackages = j.optJSONArray("reboot_packages").strings(),
            listsUpdatedAt = j.optLong("lists_updated_at"),
            // Security fixes first, then by name.
            packages = packages.sortedWith(compareBy({ !it.security }, { it.name })),
            securityCount = j.optInt("security_count"),
            cveCount = j.optInt("cve_count"),
            livepatch = j.str("livepatch"),
            servicesNeedingRestart = j.optJSONArray("services_needing_restart").strings(),
            microcodePending = j.optBoolean("microcode_pending"),
            autoUpdatesEnabled = auto.optBoolean("enabled"),
            autoUpdatesInstalled = auto.optBoolean("installed"),
            autoUpdatesLastRun = auto.str("last_run"),
            scheduledRebootAt = reboot?.optLong("at") ?: 0L,
            rebootRisks = j.optJSONArray("reboot_risks").objects {
                Pm2BootStatus(
                    user = it.str("user"),
                    online = it.optInt("online"),
                    startupEnabled = it.optBoolean("startup_enabled"),
                    saved = it.optBoolean("saved"),
                    unsaved = it.optJSONArray("unsaved").strings(),
                )
            },
            notes = j.optJSONArray("notes").strings(),
            collectedAt = j.optLong("collected_at"),
        )
    }

    fun audit(j: JSONObject): List<AuditEntry> = j.optJSONArray("entries").objects {
        AuditEntry(
            id = it.optLong("id"),
            actor = it.str("actor"),
            action = it.str("action"),
            target = it.str("target"),
            outcome = it.str("outcome"),
            metadata = it.str("metadata"),
            createdAt = it.optLong("created_at"),
        )
    }
}
