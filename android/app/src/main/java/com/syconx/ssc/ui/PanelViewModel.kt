package com.syconx.ssc.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.syconx.ssc.data.AuditEntry
import com.syconx.ssc.data.CredentialStore
import com.syconx.ssc.data.Credentials
import com.syconx.ssc.data.LiveSample
import com.syconx.ssc.data.Overview
import com.syconx.ssc.data.PanelClient
import com.syconx.ssc.data.PanelException
import com.syconx.ssc.data.Pm2Overview
import com.syconx.ssc.data.Site
import com.syconx.ssc.data.Updates
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** One screen's data: what was loaded last, whether a load is running, and the last error. */
data class Loadable<T>(
    val data: T? = null,
    val loading: Boolean = false,
    val error: PanelException? = null,
)

data class ConnectState(
    val busy: Boolean = false,
    val error: PanelException? = null,
)

class PanelViewModel(application: Application) : AndroidViewModel(application) {

    private val store = CredentialStore(application)
    private var client: PanelClient? = null

    private val _credentials = MutableStateFlow<Credentials?>(null)
    val credentials: StateFlow<Credentials?> = _credentials.asStateFlow()

    private val _connect = MutableStateFlow(ConnectState())
    val connect: StateFlow<ConnectState> = _connect.asStateFlow()

    val overview = MutableStateFlow(Loadable<Overview>())
    val sites = MutableStateFlow(Loadable<List<Site>>())
    val pm2 = MutableStateFlow(Loadable<Pm2Overview>())
    val updates = MutableStateFlow(Loadable<Updates>())
    val audit = MutableStateFlow(Loadable<List<AuditEntry>>())

    /** Live CPU/memory samples, newest last, at most five minutes. */
    private val _samples = MutableStateFlow<List<LiveSample>>(emptyList())
    val samples: StateFlow<List<LiveSample>> = _samples.asStateFlow()
    private val _liveSupported = MutableStateFlow(true)
    val liveSupported: StateFlow<Boolean> = _liveSupported.asStateFlow()

    private val _auditFailuresOnly = MutableStateFlow(false)
    val auditFailuresOnly: StateFlow<Boolean> = _auditFailuresOnly.asStateFlow()

    private val jobs = mutableMapOf<String, Job>()

    /** The address to prefill on the connect screen after a sign-out. */
    var lastAddress: String = ""
        private set

    init {
        store.load()?.let { saved ->
            try {
                client = PanelClient(saved.baseUrl, saved.token)
                _credentials.value = saved
            } catch (e: PanelException) {
                store.clear()
            }
        }
    }

    fun connect(address: String, token: String) {
        val baseUrl = PanelClient.normalizeBaseUrl(address)
        val trimmed = token.trim()
        if (baseUrl == null) {
            _connect.value = ConnectState(error = PanelException.InvalidUrl())
            return
        }
        if (!trimmed.startsWith("sscro_")) {
            _connect.value = ConnectState(error = PanelException.Unauthorized())
            return
        }
        _connect.value = ConnectState(busy = true)
        viewModelScope.launch {
            try {
                val candidate = PanelClient(baseUrl, trimmed)
                val first = candidate.overview()
                val saved = Credentials(baseUrl, trimmed)
                store.save(saved)
                client = candidate
                overview.value = Loadable(data = first)
                _credentials.value = saved
                _connect.value = ConnectState()
            } catch (e: PanelException) {
                _connect.value = ConnectState(error = e)
            }
        }
    }

    fun disconnect() {
        _credentials.value?.let { lastAddress = it.baseUrl }
        jobs.values.forEach { it.cancel() }
        jobs.clear()
        store.clear()
        client = null
        overview.value = Loadable()
        sites.value = Loadable()
        pm2.value = Loadable()
        updates.value = Loadable()
        audit.value = Loadable()
        _samples.value = emptyList()
        _credentials.value = null
        _connect.value = ConnectState()
    }

    fun loadOverview() = load("overview", overview) { it.overview() }
    fun loadSites() = load("sites", sites) { it.sites() }
    fun loadPm2() = load("pm2", pm2) { it.pm2() }
    fun loadUpdates(fresh: Boolean = false) = load("updates", updates) { it.updates(fresh) }
    fun loadAudit() = load("audit", audit) { it.audit(_auditFailuresOnly.value) }

    fun setAuditFailuresOnly(value: Boolean) {
        if (_auditFailuresOnly.value == value) return
        _auditFailuresOnly.value = value
        audit.value = Loadable()
        loadAudit()
    }

    /** Fetches the samples taken since the newest one the app has. */
    suspend fun pollLive() {
        val current = client ?: return
        val since = _samples.value.lastOrNull()?.at ?: 0L
        try {
            val live = current.live(since)
            _liveSupported.value = live.supported
            if (live.samples.isNotEmpty()) {
                val cutoff = live.samples.last().at - LIVE_WINDOW_MS
                _samples.update { old -> (old + live.samples).filter { it.at >= cutoff } }
            }
            overview.update { state -> state.data?.let { state.copy(data = it.copy(host = live.host)) } ?: state }
        } catch (e: PanelException) {
            handleAuthError(e)
        }
    }

    private fun <T> load(key: String, target: MutableStateFlow<Loadable<T>>, fetch: suspend (PanelClient) -> T) {
        val current = client ?: return
        if (jobs[key]?.isActive == true) return
        target.update { it.copy(loading = true, error = null) }
        jobs[key] = viewModelScope.launch {
            try {
                val data = fetch(current)
                target.value = Loadable(data = data)
            } catch (e: PanelException) {
                target.update { it.copy(loading = false, error = e) }
                handleAuthError(e)
            }
        }
    }

    /** A revoked token signs the app out, so the user can paste a new one. */
    private fun handleAuthError(e: PanelException) {
        if (e is PanelException.Unauthorized || e is PanelException.Forbidden) {
            disconnect()
            _connect.value = ConnectState(error = e)
        }
    }

    private companion object {
        const val LIVE_WINDOW_MS = 5 * 60 * 1000L
    }
}
