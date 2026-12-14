package com.syconx.ssc.data

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PanelJsonTest {

    @Test
    fun parsesOverviewAndHost() {
        val overview = PanelJson.overview(
            JSONObject(
                """{"app_name":"Server Side Control","token_label":"Pixel","account":"admin",
                "host":{"hostname":"web-1","os":"Ubuntu 24.04","uptime":"3 days","cpu_cores":8,
                "mem_total_mb":16000,"mem_used_mb":12000,"disk_total_gb":200,"disk_used_gb":190,
                "load1":0.5,"load5":0.25,"load15":0.1},"sites":58,"server_time":1700000000}""",
            ),
        )
        assertEquals("web-1", overview.host.hostname)
        assertEquals(58, overview.sites)
        assertEquals(0.75f, overview.host.memFraction, 0.001f)
        assertEquals(0.95f, overview.host.diskFraction, 0.001f)
    }

    @Test
    fun toleratesMissingFields() {
        val overview = PanelJson.overview(JSONObject("{}"))
        assertEquals("", overview.host.hostname)
        assertEquals(0f, overview.host.memFraction, 0f)
        assertTrue(PanelJson.sites(JSONObject("{}")).isEmpty())
        assertTrue(PanelJson.pm2(JSONObject("""{"processes":null}""")).processes.isEmpty())
    }

    @Test
    fun sortsSecurityUpdatesFirstAndReadsRisks() {
        val updates = PanelJson.updates(
            JSONObject(
                """{"os":"Ubuntu","reboot_required":true,"security_count":1,"cve_count":2,
                "packages":[{"name":"a-lib","installed":"1","candidate":"2","security":false},
                            {"name":"z-ssl","installed":"1","candidate":"2","security":true,"cves":["CVE-1","CVE-2"]}],
                "auto_updates":{"installed":true,"enabled":true},
                "scheduled_reboot":{"kind":"at","at":1700003600},
                "reboot_risks":[{"user":"meetly","online":3,"startup_enabled":false,"saved":true}]}""",
            ),
        )
        assertEquals(listOf("z-ssl", "a-lib"), updates.packages.map { it.name })
        assertEquals(listOf("CVE-1", "CVE-2"), updates.packages.first().cves)
        assertTrue(updates.rebootRequired)
        assertTrue(updates.autoUpdatesEnabled)
        assertEquals(1700003600L, updates.scheduledRebootAt)
        assertEquals("meetly", updates.rebootRisks.single().user)
        assertFalse(updates.rebootRisks.single().startupEnabled)
    }

    @Test
    fun parsesSitesSortedByDomainAndAudit() {
        val sites = PanelJson.sites(
            JSONObject(
                """{"sites":[{"name":"b","domain":"zeta.com","runtime":"php","php_version":"8.3","auto_deploy":true},
                {"name":"a","domain":"Alpha.com","runtime":"node"}]}""",
            ),
        )
        assertEquals(listOf("Alpha.com", "zeta.com"), sites.map { it.domain })
        assertTrue(sites.last().autoDeploy)

        val audit = PanelJson.audit(
            JSONObject("""{"entries":[{"id":7,"actor":"admin","action":"auth.login","outcome":"failure","created_at":1}]}"""),
        )
        assertTrue(audit.single().failed)
    }

    @Test
    fun parsesLiveSamplesAndPm2Counts() {
        val live = PanelJson.live(
            JSONObject("""{"supported":true,"interval_ms":2000,"samples":[{"t":1000,"cpu":12.5,"mem":40,"rx":10,"tx":20}],"host":{}}"""),
        )
        assertTrue(live.supported)
        assertEquals(12.5, live.samples.single().cpu, 0.0)

        val pm2 = PanelJson.pm2(
            JSONObject(
                """{"processes":[{"user":"u","id":0,"name":"api","status":"online","memory_bytes":1048576,"restarts":2,"site":"api.example.com"}],
                "errors":[{"user":"x","error":" sudo failed \n"}],"online":1,"stopped":0,"errored":0}""",
            ),
        )
        assertEquals("api.example.com", pm2.processes.single().site)
        assertEquals("sudo failed", pm2.errors.single().error)
        assertEquals(1, pm2.online)
    }
}
