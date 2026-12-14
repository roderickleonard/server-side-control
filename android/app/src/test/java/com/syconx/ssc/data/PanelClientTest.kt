package com.syconx.ssc.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PanelClientTest {

    @Test
    fun normalizesWhatPeopleType() {
        assertEquals("https://panel.example.com", PanelClient.normalizeBaseUrl("panel.example.com"))
        assertEquals("https://panel.example.com", PanelClient.normalizeBaseUrl("  https://Panel.Example.com/  "))
        assertEquals("https://panel.example.com", PanelClient.normalizeBaseUrl("https://panel.example.com/login"))
        assertEquals("https://example.com/panel", PanelClient.normalizeBaseUrl("example.com/panel/"))
        assertEquals("http://10.0.2.2:8099", PanelClient.normalizeBaseUrl("http://10.0.2.2:8099"))
    }

    @Test
    fun rejectsAddressesThatAreNotAPanel() {
        assertNull(PanelClient.normalizeBaseUrl(""))
        assertNull(PanelClient.normalizeBaseUrl("ftp://panel.example.com"))
        assertNull(PanelClient.normalizeBaseUrl("https://user:pass@panel.example.com"))
        assertNull(PanelClient.normalizeBaseUrl("https://panel.example.com/?next=/"))
        assertNull(PanelClient.normalizeBaseUrl("panel example.com"))
        assertNull(PanelClient.normalizeBaseUrl("https://"))
    }

    @Test
    fun readsErrorMessages() {
        assertEquals("the API is read-only", PanelClient.errorMessage("""{"error":"the API is read-only"}"""))
        assertNull(PanelClient.errorMessage("<html>nginx</html>"))
        assertNull(PanelClient.errorMessage("""{"error":""}"""))
    }

    @Test(expected = PanelException.InvalidUrl::class)
    fun refusesToBuildAClientForABadAddress() {
        PanelClient("not a url", "sscro_x")
    }
}
