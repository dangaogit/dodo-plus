package app.dodoplus.service

import org.junit.Assert.*
import org.junit.Test

class VpnObservationTest {
    private val unrelated = VpnLink(false, false, true, true, true, true)
    private val dodo = VpnLink(true, false, true, false, false, false)

    @Test fun unavailableOrAmbiguousVpnDoesNotReportAnotherNetworksState() {
        assertEquals("unavailable", observeVpn(false, emptyList()).availability)
        assertEquals("not_visible", observeVpn(true, emptyList()).availability)
        assertEquals("address_mismatch", observeVpn(true, listOf(unrelated)).availability)
        assertNull(observeVpn(true, listOf(unrelated)).link)
        assertNull(observeVpn(true, listOf(dodo, dodo)).link)
    }

    @Test fun onlyTheMatchingTunSuppliesVpnRoutesAndValidation() {
        val result = observeVpn(true, listOf(unrelated, dodo))
        assertEquals("matched", result.availability)
        assertEquals(dodo, result.link)
        val pending = dodo.copy(validated = null, defaultForDodo = null)
        assertEquals(pending, observeVpn(true, listOf(pending)).link)
    }

    @Test fun bindingFailuresAreCountedWithoutRecordingExceptionDetails() {
        val status = UnderlyingBindingStatus()
        status.record(hasTun = false) { false }
        assertEquals("rejected", status.lastResult)
        status.record(hasTun = true) { throw SecurityException("sensitive details") }
        assertEquals("exception", status.lastResult)
        status.record(hasTun = true) { true }
        assertEquals("accepted", status.lastResult)
        assertEquals(3, status.attempts)
        assertEquals(2, status.failures)
        assertEquals(1, status.failuresWithTun)
    }
}
