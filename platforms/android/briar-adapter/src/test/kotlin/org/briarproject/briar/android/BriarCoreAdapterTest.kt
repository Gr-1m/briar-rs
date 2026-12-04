package org.briarproject.briar.android

import io.mockk.every
import io.mockk.mockk
import io.mockk.slot
import io.mockk.verify
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.briar_ffi.BriarClientFfi
import uniffi.briar_ffi.EventSubscription
import uniffi.briar_ffi.FfiEvent
import uniffi.briar_ffi.FfiEventListener

@OptIn(ExperimentalCoroutinesApi::class)
class BriarCoreAdapterTest {
    @Test
    fun forwardsEventsAndTracksRunningState() = runTest {
        val client = mockk<BriarClientFfi>(relaxed = true)
        val subscription = mockk<EventSubscription>(relaxed = true)
        val listener = slot<FfiEventListener>()
        every { client.subscribe(capture(listener)) } returns subscription

        val adapter = BriarCoreAdapter(client)
        val received = mutableListOf<FfiEvent>()
        val collector = launch(UnconfinedTestDispatcher(testScheduler)) {
            adapter.events.collect { received += it }
        }

        listener.captured.onEvent(FfiEvent.CoreStarted)
        assertTrue(adapter.running.value)
        assertEquals(listOf<FfiEvent>(FfiEvent.CoreStarted), received)

        adapter.start()
        assertTrue(adapter.running.value)
        adapter.stop()
        assertFalse(adapter.running.value)

        listener.captured.onEvent(FfiEvent.CoreStopped)
        assertFalse(adapter.running.value)
        assertEquals(listOf(FfiEvent.CoreStarted, FfiEvent.CoreStopped), received)

        adapter.close()
        verify { subscription.unsubscribe() }
        verify { client.close() }
        collector.cancel()
    }
}
