package org.briarproject.briar.android

import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import uniffi.briar_ffi.BlogCommentDto
import uniffi.briar_ffi.BlogPostDto
import uniffi.briar_ffi.BriarClientFfi
import uniffi.briar_ffi.ContactDto
import uniffi.briar_ffi.EventSubscription
import uniffi.briar_ffi.FfiEvent
import uniffi.briar_ffi.FfiEventListener
import uniffi.briar_ffi.MessageDto

/**
 * Android-facing lifetime and event adapter for the generated UniFFI object.
 *
 * This class deliberately contains no Android framework types; an Activity or
 * Service can own it and collect [events] on the main dispatcher.
 */
class BriarCoreAdapter(private val client: BriarClientFfi) : AutoCloseable {
    private val _events = MutableSharedFlow<FfiEvent>(extraBufferCapacity = 64)
    val events: SharedFlow<FfiEvent> = _events.asSharedFlow()

    private val _running = MutableStateFlow(false)
    val running: StateFlow<Boolean> = _running.asStateFlow()

    private val listener = object : FfiEventListener {
        override fun onEvent(event: FfiEvent) {
            when (event) {
                FfiEvent.CoreStarted -> _running.value = true
                FfiEvent.CoreStopped -> _running.value = false
                else -> Unit
            }
            _events.tryEmit(event)
        }
    }

    private val subscription: EventSubscription = client.subscribe(listener)

    fun start() {
        client.start()
        _running.value = true
    }

    fun stop() {
        client.stop()
        _running.value = false
    }

    fun contacts(): List<ContactDto> = client.contacts()

    fun messages(contactId: UInt): List<MessageDto> = client.messages(contactId)

    fun sendMessage(contactId: UInt, text: String): MessageDto =
        client.sendMessage(contactId, text)

    fun blogPosts(blogId: ByteArray): List<BlogPostDto> = client.blogPosts(blogId)

    fun createBlogPost(blogId: ByteArray, text: String): BlogPostDto =
        client.createBlogPost(blogId, text)

    fun blogComments(blogId: ByteArray): List<BlogCommentDto> = client.blogComments(blogId)

    fun createBlogComment(
        blogId: ByteArray,
        parentId: ByteArray,
        text: String,
    ): BlogCommentDto = client.createBlogComment(blogId, parentId, text)

    fun markBlogCommentRead(blogId: ByteArray, commentId: ByteArray, read: Boolean) =
        client.markBlogCommentRead(blogId, commentId, read)

    override fun close() {
        subscription.unsubscribe()
        client.close()
    }
}
