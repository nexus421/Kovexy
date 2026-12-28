package bayern.kickner.kovexy

import io.ktor.http.Parameters
import io.ktor.http.parseQueryString
import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.receiveChannel
import io.ktor.utils.io.readBuffer
import kotlinx.io.readByteArray

/** Largest form body the admin UI reads. The biggest form (an access profile or a webhook template) stays far below. */
const val MAX_FORM_BYTES = 1L shl 20

/**
 * Reads a form (`application/x-www-form-urlencoded`) with a size limit, unlike Ktor's `receiveParameters`, which
 * reads any body into memory. A bigger body counts as an empty form, so the form is refused like any incomplete one.
 */
suspend fun ApplicationCall.receiveForm(): Parameters {
    val bytes = receiveChannel().readBuffer(MAX_FORM_BYTES + 1).readByteArray()
    if (bytes.size > MAX_FORM_BYTES) return Parameters.Empty
    return parseQueryString(bytes.decodeToString())
}
