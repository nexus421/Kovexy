package bayern.kickner.kovexy

import bayern.kickner.kovexy.web.Icon
import bayern.kickner.kovexy.web.copyBlock
import bayern.kickner.kovexy.web.icon
import bayern.kickner.kovexy.web.linkButton
import bayern.kickner.kovexy.web.notice
import bayern.kickner.kovexy.web.problems
import bayern.kickner.kovexy.web.submit
import kotlinx.html.div
import kotlinx.html.stream.createHTML
import kotlin.test.Test
import kotlin.test.assertTrue

/** Path data of the icons and how an icon renders. */
class IconsTest {
    @Test
    fun pathsAreOnlyPathData() = Icon.entries.forEach {
        assertTrue(it.path.matches(Regex("[MmLlHhVvCcSsQqTtAaZz0-9.,\\- ]+")), "${it.name} has only SVG path commands")
    }

    @Test
    fun rendersDecorativeSvg() {
        val html = createHTML().div { icon(Icon.DELETE) }
        // kotlinx.html writes xmlns before the class, harmless in HTML
        assertTrue(html.contains("<svg xmlns=\"http://www.w3.org/2000/svg\" class=\"icon\""), html)
        assertTrue(html.contains("viewBox=\"0 -960 960 960\""), html)
        assertTrue(html.contains("aria-hidden=\"true\""), html)
        assertTrue(html.contains("focusable=\"false\""), html)
        assertTrue(html.contains("<path d=\"${Icon.DELETE.path}\"></path></svg>"), html)
    }

    @Test
    fun noticeShowsFilledIconOfItsKind() = mapOf(
        "success" to Icon.CHECK_CIRCLE_FILLED, "info" to Icon.INFO_FILLED,
        "warn" to Icon.WARNING_FILLED, "error" to Icon.ERROR_FILLED,
    ).forEach { (kind, icon) ->
        val html = createHTML().div { notice(kind, "Text") }
        assertTrue(html.contains("<path d=\"${icon.path}\""), "$kind: $html")
        assertTrue(html.contains("<span>Text</span>"), "Text in its own span: $html")
    }

    @Test
    fun problemsShowErrorIcon() =
        assertTrue(createHTML().div { problems("Title", listOf("a")) }.contains("<path d=\"${Icon.ERROR_FILLED.path}\""))

    @Test
    fun buttonWithIconKeepsItsLabel() {
        val html = createHTML().div { linkButton("/x", "Edit", "sm", Icon.EDIT) }
        assertTrue(html.contains("<path d=\"${Icon.EDIT.path}\""), html)
        assertTrue(html.contains("<span class=\"label\">Edit</span>"), html)
    }

    @Test
    fun buttonWithoutIconIsUnchanged() {
        val html = createHTML().div { linkButton("/x", "Back", "ghost") }
        assertTrue(html.contains(">Back</a>"), html)
        assertTrue(html.contains("<svg").not() && html.contains("class=\"label\"").not(), html)
    }

    @Test
    fun copyButtonHasIconAndLabelSpan() {
        val html = createHTML().div { copyBlock("text") }
        assertTrue(html.contains("<path d=\"${Icon.CONTENT_COPY.path}\""), html)
        assertTrue(html.contains("<span class=\"label\">Copy</span>"), html)
    }

    @Test
    fun submitButtonWithIcon() {
        val html = createHTML().div { submit("Add domain", icon = Icon.ADD) }
        assertTrue(html.contains("<path d=\"${Icon.ADD.path}\""), html)
        assertTrue(html.contains("<span class=\"label\">Add domain</span>"), html)
    }
}
