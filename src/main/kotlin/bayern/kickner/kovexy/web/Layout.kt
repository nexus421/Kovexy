package bayern.kickner.kovexy.web

import bayern.kickner.kovexy.i18n.I18n
import bayern.kickner.kovexy.i18n.t
import bayern.kickner.kovexy.PASSWORD_ONLY_WARNING
import bayern.kickner.kovexy.REJECTED_CONFIG_WARNING
import bayern.kickner.kovexy.RELEASES_URL
import bayern.kickner.kovexy.appVersion
import bayern.kickner.kovexy.auth.Session
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.html.respondHtml
import kotlinx.html.ButtonType
import kotlinx.html.DIV
import kotlinx.html.FlowContent
import kotlinx.html.FlowOrPhrasingContent
import kotlinx.html.FormMethod
import kotlinx.html.InputType
import kotlinx.html.a
import kotlinx.html.summary
import kotlinx.html.details
import kotlinx.html.aside
import kotlinx.html.body
import kotlinx.html.button
import kotlinx.html.checkBoxInput
import kotlinx.html.dd
import kotlinx.html.div
import kotlinx.html.dl
import kotlinx.html.dt
import kotlinx.html.footer
import kotlinx.html.form
import kotlinx.html.h1
import kotlinx.html.h2
import kotlinx.html.head
import kotlinx.html.header
import kotlinx.html.hiddenInput
import kotlinx.html.id
import kotlinx.html.img
import kotlinx.html.input
import kotlinx.html.label
import kotlinx.html.li
import kotlinx.html.link
import kotlinx.html.main
import kotlinx.html.meta
import kotlinx.html.nav
import kotlinx.html.option
import kotlinx.html.p
import kotlinx.html.pre
import kotlinx.html.script
import kotlinx.html.select
import kotlinx.html.span
import kotlinx.html.textArea
import kotlinx.html.title
import kotlinx.html.ul

/** Groups of the navigation (decided on 18.11.2026). */
enum class NavGroup(val label: String) {
    OVERVIEW("Overview"),
    ROUTING("Routing"),
    PROTECTION("Protection"),
    SYSTEM("System"),
}

/** Navigation entries in the order they are shown, each in its [NavGroup]. */
enum class Nav(val label: String, val href: String, val group: NavGroup, val icon: Icon) {
    STATUS("Status", "/", NavGroup.OVERVIEW, Icon.MONITOR_HEART),
    STATISTICS("Statistics", "/statistics", NavGroup.OVERVIEW, Icon.BAR_CHART),
    ACCESS_LOG("Access log", "/access-log", NavGroup.OVERVIEW, Icon.RECEIPT_LONG),
    DOMAINS("Domains", "/domains", NavGroup.ROUTING, Icon.LANGUAGE),
    BACKENDS("Backends", "/backends", NavGroup.ROUTING, Icon.DNS),
    CERTIFICATES("Certificates", "/certificates", NavGroup.ROUTING, Icon.VERIFIED_USER),
    FALLBACK("Fallback", "/fallback", NavGroup.ROUTING, Icon.ALT_ROUTE),
    ACCESS("Access", "/access", NavGroup.PROTECTION, Icon.VPN_KEY),
    DYNDNS("DynDNS", "/dyndns", NavGroup.PROTECTION, Icon.ROUTER),
    SECURITY("Security", "/security", NavGroup.PROTECTION, Icon.SHIELD),
    WEBHOOKS("Webhooks", "/webhooks", NavGroup.SYSTEM, Icon.WEBHOOK),
    AUDIT("Audit", "/audit", NavGroup.SYSTEM, Icon.HISTORY),
    SETTINGS("Settings", "/settings", NavGroup.SYSTEM, Icon.SETTINGS),
}

/** The grouped navigation with the logout button, the same list in the sidebar and in the phone menu. */
private fun FlowContent.navigation(active: Nav?) {
    nav("side-nav") {
        attributes["aria-label"] = t("Main")
        NavGroup.entries.forEach { group ->
            div("nav-group") {
                div("nav-heading") { +t(group.label) }
                Nav.entries.filter { it.group == group }.forEach { entry ->
                    a(href = entry.href, classes = if (entry == active) "active" else null) {
                        if (entry == active) attributes["aria-current"] = "page"
                        icon(entry.icon)
                        +t(entry.label)
                    }
                }
            }
        }
    }
    form(action = "/logout", method = FormMethod.post, classes = "logout") {
        button(type = ButtonType.submit, classes = "btn ghost sm") {
            icon(Icon.LOGOUT)
            +t("Log out")
        }
    }
}

private fun FlowContent.brand() = a(href = "/", classes = "brand") {
    // The name follows as text, the logo needs no alternative text of its own
    img(src = "/static/logo.svg", alt = "", classes = "logo")
    +t("Kovexy")
}

/** How a page is framed. */
enum class PageFrame {
    /** App bar with navigation and a centered content column. */
    APP,

    /** Only a centered card, for the login. */
    CENTER,
}

/**
 * Messages shown after a successful POST and redirect. The redirect only carries the key (`?done=domain-saved`), so
 * no text from the URL ever ends up on the page.
 */
internal val flashMessages = mapOf(
    "dyndns-saved" to "Client saved and applied.",
    "dyndns-deleted" to "Client deleted.",
    "request-saved" to "Request saved.",
    "request-sent" to "Request delivered.",
    "request-deleted" to "Request deleted.",
    "domain-saved" to "Domain saved and applied.",
    "domain-deleted" to "Domain deleted.",
    "backend-saved" to "Backend saved and applied.",
    "backend-deleted" to "Backend deleted.",
    "default-saved" to "Fallback saved and applied.",
    "acme-saved" to "ACME settings saved.",
    "renew-started" to "Renewal started, the result shows here in a moment.",
    "geo-check-started" to "Check started, the result shows here in a moment.",
    "webhook-saved" to "Webhook saved.",
    "webhook-deleted" to "Webhook deleted.",
    "webhook-tested" to "Test message delivered.",
    "settings-saved" to "Settings saved and applied.",
    "password-changed" to "Password changed. Every other session was ended.",
    "sessions-ended" to "Every other session was ended.",
    "restored" to "Backup restored and applied.",
    "restored-login" to "Backup restored and applied. The restore ended every login, please log in again.",
    "logged-out" to "Logged out.",
    "profile-saved" to "Access profile saved and applied.",
    "profile-saved-short-password" to "Access profile saved and applied. A new password is shorter than 12 characters, a longer one is harder to guess.",
    "profile-deleted" to "Access profile deleted.",
    "ai-crawlers-saved" to "AI crawler list saved and applied.",
    "ban-lifted" to "Ban lifted.",
)

/** The HTMX config: no inline styles, no eval, so the strict CSP holds. */
private const val HTMX_CONFIG = """{"includeIndicatorStyles":false,"allowEval":false,"allowScriptTags":false,"selfRequestsOnly":true}"""

/**
 * Renders a full page in the common layout. All text goes through kotlinx.html, which escapes it.
 *
 * @param title Browser tab title.
 * @param session The logged-in admin, `null` on the login page.
 * @param nav The highlighted navigation entry.
 * @param frame Page framing.
 * @param htmx Loads htmx and its SSE extension, for pages with live updates.
 * @param refresh Content of a `<meta http-equiv="refresh">`, e.g. `0; url=/` to continue to another page.
 * @param status HTTP status of the response.
 * @param content The page body.
 */
suspend fun ApplicationCall.page(
    title: String,
    session: Session?,
    nav: Nav? = null,
    frame: PageFrame = PageFrame.APP,
    htmx: Boolean = false,
    refresh: String? = null,
    status: HttpStatusCode = HttpStatusCode.OK,
    content: FlowContent.() -> Unit,
) {
    val kovexy = application.attributes[KovexyKey]
    val flash = request.queryParameters["done"]?.let { key -> flashMessages[key]?.let { t(it) } }
    val updates = if (session != null) kovexy.updates else null
    updates?.checkIfDue(kovexy.scope)
    val newer = updates?.available()
    respondHtml(status) {
        attributes["lang"] = I18n.language
        head {
            meta(charset = "utf-8")
            meta(name = "viewport", content = "width=device-width, initial-scale=1, viewport-fit=cover")
            meta(name = "color-scheme", content = "light dark")
            meta(name = "theme-color", content = "#f4f5f7") { attributes["media"] = "(prefers-color-scheme: light)" }
            meta(name = "theme-color", content = "#0f1115") { attributes["media"] = "(prefers-color-scheme: dark)" }
            if (htmx) meta(name = "htmx-config", content = HTMX_CONFIG)
            if (refresh != null) meta { httpEquiv = "refresh"; this.content = refresh }
            title("${t(title)} | Kovexy")
            link(rel = "icon", href = "/static/favicon.svg") { attributes["type"] = "image/svg+xml" }
            link(rel = "stylesheet", href = "/static/app.css")
        }
        body {
            val withNav = frame == PageFrame.APP && session != null
            if (frame == PageFrame.CENTER) main("center-wrap") {
                div("center-card") {
                    brand()
                    if (flash != null) notice("success", flash)
                    content()
                }
            } else div(if (withNav) "shell" else "shell bare") {
                // Desktop: a fixed sidebar. Phones: a top bar whose menu opens the same list, without JavaScript
                if (withNav) {
                    aside("sidebar") {
                        brand()
                        navigation(nav)
                    }
                    header("topbar") {
                        brand()
                        details("menu") {
                            summary("btn sm") { +t("Menu") }
                            div("menu-panel") { navigation(nav) }
                        }
                    }
                } else header("topbar plain") { brand() }
                div("main-col") {
                    // Not dismissable on purpose: as long as only the password protects the UI, every page says so
                    if (kovexy.passwordOnly) div("banner") { +t(PASSWORD_ONLY_WARNING) }
                    // Only after the login, the state of the file is nobody else's business
                    if (session != null && kovexy.configStore.rejectedOnDisk != null) div("banner") { +t(REJECTED_CONFIG_WARNING) }
                    main("container") {
                        if (flash != null) notice("success", flash)
                        content()
                    }
                    // The version is nobody's business before the login, so pages without a session have no footer
                    if (session != null) footer {
                        +t("Kovexy {0}", appVersion)
                        if (newer != null) {
                            +" · "
                            a(href = "$RELEASES_URL/tag/v$newer") {
                                attributes["rel"] = "noopener noreferrer"
                                +t("{0} available", newer)
                            }
                        }
                    }
                }
            }
            script(src = "/static/app.js") {}
            if (htmx) {
                script(src = "/static/vendor/htmx/htmx.min.js") {}
                script(src = "/static/vendor/htmx/sse.min.js") {}
            }
        }
    }
}

/** Page title with optional subtitle and action buttons on the right. */
fun FlowContent.pageHeader(title: String, subtitle: String? = null, actions: (DIV.() -> Unit)? = null) =
    div("page-header") {
        div {
            h1 { +t(title) }
            if (subtitle != null) p("subtitle") { +t(subtitle) }
        }
        if (actions != null) div("actions") { actions() }
    }

/** A card with an optional heading. */
fun FlowContent.card(title: String? = null, classes: String = "", content: DIV.() -> Unit) =
    div("card $classes".trim()) {
        if (title != null) h2 { +t(title) }
        content()
    }

/** A message box. [kind] is `success`, `info`, `warn` or `error`. */
fun FlowContent.notice(kind: String, text: String) = div("notice $kind") {
    icon(noticeIcon(kind))
    span { +t(text) }
}

/** The filled icon of a message box of [kind] (`success`, `info`, `warn` or `error`). */
internal fun noticeIcon(kind: String): Icon = when (kind) {
    "success" -> Icon.CHECK_CIRCLE_FILLED
    "warn" -> Icon.WARNING_FILLED
    "error" -> Icon.ERROR_FILLED
    else -> Icon.INFO_FILLED
}

/** An error box listing every problem, e.g. of a rejected config. */
fun FlowContent.problems(title: String, items: List<String>) = div("notice error") {
    icon(Icon.ERROR_FILLED)
    div {
        +t(title)
        ul("problems") { items.forEach { li { +it } } }
    }
}

/** A colored status pill. [kind] is `ok`, `warn`, `error` or empty for neutral. */
fun FlowContent.pill(kind: String, text: String) = span("pill $kind".trim()) { +t(text) }

/** A link styled as button. [kind] adds `primary`, `danger`, `ghost` or `sm`, [icon] goes in front of the label. */
fun FlowContent.linkButton(href: String, label: String, kind: String = "", icon: Icon? = null) =
    a(href = href, classes = "btn $kind".trim()) { buttonContent(label, icon) }

/** The label of a button, with an [icon] in its own `span`, so `app.js` can change the text and keep the icon. */
private fun FlowOrPhrasingContent.buttonContent(label: String, icon: Icon?) {
    if (icon == null) +t(label)
    else {
        icon(icon)
        span("label") { +t(label) }
    }
}

/**
 * A small POST form with a single button, for actions like delete. With [confirm] the browser asks before
 * submitting (through `app.js`). [icon] goes in front of the label.
 */
fun FlowContent.postButton(
    action: String,
    label: String,
    kind: String = "",
    confirm: String? = null,
    hidden: Map<String, String> = emptyMap(),
    icon: Icon? = null,
) = form(action = action, method = FormMethod.post, classes = "inline") {
    if (confirm != null) attributes["data-confirm"] = t(confirm)
    hidden.forEach { (name, value) -> hiddenInput(name = name) { this.value = value } }
    button(type = ButtonType.submit, classes = "btn $kind".trim()) { buttonContent(label, icon) }
}

private val elementCounter = java.util.concurrent.atomic.AtomicLong()

/**
 * Text in a code block with a copy button (Dirl's `copyBlock`). With [template] `app.js` rewrites the text from inputs
 * whose `data-fills` is [commandId], `{key}` in the template stands for the input with that `data-key`.
 */
fun FlowContent.copyBlock(text: String, commandId: String? = null, template: String? = null) = div("code") {
    val elementId = commandId ?: "copy-${elementCounter.incrementAndGet()}"
    pre {
        id = elementId
        if (template != null) attributes["data-template"] = template
        +text
    }
    button(type = ButtonType.button, classes = "btn sm") {
        attributes["data-copy"] = elementId
        attributes["data-copied"] = t("Copied")
        buttonContent("Copy", Icon.CONTENT_COPY)
    }
}

/** A unique element ID for this page render. */
fun nextElementId(prefix: String): String = "$prefix-${elementCounter.incrementAndGet()}"

/** A definition list of label and value pairs. */
fun FlowContent.keyValues(vararg rows: Pair<String, String>) = dl("kv") {
    rows.forEach { (label, value) ->
        dt { +t(label) }
        dd { +value }
    }
}

/** A labeled text input with an optional hint below. */
fun FlowContent.textField(
    label: String,
    name: String,
    value: String = "",
    hint: String? = null,
    required: Boolean = true,
    placeholder: String? = null,
    type: InputType = InputType.text,
    help: String? = null,
) = label("field") {
    span { labelWithHelp(label, help ?: name) }
    input(type = type, name = name) {
        this.value = value
        this.required = required
        attributes["aria-label"] = t(label)
        if (placeholder != null) this.placeholder = t(placeholder)
        attributes["autocomplete"] = "off"
        attributes["spellcheck"] = "false"
    }
    if (hint != null) span("hint") { +t(hint) }
}

/** A labeled password input. */
fun FlowContent.passwordField(label: String, name: String, autocomplete: String, hint: String? = null) = label("field") {
    span { +t(label) }
    input(type = InputType.password, name = name) {
        required = true
        attributes["aria-label"] = t(label)
        attributes["autocomplete"] = autocomplete
    }
    if (hint != null) span("hint") { +t(hint) }
}

/** A labeled multi-line input. [editor] lets app.js show the lines as chips or rows, the posted text stays the same. */
fun FlowContent.textAreaField(
    label: String,
    name: String,
    value: String = "",
    rows: Int = 4,
    hint: String? = null,
    required: Boolean = false,
    help: String? = null,
    editor: ListEditor? = null,
) =
    label("field") {
        span { labelWithHelp(label, help ?: name) }
        textArea(rows = rows.toString()) {
            this.name = name
            this.required = required
            attributes["aria-label"] = t(label)
            attributes["spellcheck"] = "false"
            attributes["autocomplete"] = "off"
            if (editor != null) {
                // app.js builds the editor and writes the lines back into this field, the server sees the same text
                attributes["data-list"] = editor.mode
                attributes["data-add"] = t("Add")
                attributes["data-remove"] = t("Remove")
                attributes["data-entry"] = t("New entry, Enter adds it")
                attributes["data-name"] = t("Name")
                attributes["data-value"] = t("Value")
            }
            +value
        }
        if (hint != null) span("hint") { +t(hint) }
    }

/**
 * How a number tile rates its value.
 *
 * @property css Class on the tile.
 */
enum class StatLevel(val css: String) {
    /** Everything fine, green. */
    OK("ok"),

    /** Worth a look, yellow. */
    WARN("warn"),

    /** A problem, red. */
    ERROR("error"),
}

/**
 * How app.js edits the lines of a [textAreaField], without JavaScript it stays a plain text field.
 *
 * @property mode Value of `data-list`.
 */
enum class ListEditor(val mode: String) {
    /** One entry per line as removable chips, Enter adds one. */
    ENTRIES("entries"),

    /** `Name: value` lines as rows of name and value. */
    HEADERS("headers"),

    /** `set Name: value`, `add Name: value` and `remove Name` lines as rows with an action. */
    HEADER_RULES("header-rules"),
}

/** A checkbox with its label text. */
fun FlowContent.checkField(label: String, name: String, checked: Boolean, hint: String? = null, help: String? = null) = label("check") {
    checkBoxInput(name = name) { this.checked = checked }
    span {
        labelWithHelp(label, help ?: name)
        if (hint != null) {
            +" "
            span("hint muted small") { +t(hint) }
        }
    }
}

/**
 * A checkbox drawn as a switch that submits its form on change. Sends [value] as [name] while on, nothing while off.
 */
fun FlowContent.switchField(label: String, name: String, value: String, checked: Boolean, help: String? = null) = label("check switch") {
    checkBoxInput(name = name) {
        this.value = value
        this.checked = checked
        attributes["role"] = "switch"
        attributes["data-autosubmit"] = ""
    }
    span { labelWithHelp(label, help ?: name) }
}

/** A labeled select. [options] are value to label. */
fun FlowContent.selectField(label: String, name: String, selected: String, options: List<Pair<String, String>>, hint: String? = null, autosubmit: Boolean = false, help: String? = null) =
    label("field") {
        span { labelWithHelp(label, help ?: name) }
        select {
            this.name = name
            if (autosubmit) attributes["data-autosubmit"] = ""
            options.forEach { (value, text) ->
                option {
                    this.value = value
                    this.selected = value == selected
                    +t(text)
                }
            }
        }
        if (hint != null) span("hint") { +t(hint) }
    }

/** A plain primary submit button, [icon] goes in front of the label. */
fun FlowContent.submit(label: String, kind: String = "primary", name: String? = null, value: String? = null, icon: Icon? = null) =
    button(type = ButtonType.submit, classes = "btn $kind".trim()) {
        if (name != null) this.name = name
        if (value != null) this.value = value
        buttonContent(label, icon)
    }

/** The hidden field with the config version a form is based on, see [bayern.kickner.kovexy.config.LoadedConfig]. */
fun FlowContent.versionField(version: String) = hiddenInput(name = "version") { value = version }

/**
 * A number tile of the status and statistics pages. With [href] the whole tile is a link to the page behind the number,
 * [note] says in one line what the number means or why it has its color, [level] colors it (green fine, yellow watch,
 * red problem, none for a plain count).
 */
fun FlowContent.stat(value: String, label: String, href: String? = null, note: String? = null, level: StatLevel? = null) {
    val classes = "stat" + (level?.let { " ${it.css}" } ?: "")
    if (href == null) div(classes) {
        div("value") { +value }
        div("label") { +t(label) }
        if (note != null) div("note") { +t(note) }
    } else a(href = href, classes = classes) {
        div("value") { +value }
        div("label") { +t(label) }
        if (note != null) div("note") { +t(note) }
    }
}

/**
 * A section that folds away, closed by default so a long page stays short. [state] is a short note beside the title that
 * stays visible when the section is closed, e.g. "on" or "3 entries". Open it with [open] for what is needed most and
 * after a refused save, so the fields with the problem are not hidden. The fields of a closed section are still sent.
 */
fun FlowContent.fold(title: String, state: String? = null, open: Boolean = false, content: DIV.() -> Unit) =
    details("fold") {
        if (open) attributes["open"] = "open"
        summary("fold-title") {
            span("fold-name") { +t(title) }
            if (state != null) span("fold-state") { +t(state) }
        }
        div("fold-body") { content() }
    }
