# Icons in the admin UI

Short design, agreed with the user on 07.12.2026. Not implemented yet.

## Intent

- Status in the admin UI is told by color only (green, yellow, red). An icon next to it helps with red-green color
  blindness and on a phone in bright light.
- Icons in the sidebar make entries faster to find, icons on common buttons (add, edit, delete) make actions faster to
  recognize.

## Goals

- **Source:** Material Symbols by Google, style **Rounded**, weight 400, grade 0, optical size 24. Rounded fits the
  rounded corners of `app.css` (12 px cards, 8 px buttons and navigation). Outlined and Sharp were compared in a preview,
  at 20 px the three look nearly the same.
- **Line icons** everywhere, **filled icons** only in message boxes (`notice`), so a message weighs more than a
  navigation entry.
- **Inline SVG**, no icon font and no sprite file: a few KB, no flash of the ligature text, no new vendored directory,
  nothing for the CSP to allow (`default-src 'none'` stays as it is). `fill="currentColor"` takes the color of the
  text, light and dark follow by themselves.
- **Only the icons Kovexy uses** are copied, as path data in `web/Icons.kt`. A new icon is added by hand from the
  Material Symbols repository.
- **Where:**
  - Every `Nav` entry and the logout button. The phone menu button keeps the symbol `app.css` draws
    (`.menu > summary::before`), an icon there showed it twice.
  - Every `notice` and `problems` box: `success` `check_circle`, `info` `info`, `warn` `warning`, `error` `error`, all
    filled.
  - Buttons: "Add ..." `add`, "Edit" `edit`, "Delete ..." `delete`, "Send test" `send`, "Renew now" and
    "Update now" `refresh`, the copy button of `copyBlock` `content_copy`.
- **Navigation icons:** Status `monitor_heart`, Statistics `bar_chart`, Access log `receipt_long`, Domains `language`,
  Backends `dns`, Certificates `verified_user`, Fallback `alt_route`, Access `vpn_key`, DynDNS `router`, Security
  `shield`, Webhooks `webhook`, Audit `history`, Settings `settings`, Log out `logout`.
- **Accessibility:** every icon stands next to its text and is decorative: `aria-hidden="true"` and
  `focusable="false"`. No new texts to translate.
- **License:** Material Symbols is Apache License 2.0 like Kovexy, the upstream repository has no NOTICE file. One entry
  in `NOTICE` (path, source, license, "see LICENSE"), a header comment in `Icons.kt` that the paths are taken from
  Material Symbols. No extra file under `licenses/`, the text would be the same as `LICENSE`. Apache 2.0 grants no
  trademark rights, so Kovexy only names the source and never looks endorsed by Google.

## Non-goals

- No icons in status pills (`pill`). They are small, their text carries the meaning and the colored dot stays.
- No icon-only buttons, so no labeled icons (`role="img"`, `aria-label`) for now.
- No icons on the other buttons ("Lift", "All ...", "Back ...", "Continue", "New password", "End all other
  sessions", "Log in again").
- No icons on the login page, the fallback pages for visitors or the captcha page.
- No icon library as a dependency.

## Anti-goals

- An icon must never replace text. Without CSS or with a screen reader the page reads exactly as before.
- No `unsafe {}` (CLAUDE.md invariant). The icon is built from kotlinx.html's `svg` tag and a small `path` tag of our
  own, the path data goes in as an escaped attribute.

## Approaches

- **Picked: inline SVG from a Kotlin enum.** Fits kotlinx.html (0.12.0 has `svg`, `path` is a three line `HTMLTag`),
  no request per icon, no file to vendor.
- Icon font (Material Symbols woff2): one file, but over 100 KB for the static font and several MB for the variable
  font, ligature text shows until it loads, screen readers read the ligature name.
- SVG sprite under `/static/icons.svg` with `<use href>`: one cached file, but a second place to keep in step with
  the code, for about 25 icons not worth it.

## Risks

- `app.js` replaces the text of a copy button with "Copied" through `textContent`, which would wipe the icon. The label
  goes into its own `span` and the script changes only that span.
- The sidebar indents entries by 22 px. With an icon in front the indent may need to change, checked in the browser at
  desktop and phone width.
