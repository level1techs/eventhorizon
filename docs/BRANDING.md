# Event Horizon Branding

Level1Techs Event Horizon uses the Level1Techs dark visual system. The values in
this document were extracted from the live brand site on 2026-12-10 and are
implemented as the CSS custom properties in `frontend/src/style.css`; the raw
extraction notes are not part of this repository. Do not invent or approximate
brand values. If a token is missing, take it from the brand site and add it to
`style.css` and this document together.

## Product naming

| Context | Form |
|---|---|
| Full product name | **Level1Techs Event Horizon** |
| Short name, UI chrome, tab titles | **Event Horizon** |
| Component label | **Event Log Collector** (fuller: **Event Horizon — Event Log Collector**) |
| Wordmark artwork | `EVENT HORIZON.` (teal / off-white / lime dot) |
| Parent brand | **Level1Techs** |

Never use `EventHorizon`, `event-horizon`, `EH`, `Windows Event Log Collector`,
or `Event Horizon Collector` in user-facing copy. Implementation identifiers
are exempt: the Python package and compose service (`eventhorizon`), file,
folder and scheduled-task names (`EventHorizon`, `event-horizon-*`) and
setting names (`EH_*`).

## Palette

All colours come from the CSS custom properties in `frontend/src/style.css`.
Components must reference the variables; do not hard-code hex or `rgba()`
values. Tints are built with `color-mix(in srgb, var(--token) N%, transparent)`
so they follow the palette automatically.

| Variable | Hex | Role | Where used |
|---|---|---|---|
| `--bg` | `#030a0e` | page canvas | main column, docked topbar, code blocks |
| `--panel` | `#00141f` | panel / base surface | sidebar, panels, modal, body base |
| `--panel-inner` | `#08242e` | raised surface | panel heads, table heads, inputs, buttons |
| `--fg` | `#edf6f5` | text primary | headings, body, table cells |
| `--dim` | `#a8b9bd` | muted text | labels, meta, secondary copy |
| `--border` | `#edf6f52b` | hairline (text at 17%) | panel, table, topbar borders |
| `--border-strong` | `#edf6f54d` | strong hairline (text at 30%) | hover borders, separators |
| `--border-soft` | `#edf6f522` | soft hairline (text at 13%) | table row dividers |
| `--cyan` | `#12afc4` | accent / link (teal) | links, active nav, focus ring, primary actions |
| `--circuit-ink` | `#12afc4` | masked panel traces | `.panel::after`, `.metric-card::after`, `.card::after` |
| `--lime` | `#bfe43f` | secondary accent | wordmark dot, circuit artwork, select accents |
| `--green` | `#a2c035` | success | healthy status, success badges |
| `--amber` | `#ede083` | warning | degraded / recent status |
| `--red` | `#fb7966` | danger | errors, critical findings |
| `--info` | `#bee6e4` | informational | informational copy where teal is too strong |
| `--raised` | `#08242e` | raised alias | surfaces that need the raised tone |

Hairlines are always the text colour at low alpha (`#edf6f5` at 13/17/30%),
never a solid grey.

## Typography

Both families are self-hosted variable fonts under `frontend/public/fonts/`.
The `@font-face` rules live in `frontend/src/fonts.generated.css`, imported by
`style.css`. `font-display: swap` is set on every face.

| Family | Variable | Weights | Used for |
|---|---|---|---|
| Montserrat | `--font-display` | 600, 700, 800 | wordmark, headings, page titles, panel titles, tabs, buttons, nav items, eyebrows, footer |
| Inter | `--font-sans` | 400, 600, 700 | body copy, table cells, form controls, secondary copy |
| JetBrains Mono (system fallback) | `--font-mono` | 400, 700 | raw data only: event IDs, timestamps, JSON, code blocks, numeric table cells, metric values |

Rules:

- Display headings use weight 700 with `letter-spacing: -0.02em`; the wordmark
  uses weight 800 with `letter-spacing: -0.07em`.
- Uppercase labels use wide tracking: `0.08em` to `0.16em` depending on size.
  The topbar eyebrow and the sidebar's footer labels use `0.14em`; table heads
  and the application footer use `0.12em`; the smallest panel eyebrows
  (`.eyebrow-label`) use `0.16em`.
- Do not use the mono face for prose or labels. It is reserved for values that
  are copied, compared, or scanned as data.
- Do not add a fourth family. The existing mono fallback chain is intentional;
  no mono webfont is downloaded.

## Logo

| File | Use |
|---|---|
| `frontend/public/brand/logo-mark.svg` | square mark; sidebar brand, docs, app icon source |
| `frontend/public/brand/wordmark.svg` | full `EVENT HORIZON.` lockup with `LEVEL1TECHS` eyebrow; vector paths, no font dependency |
| `frontend/public/favicon.svg` | simplified mark for 16 px browser tabs |

Usage rules:

- Minimum size: 24 px for the mark, 120 px wide for the wordmark. The favicon
  variant is drawn specifically for 16 px.
- Clear space: at least half the mark's width on every side. Do not crowd the
  mark against text or panel edges.
- Do not recolour the mark. The ring is teal `#12afc4`, the accretion disk and
  pads are lime `#bfe43f`, and the core is the canvas `#030a0e`.
- Do not place the mark or wordmark on a busy background. The circuit texture
  must stay at or below its opacity ceiling underneath them, and photography or
  event data must not show through the mark's clear space.
- Do not stretch, rotate, add glows, or rebuild the wordmark from live text in
  places where the font may not load. Use the SVG.

## Circuit-board artwork

`frontend/public/brand/circuit.svg` is the signature Level1Techs texture. It is
a 1225 x 1216 raster PNG wrapped in an SVG with a `feColorMatrix` chroma key
(the neutral grey field becomes transparent; the lime-to-teal traces survive).

Two applications are used, matching the brand site:

1. **Page layer** - `.app-shell::before`, fixed behind the content column,
   `380px auto` repeat at `center -80px`, `opacity: 0.11`, with a radial mask
   that fades the texture out from the top centre.
2. **Panel/card layer** - `.panel::after`, `.metric-card::after`, and
   `.card::after`, the same asset used as a `300px` CSS mask, painted with
   `--circuit-ink` (`#12afc4`) at
   `opacity: 0.07`. The brand site paints this layer with `#00141f` over
   accent-washed tiles; on a `#00141f` panel that colour is a no-op. Near-black
   ink (`#030a0e` at `0.12`) was tried first and shifted the panel body by only
   1-2 levels, so the traces were invisible; the teal ink at 7% produces a
   double-digit channel delta on the panel body (measured max 12 across the
   motif), visible at arm's length while far below a contrast-affecting
   strength. Do not raise the opacity above `0.07`, and never paint the texture
   at full strength behind body text.

The artwork is a background texture, not a foreground illustration. It must
never increase row height, overlap controls, or move independently of the
surface it decorates.

## Footer

Every page renders the application footer at the bottom of the main column:

- `EVENT HORIZON` brand label, then links to **Level1Techs**
  (`https://www.level1techs.com`) and **GitHub**
  (`https://github.com/level1techs`).
- Links are muted `#a8b9bd`, uppercase, tracked, and turn teal `#12afc4` on
  hover. External links carry `target="_blank" rel="noopener"`.
- The footer note reads `Observation-only.`
- The footer is flat: a single hairline top border, no shadow, no background
  fill, and side padding aligned with the main content (24 px, 16 px on
  mobile).
- The main column uses `min-height: 100vh` and the footer `margin-top: auto`, so
  the footer sits at the viewport bottom on short pages.

## Asset provenance and licensing

| Asset | Provenance | Licence |
|---|---|---|
| Inter variable woff2 | Google Fonts / Inter Project, extracted 2026-12-10 | SIL OFL 1.1; licence shipped at `frontend/public/fonts/licenses/Inter-OFL.txt` |
| Montserrat variable woff2 | Google Fonts / Montserrat Project, extracted 2026-12-10 | SIL OFL 1.1; licence shipped at `frontend/public/fonts/licenses/Montserrat-OFL.txt` |
| `circuit.svg` | Level1Techs theme asset `l1_2025`, extracted from the brand site | Level1Techs brand artwork. May be redistributed unmodified as part of Event Horizon, including its built web UI. Any other use needs permission from Level1Techs. |
| `logo-mark.svg`, `wordmark.svg`, `favicon.svg` | Created for this project in the Level1Techs visual language, 2026-12-10 | Level1Techs brand assets. Same terms as the circuit artwork. |

The GPL that covers Event Horizon's code does not cover the brand artwork.
The font licence texts must ship with every build. They are copied into
`backend/static/fonts/licenses/` by the normal build-and-copy step; do not
delete them to save space.

## Accessibility

- Body text (`--fg` on `--bg` and on `--panel`) must meet WCAG AA at 4.5:1 or
  better. The current pair is approximately 18.1:1 on the canvas and 17.1:1 on
  the panel.
- Muted text (`--dim`) is approximately 9.2:1 on the panel and must not be used
  for text smaller than 12 px without checking.
- Focus indication is a 2 px teal outline with a 2 px offset on every
  interactive element. Do not remove it; do not replace it with a colour-only
  change.
- Status is never conveyed by colour alone. Pills combine colour, an uppercase
  label, and a dot; severity badges always include the severity word.
- The circuit texture is decorative. It is `aria-hidden` by construction (CSS
  pseudo-element), `pointer-events: none`, and must never be the only cue for
  an action or state.
