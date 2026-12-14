# ADR 0008: GUI Design Tokens, Stable Chrome, and One Target Switcher

- **Status:** Accepted (owner approval relayed 2026-12-14; research complete
  2026-12-14, implementation proceeds in staged slices)
- **Date:** 2026-12-14

## Context

A screenshot review of the current GUI (Windows host) plus a code-level
close-loop audit of all 90 interactive widgets found systematic layout
problems that no single fix addresses:

- The topbar renders a **custom target-spec text field inline**
  (`views/mod.rs` `render_topbar`, `Custom target…`): raw spec syntax
  (`wsl:Ubuntu`, `docker:<name>`, `path:<dir>`) is exposed on every page,
  duplicates the friendly target dropdown next to it, pushes page content
  down when expanded (layout shift), mixes control heights
  (default-height input vs `.small()` buttons), and silently does nothing
  on empty submit.
- The **sidebar collapse** (236px -> 66px) jumps instantly, icons are not
  truly centered in the collapsed rail, the hamburger hit target (~28px)
  is smaller than nav rows, selected and hover states are identical for
  the active item (clicks feel dead), badges show bare counts with no
  meaning (startup-entry count, available-target count), and the footer
  carries license/noise text (`MIT OR Apache-2.0 • sandikodev`) instead of
  status. Section labels are ALL-CAPS eyebrow text.
- **Tables inside cards** waste columns (an all-empty `Version` column),
  repeat one constant value as a pill badge on every row (`Source`), bold
  every row name (no hierarchy), and add double padding plus dead space
  below fixed-height tables.
- **Compound controls** (Quarantine header: checkbox + prune-days number
  input + stepper + button) use four different heights in one row; the
  empty state is a full-height empty card; headings carry meta-strings
  (`(0 entry(ies) • 0 B)`).
- Root cause: **there is no design-token system.** Sizes are literals
  scattered across views (`.w(145)`, `.w(220)`, `.w(70)`, `h(260)`,
  `py(7)` …) and different cpui widget types have different default
  heights, so `button == input == select` alignment cannot hold.

External references consulted: Fluent 2 layout (4px-based global spacing
ramp), Apple HIG sidebars/buttons, NN/G data-table tasks and tooltip
guidelines, and sidebar-pattern research (collapsed rail keeps the active
marker visible, tooltips on hover *and* focus, every icon keeps an
accessible name, collapse choice persists across sessions).

## Decision (proposed)

1. **Design tokens are a single source of truth.** A token module
   (constants consumed by all views; no size literals in view code):
   - `control_h = 32` for buttons, text inputs, selects, number inputs,
     and stepper groups — widgets sharing a row share this height.
     (`control_h_sm = 28` only if a genuinely dense toolbar needs it, then
     uniformly.)
   - `nav_row_h = 36` for sidebar rows in both expanded and collapsed
     states; rail widths `56` (collapsed) / `232` (expanded).
   - `table_row_h = 36`, header `32`; `badge_h = 20` (badges only for
     varying status/counts worth acting on).
   - Spacing ramp on a 4px base (`4, 8, 12, 16, 20, 24, 32`); page padding
     and card padding come from the ramp. Radius: controls `6`, cards
     `8`, badges pill.
2. **Chrome is stable; content moves only because content changed.**
   Global controls never push page layout. Settings that are currently
   inline expansions (custom target bar) become dialogs/sheets/popovers.
3. **One target switcher.** The topbar shows a single persistent target
   chip with the friendly label (e.g. "WSL Guest (Ubuntu)") plus a
   `Read-only` badge for guest targets (mutations are policy-blocked;
   the badge says so up front). Activating it opens a switcher sheet:
   discovered targets as a selectable list, then an *Advanced* custom
   spec field with examples, inline validation errors, and
   `Switch`/`Cancel` inside the sheet. Raw spec syntax never appears in
   page chrome.
4. **Sidebar rail rules.** Collapsed rail: icons centered in a 40x40 hit
   area, tooltip on hover and keyboard focus, active indicator visible
   (3px bar + subtle pill), same row height as expanded. Collapse toggle
   is a full-size control (32px) at a consistent position. Badges only
   where the count is actionable (Quarantine); footer carries only live
   status (current target, tray state) — no license text. Section
   eyebrows are sentence-case or removed.
5. **Table rules.** A table is either cardless (group divider only) or
   edge-to-edge inside a card whose header holds title, count, and
   actions (no double padding). Columns that are empty for every row are
   hidden. Constant values render as muted text, never as repeated
   badges. Numbers right-align with tabular figures. Headers stay frozen
   for long tables. Empty states are compact (icon, one line, next
   action) — never a full-height empty card.
6. **Compound controls share one height.** Stepper + number input +
   adjacent button form one aligned group at `control_h`; the destructive
   action is separated and worded by consequence ("Remove items older
   than N days"), never jargon ("Prune").
7. **Click feedback is part of correctness.** Hover, pressed, selected,
   and focus states must be visually distinct; a click with no visible
   feedback is treated as a defect class (the close-loop widget census —
   90 widgets, label -> handler -> worker -> effect — becomes the
   regression inventory for GUI changes).
8. **Screenshot matrix is the visual gate.** Each restructure slice is
   verified with screenshots on a real Windows host: sidebar
   expanded/collapsed, target switcher closed/open, every page
   empty/populated, host and guest targets. Linux forks cannot screenshot
   the GUI; that limitation is stated, not papered over.

## Consequences

- **Positive:** one height system makes the whole GUI scannable;
  mechanism syntax leaves the chrome (progressive disclosure); the
  widget census plus token lint-by-eye gives reviewers a concrete gate;
  guest read-only capability becomes visible before the user tries to
  act.
- **Trade-off:** the switcher sheet and rail restyle are the largest
  single GUI change since the cpui migration and touch `views/mod.rs`
  (topbar/sidebar), which other in-flight GUI work also touches —
  sequencing matters (tokens and chrome land as their own slices, after
  the diagnostics round, never interleaved).
- **Revisit criteria:** token values change only via an ADR amendment
  with screenshot evidence; a token that every view ignores is deleted,
  not kept as decoration.

## Verification (required before this ADR leaves Proposed)

- ADR accepted by the owner after reviewing the research report
  (2026-12-14 screenshots + close-loop inventory of 90 widgets).
- Token constants exist in one module; `grep` shows no remaining size
  literals in `apps/sweeprs-gui/src/views/`.
- Screenshot matrix (Windows) attached to the restructure PRs:
  expanded/collapsed sidebar, switcher sheet open/closed, Quarantine
  header compound control, Installed Packages table, empty states.
- Widget census re-run: every interactive widget shares `control_h`
  (or a named exception), icon-only controls have accessible names and
  tooltips, and no label promises an effect its handler does not have.
