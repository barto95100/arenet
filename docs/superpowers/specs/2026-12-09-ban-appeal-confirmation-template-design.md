<!-- Arenet spec — #403 follow-up: customizable ban-appeal CONFIRMATION page. -->

# #403 follow-up — Customizable ban-appeal confirmation page

**Issue:** #403 follow-up. **Target:** v2.90.0 (with #413 and P4).
**Status:** audit → GO (architecture + 5 adjustments) → spec → guards (RED) →
impl → PR → CI → review. **Prereq shipped:** P1 #412, P2 #414, P3 #415 (form
template, v2.89.0); #417 preview sticky fix (on main, unreleased — rolls into
v2.90.0, path B, NOT tagged separately).

## Goal

After a successful appeal submission the visitor currently lands on the frozen
built-in `confirmPage()` (`handler.go:453`), a hard visual break from a
customized form. Add a **second operator HTML template — the confirmation
page** — customizable exactly like the form template, with a byte-identical
fallback to the current built-in when empty.

## Architecture (GO'd 2026-12-09 — extend, do not duplicate)

Extend the existing **singleton** `storage.BanAppealTemplateConfig` with a third
field `ConfirmHTML`. One BoltDB blob, one bucket (`ban_appeal_template`), so
backup/restore/export ride along with **zero new plumbing** (the
`external_certificates` forgotten-bucket class cannot recur here). Extend the
existing GET/PUT/preview endpoints rather than adding routes. Reuse the existing
`banAppealSanitizer` and `writeHTML` (so the confirmation inherits the form's
exact response headers — see Decisions).

## Decisions

| # | Decision | Rationale |
|---|----------|-----------|
| D-C1 | New field `ConfirmHTML string json:"confirmHtml,omitempty"` on `BanAppealTemplateConfig`. Cap = `MaxBanAppealFormHTMLBytes` (64 KiB), enforced in `validate()`. | One singleton blob → free backup/restore/export + export test extension only. |
| D-C2 | Empty `ConfirmHTML` → current `confirmPage()` built-in, **byte-identical** (zero regression vs v2.89.0). | Strict non-regression; acceptance criterion #1. |
| D-C3 | `renderConfirm(confirmHTML, successMessage, host, path)`: empty → `confirmPage(successMessage)`; else substitute allowed placeholders (HTML-escaped) → `sanitizeFormHTML` → same path. `confirmPage` call sites `handler.go:243,:260` route through it with `r.Host`/`r.URL.Path`. | One sanitize path, editor/visitor cannot diverge (mirror of `renderForm`/`RenderPreview`). |
| D-C4 | Confirmation placeholders = `{arenet.ban-appeal.success_message}`, `{arenet.request.host}`, `{arenet.request.path}`. **None required** (empty confirm is legal, and a non-empty one need not echo the success message). | Only these are meaningful at POST-confirmation time; CAPTCHA/action tokens are not. |
| D-C5 | Response headers: confirmation inherits `Content-Type`/`Cache-Control: no-store`/`Pragma` via the shared `writeHTML` + `setNoStore` (posed at `ServeHTTP:117`, before dispatch). No CSP/X-Frame-Options added now (separate operator ticket, adjustment #4). | Empirically: form & confirmation already share identical headers. |
| D-C6 | API: extend wire shapes with `confirmHtml`. GET/PUT response `{formHtml, confirmHtml, successMessage, isDefault}`. **PUT is a full upsert of all fields** — the client always sends both templates (each panel reloads from the PUT response). Preview POST gains `target: "form" \| "confirm"` (default `form` for back-compat). | Single PUT, no partial-merge ambiguity; one preview endpoint, two renders. |
| D-C7 | `isDefault` stays `formHtml == ""` (form-template semantics, unchanged). Confirmation default state derived client-side as `confirmHtml.trim() === ""`. | No wire/behaviour change to the existing `isDefault` contract. |
| D-C8 | Audit meta gains `confirmHtmlBytes int`. Still **size-metadata only**, never bodies. | Operator-private content must not leak (existing invariant). |
| D-C9 | Frontend: factor `TemplateEditorPane.svelte` (editor + sandboxed server preview + variables chips + save/reset modal + 300ms debounce + `$effect`), parameterized by value binding, placeholder set, preview fn, **pluggable validation** (form has required-placeholders+method=post; confirm has none), i18n prefix. Two instances: "Form" / "Confirmation page". | DRY; both panes carry the #417 sticky preview fix. |
| D-C10 | Two panes, **one PUT**: the save button persists both `formHtml` and `confirmHtml`; each pane rebinds from the PUT response. A confirmation reset (`confirmHtml=""`) must never alter `formHtml`, and vice-versa. | Adjustment #2; dedicated non-regression guard. |
| D-C11 | **No inline SVG** in operator templates (empirically stripped). Modern CSS effects (`backdrop-filter`, `@keyframes`, `animation`, `transform`) survive **only inside a `<style>` block**, not inline `style=""`. **No example HTML is bundled** — the operator authors the page entirely in the GUI (empty editor + placeholder + hint); the hint carries the SVG/`<style>` guidance. | Empirical sanitizer probe 2026-12-09 (adjustment #1); operator decision 2026-12-09 — nothing baked in at compile time. |

## Empirical sanitizer findings (adjustment #1, probe 2026-12-09)

`banAppealSanitizer` (`sanitize.go:42`, `UGCPolicy` + styling + document/form
elements):

- `<svg>`/`<path>`/`<use>` → **stripped** (not allow-listed): `<div><svg>…</svg></div>` → `<div></div>`.
- `<style>` block with `@keyframes` + `backdrop-filter` → **survives verbatim** (bluemonday does not CSS-sanitize `<style>` content).
- inline `style="backdrop-filter:…"` / `transform` / `animation` → **attribute dropped** (`AllowStyling` CSS sanitizer rejects these properties inline).

→ No example template is shipped (operator decision 2026-12-09: the page is
authored in the GUI, nothing baked in at compile time). The sanitizer contract
is guarded generically — `TestG_confirm_svg_stripped_style_effects_survive`
asserts inline `<svg>` is stripped while `<style>` `@keyframes`/`backdrop-filter`
survive — and the editor hint tells operators to keep effects in a `<style>`
block and avoid inline SVG.

## Separate ticket (distinct commit) — form `name=` validation

`ValidateTemplateHTML` (`template.go:63`) checks only the 3 required placeholders
+ `method="post"`. Placeholders supply values, not field names; the handler reads
`challenge` (`handler.go:189`), `answer` (`:200`), `message` (`:210`). A template
with wrong `name=` passes validation then breaks every appeal. Add 3 checks for
`name="challenge"`, `name="answer"`, `name="message"` (quote-flexible regex),
inline error listing the missing names (mirror of the placeholder path). **Pin a
cross-boundary guard** (Go) that these three names equal the handler's
`PostForm.Get(...)` keys, so a future rename reddens — mirror of the
required-placeholder set pin.

## Non-goals (v2.90.0 siblings / later)

- #413 (`{arenet.ban-appeal.error_message}` on the FORM) — independent, no conflict.
- P4 (built-in rebranding) — the confirmation custom fallback points at the
  built-in `confirmPage`, so ship **in coordination with P4** (adjustment #5).
- CSP / X-Frame-Options hardening — separate operator ticket (adjustment #4).

## Guards (RED-first)

Backend (Go): confirm-custom renders & substitutes; empty confirm → byte-identical
built-in; confirmation placeholders escaped; `<svg>` stripped / `<style>` effects
survive (example not degraded); size cap; backup round-trip carries `confirmHtml`;
restore of a pre-field backup clears it; audit meta carries `confirmHtmlBytes`,
never bodies; `name=` validation rejects missing field names + cross-boundary pin.

Frontend (vitest): confirm pane loads/edits/previews (target=confirm); sandbox="";
confirm reset PUTs `confirmHtml=""` without touching `formHtml` (and vice-versa);
preview pane sticky (#417, both panes); i18n FR/EN parity for new keys.
