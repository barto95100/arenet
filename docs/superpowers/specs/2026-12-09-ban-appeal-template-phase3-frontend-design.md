<!-- Arenet spec — #403 Ban Appeal customizable form, Phase 3 (frontend editor). -->

# #403 Ban Appeal customizable form — Phase 3: frontend editor

**Issue:** #403. **Target:** v2.89.0. **Phase:** 3 of 3 (final).
**Status:** spec → GO → guards (RED) → impl → PR → review.
**Prérequis:** P1 (`2285ad5`) + P2 (`b6ad908`) mergés. Release v2.89.0 après merge P3.
**Découpage GO'd:** P1 backend ✅ → P2 API+backup ✅ → **P3 frontend editor**.
P4 (built-in rebranding) reportée v2.90.0 (+ #413 placeholder `error_message`).

## Goal

Donner à l'opérateur une UI pour éditer le template du formulaire public
ban-appeal : éditeur CodeMirror, aperçu serveur en iframe sandboxée,
panneau Variables, feedback inline des placeholders requis manquants,
retour au built-in. Câblé sur les endpoints P2. **Une seule PR.**

## Non-goals

- Pas de nouveau placeholder (set figé à 7, D4 P1 ; `error_message` → #413).
- Pas de changement backend (endpoints P2 inchangés).
- Pas de refonte du built-in (P4).
- Pas de rendu client du HTML : l'aperçu passe **toujours** par le
  serveur (parité sanitize non-contournable).

## Architecture — patron = error-pages

Patron direct : `routes/settings/error-pages/+page.svelte` (édition CM +
iframe srcdoc + aperçu serveur debounced + panneau Variables). P3
l'applique au singleton ban-appeal.

| Brique | Réutilisation |
|---|---|
| `lib/components/HtmlEditor.svelte` | éditeur CM6, tel quel (props `value` $bindable, `label`, `minHeight`) |
| `lib/components/ConfirmDialog.svelte` | modale reset (mirror rotate-key `banAppeals.rotateConfirm*`) |
| `lib/api/banAppeals.ts` | **ajouter** `getBanAppealTemplate` / `putBanAppealTemplate` / `previewBanAppealTemplate` + types |
| `routes/security/ban-appeals/+page.svelte` | **ajouter un onglet/section** « Formulaire personnalisé » (D-P3-1) |
| `lib/i18n/locales/{en,fr}.json` | namespace `banAppeals.template.*`, parité `index.test.ts` |
| Endpoints P2 | `GET`/`PUT /api/v1/security/ban-appeals/template`, `POST .../preview` |

### Panneau Variables (7 placeholders)

`BAN_APPEAL_PLACEHOLDERS: PlaceholderDef[]` (type réutilisé de
`error-templates.ts` : `{token,label,example}`), click-to-insert :

| token | exemple |
|---|---|
| `{arenet.ban-appeal.captcha_token}` | *(requis)* valeur du hidden input |
| `{arenet.ban-appeal.captcha_question}` | `3 + 4` *(requis)* |
| `{arenet.ban-appeal.action_url}` | `/_arenet/ban-appeal` *(requis)* |
| `{arenet.ban-appeal.message_maxlen}` | `500` |
| `{arenet.ban-appeal.success_message}` | message de confirmation |
| `{arenet.request.host}` | `example.com` |
| `{arenet.request.path}` | `/` |

## Décisions verrouillées

- **D-P3-1 Placement** : section/onglet dans `/security/ban-appeals`
  (page admin déjà gatée, namespace i18n `banAppeals.*` présent), pas de
  nouvelle page `/settings/*`.
- **D-P3-2 Pas de `readonly` viewer** : la page entière est admin-gatée
  (double gate UI inutile ; le PUT est admin côté API de toute façon).
- **D-P3-3 `successMessage`** : input **texte brut** + compteur 500
  (pas d'éditeur HTML — contrat clair, cohérent P2 `html.EscapeString`).
- **D-P3-4 Preview permissive / Save strict** : l'aperçu rend un
  candidat sans validation (boucle d'édition) ; le Save est bloqué par le
  check client **et** le backstop serveur `ValidateTemplateHTML` (P2).

### Raffinements (a–e)

- **(a) Debounce aperçu = 300 ms** — aligné `PREVIEW_DEBOUNCE_MS = 300`
  d'error-pages (`+page.svelte:367`).
- **(b) Iframe aperçu `sandbox=""`** — totalement verrouillée, **jamais**
  `allow-scripts` (mirror error-pages `:829`). Défense en profondeur : le
  serveur strippe déjà tout script (parité P2). Garde
  `G_preview_iframe_sandbox_no_scripts`.
- **(c) Error state aperçu** — si `POST preview` échoue (4xx/5xx/timeout),
  afficher un **message d'erreur inline**, PAS une iframe vide (oracle
  « serveur down »). Garde `G_preview_error_shown_not_hidden`.
- **(d) Hint `error_message`** — le hint mentionne que `error_message` est
  **volontairement absent** du set figé + lien vers **#413**, pour que
  l'opérateur comprenne qu'un CAPTCHA raté réaffiche le form sans
  explication (régression UX actée P1).
- **(e) Reset = modale de confirmation** — « Revenir au built-in » ouvre
  un `ConfirmDialog` (mirror rotation seed #363), PAS un PUT direct (un
  reset silencieux = perte du template custom). Garde
  `G_reset_requires_modal_confirmation`.

### Feedback inline placeholders requis (suggestion opérateur)

Check client : les 3 requis (`captcha_token`, `captcha_question`,
`action_url`) + `method="post"` doivent être présents, sinon **Save
grisé** + liste actionnable des manquants. Les messages de
`ValidateTemplateHTML` nourrissent le libellé.

**Risque dérive client/serveur.** La règle « requis » est dupliquée (TS
UX ↔ Go `banappeal.requiredPlaceholders`, `template.go:47`). Mitigation :
- une **seule** constante TS `BAN_APPEAL_REQUIRED_PLACEHOLDERS` ;
- le PUT serveur reste **la source de vérité** (client = UX pure) ;
- garde TS `G_required_placeholder_set_pinned` épingle les 3 tokens
  littéraux ; côté Go, P1 `G_no_captcha_placeholder_breaks_save` épingle
  déjà le même set (chaque côté rougit si le sien dérive — pattern
  cross-boundary `wire_coverage_test.go`).

## Guards (TDD RED-first) — pattern `page.test.ts` (HtmlEditor = boîte noire via `.cm-editor`)

1. `G_empty_shows_builtin_state` — GET `isDefault:true` → état « template par défaut » + bouton aperçu du built-in.
2. `G_load_populates_editor` — GET custom → éditeur pré-rempli.
3. `G_edit_updates_buffer` — édition → buffer mis à jour.
4. `G_variables_panel_inserts` — clic variable → token inséré.
5. `G_missing_placeholder_disables_save` — placeholder requis absent → Save grisé + liste.
6. `G_reset_to_builtin_puts_empty` — reset confirmé → `PUT {formHtml:""}`.
7. `G_preview_calls_server` — aperçu → `POST .../preview` (serveur), pas de rendu client.
8. `G_preview_iframe_sandbox_no_scripts` — iframe aperçu `sandbox=""`, sans `allow-scripts`.
9. `G_preview_error_shown_not_hidden` — `POST preview` échoue → erreur inline, pas iframe vide.
10. `G_reset_requires_modal_confirmation` — bouton reset ouvre `ConfirmDialog`, pas de PUT direct.
11. `G_required_placeholder_set_pinned` — `BAN_APPEAL_REQUIRED_PLACEHOLDERS` == les 3 tokens littéraux.
12. `G_save_strict_surfaces_400` — un PUT 400 (backstop serveur) remonte un message actionnable (pas d'avale silencieux).
13. `G_i18n_parity` — toutes les clés `banAppeals.template.*` en EN **et** FR (`index.test.ts`).

## i18n (namespace `banAppeals.template.*`, EN + FR)

title, editorLabel, successMessageLabel + compteur, variablesPanelTitle,
missingPlaceholders, resetButton, resetConfirmTitle/Body/Button,
previewError, hint, hintErrorMessageLink (#413).

## Workflow

Guards RED-first (vitest) → impl GREEN → `npm run check && npm test` +
`go test` (aucun backend touché, mais CI frontend complète) → PR dédiée →
CI → review. Pas de merge sans GO explicite.
