<!-- Arenet spec — #403 Ban Appeal customizable form, Phase 2 (API + backup). -->

# #403 Ban Appeal customizable form — Phase 2: API + backup

**Issue:** #403. **Target:** v2.89.0. **Phase:** 2 of 3 (security-critical).
**Status:** spec → GO → guards (RED) → impl → PR → **deep security review**.
**Prérequis:** P1 mergé (`2285ad5`). P3 ne commence qu'après merge P2.
**Découpage GO'd:** P1 backend ✅ → **P2 API+backup** → P3 frontend editor.
P4 (built-in rebranding) reportée v2.90.0 (cf. aussi #413 placeholder
`error_message`).

## Goal

Exposer le singleton `BanAppealTemplateConfig` (posé en P1) via l'API
admin : lecture viewer, écriture admin validée, endpoint de preview à
parité sanitize stricte, événement d'audit sans fuite de contenu, et
câblage backup export/import. Aucune UI (P3). La promesse P1 —
`banappeal.ValidateTemplateHTML` branché au PUT — est tenue ici.

## Non-goals

- **Pas de frontend** : éditeur CodeMirror, settings page, iframe
  sandboxée, panneau Variables, i18n → P3.
- **Pas de nouveau placeholder** : le set reste figé à 7 (D4 P1). Le 8e
  (`error_message`) est suivi en #413 (v2.90.0).
- **Pas de refonte du built-in** : le formulaire built-in reste
  Go-généré par requête (P4).
- **Pas de nouvelle route publique** : `GET /_arenet/ban-appeal` n'est
  pas touché. P2 est 100 % plan admin (`:8001`).

## Architecture

Référence structurelle : **maintenance-page config**
(`internal/api/maintenance_page.go`) — singleton GET viewer / PUT admin.
On en diverge sur deux points documentés (audit + preview), détaillés
plus bas.

### Endpoints (préfixe existant `/security/ban-appeals`, `routes.go:669`)

| Méthode | Route | Rôle | Rôle / contrat |
|---|---|---|---|
| `GET`  | `/security/ban-appeals/template`         | **viewer** | lit le singleton ; fresh install → `{formHtml:"", successMessage:"", isDefault:true}` |
| `PUT`  | `/security/ban-appeals/template`         | **admin**  | valide (sémantique puis caps) → persiste → audit → echo |
| `POST` | `/security/ban-appeals/template/preview` | **viewer** | rend le candidat via `RenderPreview` (pipeline runtime inchangé) → `{html}` sanitizé |

### Wire shapes

```
// GET réponse / PUT requête & echo
BanAppealTemplateDTO {
  formHtml       string  `json:"formHtml"`         // peut être ""
  successMessage string  `json:"successMessage"`   // peut être ""
  isDefault      bool    `json:"isDefault"`        // réponse seule ; = (formHtml == "")
}
// POST preview requête
{ formHtml string `json:"formHtml"`, successMessage string `json:"successMessage"` }
// POST preview réponse
{ html string `json:"html"` }   // HTML sanitizé, valeurs d'échantillon résolues
```

PUT accepte `isDefault` en entrée mais l'ignore (champ réponse seul ;
`DisallowUnknownFields` resterait vrai si on l'omet du type requête —
on utilisera un type requête `{formHtml, successMessage}` distinct pour
éviter d'accepter un champ muet).

> **Divergence vs maintenance-page assumée** : maintenance renvoie le
> HTML du built-in sur GET vide (`DefaultMaintenancePageHTML()`, une
> constante statique). Le formulaire ban-appeal built-in n'est PAS une
> constante : il est `formPage(a,b,token,note)`, minté par requête avec
> le CAPTCHA vivant. Il n'existe donc aucun HTML statique à renvoyer sur
> GET. GET vide renvoie `formHtml:""` + `isDefault:true` ; la preview du
> built-in s'obtient via `POST preview` avec un corps vide (voir plus
> bas). P3 câblera l'affichage « built-in » sur ce chemin.

## Décisions verrouillées

### D-P2-1 — Schéma de l'audit event (pas de fuite de contenu)

Émis **au PUT seulement**, via `h.appendAudit(r, audit.Event{...})`
(actor rempli depuis la session, `internal/api/allowlists.go:190`).

| Champ | Valeur |
|---|---|
| `Action`     | `ban_appeal_template_updated` *(voir point ouvert A)* |
| `TargetType` | `ban_appeal_template` |
| `TargetID`   | `config` (le singleton) |
| `AfterJSON`  | **métadonnées de taille uniquement** : `{"formHtmlBytes":N,"successMessageChars":M,"isReset":bool}` |
| `BeforeJSON` | *absent* (nil) — pas de before/after content diff |

Littéral de l'action : **`ban_appeal_template_updated`** (convention repo
`actions.go` snake_case `<noun>_<verb>`, verbe au passé — un `.` casserait
un grep sur l'enum). Nouvelle constante dans `internal/audit/actions.go`.

**Invariant sécurité** : l'event ne contient **jamais** le HTML du
template ni le successMessage. Le template peut contenir des éléments
que l'opérateur considère privés ; l'audit log est lisible par un rôle
distinct → on n'y met que taille + acteur + action. `isReset` = (PUT
avec `formHtml == ""`). Garde : `G_audit_contains_actor_not_token`.

### D-P2-2 — Valeurs d'échantillon de la preview (invariants)

`RenderPreview` appelle le `renderForm` **inchangé** avec ces valeurs
**figées** (documentées comme invariants — un dev qui les change doit le
motiver, garde `G_preview_sample_values_invariant`) :

| Placeholder | Valeur d'échantillon |
|---|---|
| `{arenet.request.host}`               | `example.com` |
| `{arenet.request.path}`               | `/` |
| `{arenet.ban-appeal.captcha_question}`| `3 + 4` (→ `a=3, b=4`) |
| `{arenet.ban-appeal.captcha_token}`   | `PREVIEW` |
| `{arenet.ban-appeal.action_url}`      | `/_arenet/ban-appeal` (= `MountPath`) |
| `{arenet.ban-appeal.message_maxlen}`  | `500` *(= `maxMessageChars` réel, pas une constante dupliquée)* |
| `{arenet.ban-appeal.success_message}` | la valeur `successMessage` du corps preview (ou `""`) |

> `message_maxlen` reste dérivé de `maxMessageChars` (source unique) —
> la table ci-dessus documente la valeur attendue, pas une redéfinition.

**Preview du built-in** : `RenderPreview(BanAppealTemplate{})` (corps
vide) → `renderForm` tombe sur `formPage(3,4,"PREVIEW","")` = le
built-in avec les valeurs d'échantillon. Garde : `G_preview_empty_is_builtin`.

### D-P2-3 — Ordre de validation au PUT (fail-fast, strict)

1. **Sémantique** : `banappeal.ValidateTemplateHTML(formHtml)` → placeholders
   requis (`captcha_token`, `captcha_question`, `action_url`) + `method="post"`
   → **400 actionnable** nommant le token/attribut manquant.
2. **Caps** : `store.PutBanAppealTemplateConfig` exécute `validate()` →
   `formHtml ≤ 64 KiB`, `successMessage ≤ 500 runes` → 400 nommant le champ.

La sémantique passe **avant** les caps (on refuse un template cassé avant
de peser ses octets). `formHtml == ""` → `ValidateTemplateHTML` renvoie
nil (valide) → reset légal. Documenté explicitement, garde
`G_put_validate_order_semantic_before_caps`.

### D-P2-4 — Convention reset (+ normalisation whitespace)

`PUT {formHtml:""}` → persiste zéro → `GET /_arenet/ban-appeal` sert le
built-in **byte-identique** (golden sha256 P1 intact). Pas de `DELETE`.
P3 câblera « revenir au built-in » sur ce PUT vide. Nommé dans la doc
OpenAPI du PUT.

**Normalisation (trim-to-reset).** Le handler PUT applique
`formHtml = strings.TrimSpace(req.FormHtml)` **avant**
`ValidateTemplateHTML`. Conséquence : `PUT {formHtml:"   "}`
(whitespace seul) → `""` → **reset**, pas une erreur « missing
captcha_token placeholder » (ce que `ValidateTemplateHTML(" ")`
renverrait sinon — un reset qui ne reset pas est un piège). Le trim
extérieur d'un vrai template est cosmétique et sans risque. Mirror de
maintenance-page qui `TrimSpace` déjà son `Message`
(`maintenance_page.go:114`). `successMessage` est aussi trimmé (outer)
avant le cap runes.

Garde : `G_put_empty_resets_to_fallback` couvre **`""` ET `"   "`**.

### D-P2-5 — RBAC / OpenAPI

Trois entrées `x-arenet-role` dans `internal/api/openapi/*.yaml`,
cross-checkées contre le router réel par `openapi_test`
(`openapi_test.go:280`) :

| Route | `x-arenet-role` |
|---|---|
| `GET …/template`         | `viewer` |
| `PUT …/template`         | `admin`  |
| `POST …/template/preview`| `viewer` |

Preview = viewer : lecture seule, **n'écrit jamais** le store (garde
`G_preview_cannot_persist`), pas de `allow-scripts` (rendu serveur, le
sandbox iframe est un sujet P3).

### D-P2-6 — `isDefault` dérivé serveur, jamais stocké

`isDefault` est **calculé** par le serveur (`= formHtml == ""`), jamais
persisté. Le type requête PUT est `{formHtml, successMessage}` **sans**
`isDefault` (`DisallowUnknownFields` reste strict → un client qui
enverrait `isDefault:false` est rejeté, pas silencieusement ignoré).
Pas de dérive possible entre un flag stocké et l'état réel du buffer.

## Preview — parité sanitize (cœur sécu)

`banappeal.RenderPreview(tpl BanAppealTemplate) string` = wrapper mince
sur le `renderForm` **non modifié** de P1. Conséquence par design : le
HTML montré dans l'éditeur passe par **exactement** le même
`sanitizeFormHTML` / résolution de placeholders que ce que le visiteur
recevra. **Impossible d'avoir deux chemins de sanitize divergents** —
c'est la propriété load-bearing de P2. Garde `G_preview_parity_strips_script`.

## Backup (câblage, mirror de MaintenancePage)

- `export.go:47` — ajouter `GetBanAppealTemplateConfig(ctx)` à l'interface d'export.
- `extras.go:43` — ajouter `BanAppealTemplate *storage.BanAppealTemplateConfig` à `SnapshotExtras` (tag `ban_appeal_template,omitempty`).
- `extras.go:~119` — exporter via `GetBanAppealTemplateConfig`.
- `storage.RestoreExtras` + `extras.go:635` — ajouter le champ au passage restore.
- apply restore storage — `PutBanAppealTemplateConfig` quand présent.

Pas de secret → pas de sentinelle, pas de rédaction. Garde
`G_backup_template_round_trip`.

## Guards (TDD RED-first) — 9 base + 4 suggérés

**Base :**
1. `G_get_wire_shape` — GET renvoie `formHtml`/`successMessage`/`isDefault` (JSON littéral, camelCase).
2. `G_put_wire_accepts` — PUT accepte `{formHtml, successMessage}` et echo.
3. `G_rbac_put_admin_only` — PUT viewer → 403 ; PUT admin → 200.
4. `G_rbac_get_preview_viewer` — GET viewer → 200 ; preview viewer → 200.
5. `G_put_rejects_missing_captcha_token` — PUT sans `captcha_token` → 400 actionnable.
6. `G_put_rejects_missing_method_post` — PUT sans `method=post` → 400 actionnable.
7. `G_put_caps_formhtml` — PUT formHtml > 64 KiB → 400 nommant le champ.
8. `G_put_caps_successmessage` — PUT successMessage > 500 → 400 nommant le champ.
9. `G_openapi_roles_documented` — `openapi_test` : 3 routes doc `x-arenet-role` = router mesuré.

**Suggérés (GO'd) :**
10. `G_preview_cannot_persist` — POST preview → store **inchangé** (snapshot avant == après).
11. `G_audit_contains_actor_not_token` — audit event : actor+action+taille, **jamais** le HTML/successMessage.
12. `G_put_empty_resets_to_fallback` — après `PUT {formHtml:""}` **et** `PUT {formHtml:"   "}`, `GET /_arenet/ban-appeal` == built-in (sha256 golden P1).
13. `G_preview_sample_values_invariant` — les valeurs d'échantillon figées sont un test invariant (change ⇒ motiver).

**Non-régression :** suite API complète verte (dont `openapi_test`,
`backup` round-trip), suite `banappeal` P1 toujours verte.

## Security invariants (préservés)

- Oracle #404 neutre, body-cap 2 KiB, rate-limit, identité server-derived : **inchangés** (P2 ne touche pas `serveSubmit`).
- Preview : viewer, read-only, parité sanitize, pas de persistance, pas d'exécution JS.
- Audit : pas de PII de template.
- Fallback built-in byte-identique sur reset.

## Points tranchés (review de spec, 2026-12-09)

- **A — action d'audit** → `ban_appeal_template_updated` (cohérence enum
  `actions.go`, cf. D-P2-1).
- **B — divergence GET vide vs maintenance-page** → acceptée (CAPTCHA
  fresh par GET ⇒ pas de constante HTML built-in ; `{formHtml:"",
  isDefault:true}` + preview via POST vide).
- **a — `isDefault` dérivé serveur**, jamais stocké (D-P2-6).
- **b — whitespace-only = reset** (trim-to-reset, D-P2-4).
