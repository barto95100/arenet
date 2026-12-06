<!-- Arenet spec — Custom "Access Denied" page for CrowdSec-banned users. -->

# Custom "Access Denied" page (CrowdSec bans) — design

- **Issue**: #362 (consomme la fondation `{arenet.request.*}` de #367)
- **Target release**: v2.87.3 (groupée avec #382/#385 si rapides, sinon seule)
- **Date**: 2026-12-06
- **Statut**: spec en attente de GO opérateur

## Problème

Un utilisateur banni par CrowdSec reçoit aujourd'hui la page 403 générique
(method/path/client/request-id) — identique à un 403 de permission. Il ne
comprend pas qu'il est **banni**, ni la raison (scenario), ni **quand** ça
expire, ni **comment** contester.

## Réalité architecturale (investigation 2026-12-06)

1. La chaîne `errors.routes` (`error_pages.go:570`) matche **uniquement** sur
   `{http.error.status_code} == 403` + host → un 403-ban et un 403-permission
   reçoivent la **même** page. Aucun discriminateur aujourd'hui.
2. Les sources de blocage **divergent de chemin** : WAF + CrowdSec renvoient un
   `HandlerError` → chaîne errors (page brandée) ; **country-block** fait
   `w.WriteHeader(403); return nil` → 403 **body vide**, hors chaîne errors ;
   throttle = 429 à part. `EnableCaddyError:true` (`manager.go:2604`) est ce qui
   fait passer les bans CrowdSec par la chaîne errors.
3. Le **bouncer CrowdSec tiers n'expose aucun hook/flag de contexte**
   (`manager.go:1876`, confirmé par lecture source) → on ne peut PAS lire le
   scenario/la durée depuis la requête après le 403.
4. **Mais AreNET possède déjà les données** : table `decision_event`
   (uuid, ts, scope, value, type, scenario, expires_at, duration_seconds),
   **indexée sur `(value, ts)`** (`migrate.go:238`), alimentée par le stream LAPI
   local (`LiveSource`). → Un lookup « ban actif pour l'IP cliente » est une
   requête indexée locale, **sans round-trip LAPI**.

## Décisions

| # | Décision | Choix |
|---|----------|-------|
| D1 | Périmètre sources | **CrowdSec bans seuls.** Déclenche uniquement si un ban actif (`type='ban' scope='ip' expires_at>now`) existe dans `decision_event` pour l'IP cliente. WAF garde son 403 brandé actuel ; country-block et throttle 429 **non touchés**. |
| D2 | Discrimination | Un handler AreNET sur la route 403 fait le **lookup IP dans `decision_event`** (contourne l'opacité du bouncer, scope naturellement aux bans). |
| D3 | Source `{arenet.ban.*}` | `decision_event` local uniquement. **Zéro appel LAPI synchrone par requête.** |
| D4 | Jeu de placeholders (VERROUILLÉ, révisé 2026-12-06 : 5 → **7**) | Exactement **7** : **5 ban** `{arenet.ban.ip}`, `{arenet.ban.scenario}`, `{arenet.ban.created_at}` (mappé sur la colonne `decision_event.ts`), `{arenet.ban.expires_at}`, `{arenet.ban.remaining}` + **2 contact** `{arenet.contact.email}`, `{arenet.contact.form_url}`. Aucun autre (**pas** de `scenario_label`, droppé pour simplicité, OK opérateur). `ban.ip` = l'IP cliente résolue (clé du lookup). |
| D5 | Contact | `{arenet.contact.email}` + `{arenet.contact.form_url}` = **2 nouveaux champs de config AreNET**, défaut **vides**. Vides → bloc « Contactez-nous » masqué au rendu. Découple #362 de #363 ; #363 remplira juste `form_url`. |
| D6 | `remaining` | Calculé **au runtime** dans le handler (`expires_at - now`, format humain « 23h 45min »), **jamais** dans le config émis → goldens déterministes. |
| D7 | Échappement (F42) | Toutes les valeurs passent `html.EscapeString` (même discipline que `errorvars` #367). `scenario` vient de CrowdSec (semi-externe) → impératif. |
| D8 | Template `access-denied` | Nouveau type de template dans Paramètres → Pages d'erreur (en plus de 401/403/…). **Built-in par défaut** brandé. Override opérateur possible. |
| D9 | Fallback | Pas de ban actif pour l'IP → la route 403 sert la page 403 **générique classique** inchangée (compat ascendante, zéro régression). |
| D10 | Rendu conditionnel contact | Le handler rend le body lui-même (il doit, pour injecter `remaining` live). Il **retire** la région délimitée par les marqueurs littéraux `<!--arenet:contact-->` … `<!--/arenet:contact-->` si **les deux** champs contact sont vides. Marqueurs = chaînes littérales visibles dans le template, **pas** d'exécution de code (≠ handler Caddy `templates`, écarté pour raison sécurité comme #367). |
| D11 | Documentation marqueurs | La convention `<!--arenet:contact-->…<!--/arenet:contact-->` est documentée dans la **note placeholders FR/EN** de l'éditeur de pages d'erreur (`i18n/locales/{en,fr}.json`), au même titre que la note F42 ajoutée en #367. Gardée par `G_contact_markers_documented`. |

## Architecture cible

### Handler Caddy `arenet_access_denied` (nouveau module `internal/accessdenied`)

Convention AreNET (cf. `errorvars` #367) : `http.handlers.arenet_access_denied`,
package `internal/` dédié, `caddy.RegisterModule` en `init()`, guard d'interface
`var _ caddyhttp.MiddlewareHandler`.

Chaîne de la route d'erreur **403** (émise par `buildErrorRoutesForRoute`) :

```
Match: {http.error.status_code} == 403, host
Handle:
  { handler: arenet_error_vars }                              # #367 — request.host/path
  { handler: arenet_access_denied, body: <access-denied sanitisé> }   # #362 — terminal si ban
  { handler: static_response, status_code: 403, body: <403 sanitisé> } # fallback 403 classique
```

`ServeHTTP` :
1. Résout l'IP cliente **via la même source** que les gates existants
   (trusted-proxy ; réutilise la résolution établie — voir note D6.A du stream N,
   à ne pas ré-inventer).
2. `lookup := GlobalActiveBanLookup()` → `ActiveBanForIP(ctx, ip)` →
   `(BanInfo{Scenario, ExpiresAt}, found)`.
3. Si **pas** de ban → `return next.ServeHTTP(...)` (sert le 403 classique).
4. Si ban → pose sur le Replacer (toutes valeurs `html.EscapeString`) :
   - `arenet.ban.ip` = IP cliente résolue (clé du lookup)
   - `arenet.ban.scenario` = `scenario`
   - `arenet.ban.created_at` = format humain de `Ts` (colonne `decision_event.ts`)
   - `arenet.ban.expires_at` = format humain de `ExpiresAt`
   - `arenet.ban.remaining` = humanize(`ExpiresAt - now`) (runtime)
   - `arenet.contact.email` / `arenet.contact.form_url` = config
   puis rend `body` (strip bloc contact si D10) via `repl.ReplaceKnown`, écrit
   `403` + `Content-Type: text/html; charset=utf-8`, **termine** (ne call pas next).

### Lookup `ActiveBanForIP`

Nouvelle méthode sur le `observability.Store` (ou wrapper) :
```sql
SELECT scenario, ts, expires_at FROM decision_event
WHERE value = ? AND scope = 'ip' AND type = 'ban' AND expires_at > ?
ORDER BY ts DESC LIMIT 1
```
(`ts` alimente `{arenet.ban.created_at}` ; l'IP du lookup alimente `{arenet.ban.ip}`.)
Index-backed par `idx_decision_event_value_ts (value, ts)`. Exposée au handler
via un singleton package-level (`SetGlobalActiveBanLookup` / `GlobalActiveBanLookup`),
même patron que `countryblock.GlobalBlockSink` / `crowdsec.GlobalSink`. **Aucun**
appel LAPI.

### Config

2 champs AreNET (package `config`, persistés, exposés API + UI Settings) :
`contact.email`, `contact.form_url`. Défaut `""`. Émis dans le JSON du handler
`arenet_access_denied` (statiques). Validation : form_url = URL http(s) ou vide ;
email = email ou vide.

### Template `access-denied`

- Storage : nouveau type servi par le système error-templates existant (liste
  `/api/v1/error-templates`, UI tab). Built-in par défaut brandé (titre « Accès
  restreint », bloc raison/durée, CTA contact entre marqueurs D10).
- `SanitizeErrorPageBody` appliqué au body à l'émission (comme les autres).
- Résolution : le body access-denied résolu (override route > built-in) est passé
  dans le JSON du handler.

## Non-régression (instruments)

- **Goldens** `route_emission_golden.json` / `gated_emission_golden.json`
  régénérés — diff **additif** (nouveau handler `arenet_access_denied` dans la
  route 403 ; `remaining` runtime donc **aucun timestamp** dans le config).
- Une route **sans** config error-page reste **byte-identique** (aucune route
  d'erreur émise).
- `caddy.Validate` sur le config émis + handler-ID `arenet_access_denied`
  resolvable (`TestBuildConfigJSON_HandlersAllResolvable`).

## Guards TDD (RED-first) — 9 (verrouillés avec l'opérateur)

| Guard | Mord quoi |
|-------|-----------|
| G_access_denied_triggers_on_crowdsec_ban | IP avec ban actif `decision_event` → page access-denied servie |
| G_access_denied_falls_back_on_no_ban | IP sans ban actif → 403 générique classique (pas d'access-denied) |
| G_ban_placeholders_html_escaped | `scenario` (et `ban.ip`) avec HTML spéciaux → rendu échappé |
| G_ban_remaining_computed_from_expires | `remaining` = `expires_at - now`, format humain |
| G_contact_placeholders_optional | config contact vide → bloc « Contactez-nous » absent du rendu |
| G_contact_placeholders_html_escaped | `contact.email`/`form_url` avec HTML spéciaux → échappés |
| G_no_lapi_roundtrip_per_request | le handler n'utilise QUE `decision_event`, zéro appel LAPI synchrone |
| G_ban_lookup_perf | requête sur l'index `(value, ts)` confirmée via `EXPLAIN QUERY PLAN` |
| G_contact_markers_documented | la note placeholders FR/EN de l'éditeur mentionne la convention marqueurs `<!--arenet:contact-->` (D11) |

Chaque guard échoue RED pour sa propre raison avant l'impl ; réinjection de défaut
par `cp` (jamais `git checkout`) ; assert sur **ce que le client reçoit**.

## Non-goals (hors scope — VERROUILLÉ)

- NE PAS toucher à country-block (reste `WriteHeader(403)` inline).
- NE PAS toucher au throttle 429.
- NE PAS créer de variante Access Denied WAF.
- NE PAS toucher à `EnableCaddyError`.
- NE PAS exposer de placeholder au-delà des 5 de D4.
- NE PAS faire de round-trip LAPI par requête.
- Follow-ups possibles (issues séparées, non obligatoires) : variante WAF,
  country-block via chaîne errors, formulaire d'appel #363.

## Validation empirique (dogfood)

Non testable en jsdom pour l'UI (comme #386/#390). Dogfood opérateur :
bannir une IP de test via CrowdSec → la requête bannie montre la page « Accès
restreint » avec scenario + durée restante + (si config) CTA contact ; une IP
non bannie recevant un 403 montre la page 403 classique.
