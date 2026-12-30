# Testing report — admin_master_control

Branch `test/hardening-mutation-fuzz`, 2026-12-30. Tests, test helpers and this report
only: no product source was changed.

## Scope and how to run

| What | Command (from the repo root) |
|---|---|
| Python suite | `.venv/bin/python -m pytest src/tests -q` |
| with the audit_service pin | `PYTHONPATH=../audit_service/src .venv/bin/python -m pytest src/tests -q` |
| Web suite | `cd web && npx vitest run` |
| Fuzz only | `FUZZ_ITERATIONS=500 FUZZ_SEED=7 .venv/bin/python -m pytest src/tests/test_fuzz.py -q` |
| Known-bug pins | `.venv/bin/python -m pytest src/tests/test_known_bugs.py -q -rxX` |
| Mutation harness | `.venv/bin/python src/tests/mutation/run_mutations.py [M01 W02 ...]` |

Fuzz env: `FUZZ_ITERATIONS` (default 200 per target), `FUZZ_SEED` (default 20261230).
Every fuzz failure message carries the seed and case index. Mutation env:
`MUTATION_TIMEOUT_S` (default 90; a run that hangs is killed and counted as
`killed(timeout)`). The harness refuses to start if a target file has uncommitted
changes, and restores the original bytes in a `finally`.

**Infrastructure on 2026-12-30:** Postgres :5434, OpenLDAP :1389 and Redis :6379 were
NOT running (only another project's look-alikes on :6432 / :2389, deliberately not
used). Nothing was started. Every live test therefore skipped; see below.

## Baseline vs after

| | passed | failed | skipped | xfailed |
|---|---|---|---|---|
| Python, baseline | 430 | 2 | 15 | 0 |
| Python, after | 450 | 0 | 15 | 17 (strict, the B1–B7 pins) |
| Python, after, `PYTHONPATH=../audit_service/src` | 451 | 0 | 14 | 17 |
| Web (vitest), baseline | 100 | 0 | 0 | — |
| Web (vitest), after | 105 | 0 | 0 | — |

The two baseline failures were the stale route inventory in `test_readiness.py` (fixed,
below). With `PYTHONPATH=../audit_service/src` the one cross-repo skip runs and passes.

Skipped, not run (need infrastructure that was down or opt-in):

| Tests | Needs |
|---|---|
| `test_registry.py` live block (8) and `test_tenant_features.py` live block (3) | `AMC_TEST_CORE_PG_DSN` = a core Postgres (fixture deletes only `zztest-%` rows) |
| `test_job_store_live.py` (2) | `AMC_TEST_JOB_PG_DSN` = a THROWAWAY database |
| `test_authoritative_resolver.py` (1) | `AMC_LIVE_DNS=1` (real DNS) |
| `test_queue_view.py::test_the_double_matches_audit_services_transition_table` (1) | `PYTHONPATH=../audit_service/src` (ran and passed that way) |

All five skip reasons were checked and name the real cause.

## Short-circuit findings

| # | File:line (before) | Problem | Fix |
|---|---|---|---|
| S1 | `src/tests/test_auth.py:611` `test_an_unreadable_directory_says_come_back_not_you_have_no_authority` | `try: login(...) except DirectoryUnavailable: assert ...` — passed when `login()` did not raise at all | `pytest.raises(...)`, assertions on `info.value` |
| S2 | `src/tests/test_mfa.py:110` `test_an_unreachable_store_says_so_rather_than_blaming_the_code` | Same shape: passed if `next_step()` stopped raising. Verified: mutant M14 (store no longer raises) SURVIVES the old test and is killed by the fixed one | `pytest.raises(...)` |
| S3 | `src/tests/test_registry.py:434` `test_live_adding_the_columns_is_idempotent` | No assertion: "did not raise" passed if `ensure_schema()` became a no-op | Asserts every `_ADDED` column exists in `information_schema` (live-only; not run today) |
| S4 | `src/tests/test_readiness.py:137,211` | Not vacuous, but FAILING on main since the 1.9.94 feature gate: `GET /v1/features` and `PUT /v1/tenants/{tenant_id}/features/{feature}` were never added to the reviewed inventory | Added, with comments. **Reviewer decision flagged:** the PUT is a direct write of the core's `public.tenants.features` (what BCF/difference read) — reversible and destroys nothing, but it changes what a tenant's users can do, unlike every other write in that list (records, requests, a label, live<->suspended). |
| S5 | `web/src/router/guard.spec.ts:22-50` | Claims "the real route table and guard logic" but tests a hand-COPIED guard; an edit to `router/index.ts` reintroducing a loop would leave it green | New `web/src/router/realGuard.spec.ts` drives the exported production `router` (fresh module per test). Mutants W01–W03 on `index.ts` are killed by it. |

Reviewed and found sound: the `_harness.login` flow (asserts the contract as it goes),
`for` loops over literal tuples (never empty), the http_bridge header-parse test (the
sibling checkout exists, so it runs), web `toBeDefined()` on `attributes('disabled')`
(undefined when absent, so it can fail), `client.spec.ts` try/`expect.unreachable()`.

## Mutation results

| id | file | mutation | selector run (expected killer) | result |
|---|---|---|---|---|
| M01 | tenants.py | tenant id may contain a hyphen | test_tenants.py (bad-id params), test_fuzz validate | killed |
| M02 | tenants.py | tenant id length bound off by one (32 accepted) | test_fuzz validate (32-char ids) | killed |
| M03 | tenants.py | reservation check inverted | test_tenants.py reserved tests | killed |
| M04 | tenants.py | doors' base-tenant rule takes the wrong segment | test_tenants.py reachability | killed |
| M05 | tenants.py | configured interfaces drop the tenant's own host | test_tenants.py own-host-first | killed |
| M06 | tenants.py | DNS gate accepts a non-authoritative answer | test_tenants.py non-authoritative gate | killed |
| M07 | tls.py | wildcard certificate covers more than one label | test_tls.py wildcard | killed |
| M08 | tls.py | an expiring certificate counts as ok | test_tls.py expiring | killed |
| M09 | tls.py | a verdict with no checks is ok | test_tls.py empty verdict | killed |
| M10 | roles.py | system_owner silently implies every role | test_administrators.py / test_auth.py owner-implies-nothing | killed |
| M11 | roles.py | unknown system_* roles are not recognised as deployment roles | test_auth.py prefix refusal | killed |
| M12 | mfa.py | a pending (unconfirmed) enrolment counts as enrolled | test_mfa.py pending != enrolled | killed |
| M13 | mfa.py | MFA method allowlist dropped (email reachable) | test_mfa.py email refused | killed |
| M14 | mfa.py | unreachable store no longer refuses (kills the fixed try/except test alone) | test_mfa.py (fixed S2 test) | killed |
| M15 | auth.py | challenge tokens share the session audience | test_auth.py challenge-is-not-a-session | killed |
| M16 | auth.py | sign-in name reaches the LDAP filter unescaped | test_sign_in_name.py metachar escaping | killed |
| M17 | auth.py | a password-only token is accepted as a session | test_auth.py password-only refused | killed |
| M18 | auth.py | an unsearchable user OU reads as 'no such account' | test_sign_in_name.py unsearchable OU | killed |
| M19 | api.py | display_name length bound off by one | test_fuzz display_name + test_boundaries | killed |
| M20 | api.py | display_name at request is not trimmed | test_boundaries.py (NEW) | killed |
| M21 | registry.py | suspend reachable from requested | test_tenant_state_change.py | killed |
| W01 | index.ts | production guard lets anyone into system_owner routes | realGuard.spec.ts (NEW) | killed |
| W02 | index.ts | /denied requires a role (the redirect loop) | realGuard.spec.ts (NEW) | killed |
| W03 | index.ts | /login is guarded (no-session loop) | realGuard.spec.ts (NEW), by timeout | killed(timeout) |

**24/24 killed** (23 by failure, W03 by timeout). Before the new tests: M20 survived; M14 survives the pre-fix S2 test; W01–W03 cannot be killed by `guard.spec.ts`, which never imports `router/index.ts`.

Tests added to kill survivors: M20 (request-time `display_name` not trimmed) survived the
whole suite including the fuzz target (whose random bodies rarely produced a padded
label on a 201); killed by `src/tests/test_boundaries.py::test_the_display_name_given_at_request_is_trimmed`.
`test_the_display_name_bound_is_exactly_200_after_trimming` pins the M19 boundary
deterministically.

W03 (`/login` no longer anonymous) is killed only by TIMEOUT: the redirect loop it
creates grows `?next=` exponentially and starves vitest's own test timeout, so the suite
hangs rather than fails. That is still a detected regression, but a weaker signal —
see recommendations.

## Fuzz targets (`src/tests/test_fuzz.py`)

All seeded, 200 iterations by default; also run at 500 iterations on seeds 1–7 and the
default seed: green.

| Target | Property | Out-of-range classes | Result |
|---|---|---|---|
| `validate_tenant_id` | accepted iff an independent `fullmatch` oracle + not reserved; accepted ids are reachable as themselves; both sides exercised | empty, 1/32/33/200 chars, hyphen, `_ . space`, NUL, CR/LF, uppercase, Cyrillic/fullwidth homoglyphs, zero-width, lone surrogates, 100k chars, traversal, LDAP/SQL/JNDI metachars | pass (B1 class excluded, pinned) |
| wrong types into `validate_tenant_id` | never returns | None, list, dict, bool, ints incl. 2**63/2**64/-2**63/10**100, NaN, ±Inf, nested JSON | pass |
| `allow_reserved=True` | relaxes reservation only, never the shape | as above | pass |
| `interface_suffixes` + `hostnames_for` | own host first, no duplicates/empties/leading '-', every hostname's label resolves BACK to the tenant via the doors' split rule | empty parts, `--x`, 300-char labels, NUL, homoglyph | pass |
| `records_for` | A vs AAAA by family, one per hostname, value echoed | empty, garbage, NUL, 100k | pass (B3: garbage accepted, pinned) |
| `check_dns` | ok iff every host authoritative AND contains the address; every blocking host named | missing, empty tuple, wrong address, mixed, 5000 addresses, non-authoritative | pass |
| `tls.covers_hostname` | equals an independent label-based oracle (wildcard = exactly one label) | empty labels, trailing dot, uppercase, `*` mid-name, 70-char labels, NUL, punycode, homoglyph | pass |
| `TlsVerdict.ok` | ok iff every check `valid` | days_remaining ±2**63, 0, -1 | pass |
| roles | `effective_roles` exact membership, owner implies nothing, `strip_deployment_roles` removes every `system_*`, unknown `required` raises | case, whitespace, NUL, `\n`, Cyrillic `у`, hyphen for underscore, truncation | pass |
| `schema_name_for` | output in `[0-9A-Za-z_]{0,63}`, prefixed, identity for valid ids | nasty pool | pass |
| `verify_token` | refuses every token it did not mint (tampered byte, wrong aud/iss, challenge aud, exp -1/0/str/missing, other key, HS512, alg none); the genuine one verifies | nasty pool, 100k | pass (B7 class excluded, pinned) |
| `POST /v1/tenants` | only 201/400/409/422, never 500; a 201 has a valid unreserved id, hostnames that resolve back, the trimmed label | random/wrong-typed fields, nested 200-deep JSON, list/str/null bodies | pass (B1, B5 classes excluded, pinned) |
| `PUT .../display-name` | 200 iff str and ≤200 after strip (stored = stripped, id unchanged), 400 over, 422 wrong type, refusals write nothing, unknown tenant 404 without create | 0/199/200/201/202/5000 chars, padding, NUL, wrong types | pass (B5 class excluded; B4 pinned separately) |
| `POST /v1/auth/mfa/verify` | a session ONLY for the right code + `totp` + the verify challenge; never 500 | near-miss codes (±1 digit, padding, fullwidth digits, `4.2e5`), `email`/`recovery`/`sms`, the session token as a challenge, truncated/garbage challenges | pass (B5 class excluded, pinned) |
| `Authorization` header | only 401/403, never admits, real header still 200 | empty, `Bearer` alone, Basic, 8000 chars, tampered real token | pass (B6 class excluded, pinned) |

## Product bugs found (were pinned in `src/tests/test_known_bugs.py` as `xfail(strict=True)`; all fixed, see Resolved)

| # | Bug | Severity |
|---|---|---|
| B1 | `TENANT_ID` uses `re.match` with `$`, which matches before a trailing newline: `validate_tenant_id("acme\n")` passes, and `POST /v1/tenants` creates tenant `acme\n` (201). Its `schema_name_for` is `tenant_acme` — the SAME schema as tenant `acme` — and its hostnames/records carry a newline. The runner re-validates with the same function, so it would pass there too. Fix: `fullmatch` / `\Z`. | High (provisioning input; schema collision) |
| B2 | The refusal message says ids may contain "lower-case letters, digits and hyphens" — hyphens are exactly what is refused. | Low |
| B3 | `base_domain` and `address` are checked only for emptiness. `exa mple.com`, `example.com\nevil.com`, `../../etc`, `example..com`, `not-an-ip`, `999.1.1.1` are stored and flow into hostnames, zone lines and the runner's extra-vars. | Medium |
| B4 | A NUL in `display_name` passes strip + length check; psycopg's text dumper refuses NUL with `DataError`, which the route does not catch → 500. Pinned with psycopg's real `StrDumper` in front of the in-memory registry (Postgres was down, so not reproduced against the live table). | Low |
| B5 | Any lone surrogate (`\ud800` JSON escape) that a response ECHOES is a 500: a stored `display_name`/`initial_admin` (in-memory registry keeps the bad label, then every list 500s), an unpermitted MFA `method` echoed in the 400 detail on the unauthenticated verify endpoint, and FastAPI's default 422 body. | Low–medium |
| B6 | `principal_from_header("Bearer ")` passes the prefix check then `split(None, 1)[1]` raises `IndexError` → 500 instead of 401. uvicorn strips trailing header whitespace, so mostly unreachable over real HTTP. | Low |
| B7 | `verify_token` catches only `jwt.PyJWTError`; a lone surrogate raises `UnicodeEncodeError`. Unreachable via an HTTP header (latin-1 decoded). | Low |

## Remaining gaps and recommendations

- All live suites (core registry, job store, real DNS) were not run: their
  infrastructure was down. Run them with the DSNs above before merging anything that
  touches `registry.py`.
- The web suite would HANG, not fail, on a no-session redirect loop (W03). A bounded
  navigation helper (abort after N guard passes) would turn that into a failure; it
  needs a hook into the guard, which is product code, so it was left.
- `guard.spec.ts` still tests its copy; consider deleting it in favour of
  `realGuard.spec.ts` or exporting the guard function.
- Only the in-memory registry is exercised by the HTTP fuzzers. B4/B5's Postgres
  behaviour should be confirmed against a live core table.
- Review the feature-switch PUT's place in the "every write is a record or a request"
  inventory (S4).

## Resolved (fix/hardening-findings)

2026-12-30. Every B1-B7 pin in `src/tests/test_known_bugs.py` is now an ordinary
passing regression test (no xfail is left in the repo), and the fuzz file's
bug-exclusion predicates (`_trailing_newline_bug`, `_unencodable_text_bug`,
`_empty_bearer_bug`, `_surrogate_bug`) are deleted: the oracles now assert the fixed
behaviour for those inputs (a 201 needs a hostname base domain, an IP address and
storable text; a display name with NUL or a lone surrogate is a 400).

| id | fix |
|---|---|
| B1 | `tenants.py`: `TENANT_ID` has no anchors and is applied with `fullmatch` (the runner's re-check calls the same function). `runner.py`: the `_EMAIL` re-check is `fullmatch` too (it had the same `$` bug). New `test_runner.py` cases: `acme\n` and `…@…\n` never run. |
| B2 | `tenants.py`: refusal reads "lower-case letters and digits only, starting with a letter, 2-31 characters" (no hyphen). |
| B3 | `tenants.py`: new `validate_base_domain` (dot-separated RFC 1123 labels, at least two, <=253, no trailing dot) and `validate_address` (`ipaddress.ip_address`, exactly as written, no `%zone`); `api.py` `POST /v1/tenants` calls both. Existing rows are NOT re-validated (records_for unchanged), so legacy tenants still list. |
| B4 | `api.py`: `_storable_text` refuses NUL in `display_name` (both routes) and `initial_admin` with a 400. Confirmed against a real Postgres `public.tenants` (throwaway clone): 400, not a DataError 500. |
| B5 | `api.py` `_storable_text` refuses lone surrogates (400); `mfa.py` echoes the method only when printable (else `repr`); `app.py` installs a `RequestValidationError` handler (both listeners) returning the same `{"detail": [...]}` 422 with type/loc/msg and a repr-truncated `ctx`, never the `input`. |
| B6 | `auth.py` `principal_from_header`: `Bearer` with nothing after it is `AuthError("no bearer token")` (401). |
| B7 | `auth.py` `verify_token`: `UnicodeEncodeError` is `AuthError("token rejected: not encodable")`. |

Mutants added for the fixes: M22-M31 (`run_mutations.py`); M01/M02 updated to the
anchor-free pattern. **34/34 killed** (W03 by timeout, as before).

Also checked at the HTTP boundary: NaN/Infinity literals and a 100k-deep JSON body
answer 422/400, never 500.

### Test counts after

| | passed | failed | skipped |
|---|---|---|---|
| Python, offline | 469 | 0 | 15 |
| Python, live (core PG clone + throwaway job DB, `PYTHONPATH=../audit_service/src`) | 483 | 0 | 1 (`AMC_LIVE_DNS`, real DNS, not run) |
| Web (vitest) | 105 | 0 | 0 |
| Fuzz, `FUZZ_ITERATIONS=1000`, seeds 20261230 / 1 / 7 / 99 | 16 each | 0 | 0 |

Live runs: the registry tests ran against a THROWAWAY database holding a copy of the
dev `fileengine.public.tenants` (the fixture deletes `zztest-%`, and the dev table
holds a `zztest-core` row this suite did not create, so it was not pointed at the
real table); the job-store tests against a throwaway empty database. Both databases
were dropped afterwards. Note for whoever runs them next: do NOT `source .env` in the
shell first — `AMC_PG_*`/`AMC_CORE_PG_*` then reach `build_app` in the offline tests
and they talk to the real dev databases (one FK failure was seen that way; nothing
was written).

### Deploy notes

- `POST /v1/tenants` now refuses (400) a `base_domain` that is not a hostname and an
  `address` that is not a bare IP literal (surrounding whitespace, a zone id or a
  name are refused). Existing registry rows are not re-checked. No env key changes.
- Free text (`display_name`, `initial_admin`) with NUL or a lone surrogate is a 400.
- The provisioning runner now refuses a job whose admin email ends in a newline
  (was accepted). No env key involved.

### Decisions needed

- The feature-switch PUT (S4): it stays in the reviewed write inventory as it is,
  unchanged, pending the user's decision on whether a plan-feature switch belongs
  with the "record or request" writes.

### Still open

- W03 still detected only by timeout; `guard.spec.ts` still tests a copy (both from
  the recommendations above, unchanged).
- `AMC_LIVE_DNS` real-DNS test not run.

## Resolved: decision 1, the tenant name rule (2026-12-30)

The user's decision: a tenant name taken from a request is a tenant only if it fully
matches `[a-z0-9_]+`. A case variant is lower-cased first, the value must be ASCII, and
anything else fails closed and is never passed through. `tenants.valid_tenant_name`
is a verbatim copy of the doors' shared helper. The console's stricter `TENANT_ID`
for NEW tenants (`POST /v1/tenants`) is unchanged.

| where | change (file: one line) |
|---|---|
| every `/v1/tenants/{tenant_id}` handler (get, display-name, features, state, dns-check, verify, dns-override, provision, records) | `api._tenant_key` runs first in each handler, after authentication. It applies `tenants.registry_lookup_id`: a tenant name is lower-cased, a legacy registry id is kept exactly as stored, and anything else is **404** without the registry being asked. The raw path value is never used after that line |
| usage dashboard `/v1/usage/tenants/{tenant}...` and billing `/v1/accounting/tenants/{tenant}/...` | `UsageService.tenant` applies the same lookup id. Anything else is the existing `unknown_tenant` 404 |
| legacy rows | `LEGACY_REGISTRY_ID` (`[a-z0-9_]+(-[a-z0-9_]+)+`) keeps rows like `filenginetest-drive` readable, as the console surfaces them on purpose. It is used only to look up an existing row and never creates one |
| `registry.schema_name_for` | **unchanged**. Its only caller is `request()`, after `validate_tenant_id`, which is stricter. A refusal guard there was tried and reverted: the live registry tests create hyphenated `zztest-*` rows directly, an id shape chosen because the console can never create it |

Tests: `src/tests/test_tenant_name_rule.py`. Every route gives 404 for unusable ids
with no registry lookup. A case variant resolves, a legacy row stays readable, and an
unauthenticated caller still gets 401. An AST check confirms every `{tenant_id}`
handler normalises first. A new fuzz target, `test_fuzz_registry_lookup_id_matches_the_oracle`,
checks the lookup against an independent oracle. Mutants M32–M37 were added.
**Mutation run: 40/40 killed.**

Counts after: 567 passed, 15 skipped offline. Live: 581 passed, 1 skipped
(`AMC_LIVE_DNS`). That run used a throwaway clone of the dev `public.tenants`
(268 rows, including `filenginetest-drive`) plus a throwaway job database, both
dropped afterwards. Fuzz at `FUZZ_ITERATIONS=1000` on seeds 7 and 99: 17 passed each.
The web suite is unchanged and was not re-run.

Deploy notes: `GET /v1/tenants/ACME` (and the usage and billing routes) now resolve
to `acme`. Before, they were 404. A path id that is neither a tenant name nor a legacy
registry id (a dot, a space, non-ASCII, a leading or doubled hyphen) is 404 without a
registry query. No env key changes.
