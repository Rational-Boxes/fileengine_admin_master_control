#!/usr/bin/env python3
# Copyright (C) 2026 James Hickman
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A small, curated mutation harness. No dependencies.

    .venv/bin/python src/tests/mutation/run_mutations.py            # every mutant
    .venv/bin/python src/tests/mutation/run_mutations.py M03 M07     # some

Each mutant is (id, source file, exact text that must occur ONCE, replacement, the
pytest selectors expected to FAIL). One mutant at a time is written into the
working tree, only the selected tests run, and the ORIGINAL BYTES are restored in a
`finally` — also on Ctrl-C. The harness refuses to start if any target file has
uncommitted changes, so a restore can never overwrite someone's edits.

Exit status is non-zero if any mutant SURVIVED (its tests still passed) or a case
is stale (its text no longer occurs exactly once).
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PKG = "src/admin_master_control"
T = "src/tests"
TIMEOUT_S = int(os.environ.get("MUTATION_TIMEOUT_S", "90"))


@dataclass(frozen=True)
class Mutant:
    id: str
    path: str
    find: str
    replace: str
    tests: tuple[str, ...]
    what: str
    runner: str = "pytest"      # or "vitest" (selectors relative to web/)


MUTANTS = [
    Mutant("M01", f"{PKG}/tenants.py",
           'TENANT_ID = re.compile(r"[a-z][a-z0-9]{1,30}")',
           'TENANT_ID = re.compile(r"[a-z][a-z0-9-]{1,30}")',
           (f"{T}/test_tenants.py", f"{T}/test_fuzz.py"),
           "tenant id may contain a hyphen"),
    Mutant("M02", f"{PKG}/tenants.py",
           'TENANT_ID = re.compile(r"[a-z][a-z0-9]{1,30}")',
           'TENANT_ID = re.compile(r"[a-z][a-z0-9]{1,31}")',
           (f"{T}/test_tenants.py", f"{T}/test_fuzz.py"),
           "tenant id length bound off by one (32 accepted)"),
    Mutant("M03", f"{PKG}/tenants.py",
           "if tenant_id in RESERVED_IDS and not allow_reserved:",
           "if tenant_id in RESERVED_IDS and allow_reserved:",
           (f"{T}/test_tenants.py", f"{T}/test_fuzz.py"),
           "reservation check inverted"),
    Mutant("M04", f"{PKG}/tenants.py",
           'return tenant_id.split("-", 1)[0]',
           'return tenant_id.split("-", 1)[-1]',
           (f"{T}/test_tenants.py", f"{T}/test_registry.py"),
           "doors' base-tenant rule takes the wrong segment"),
    Mutant("M05", f"{PKG}/tenants.py",
           '    out = [""]\n',
           '    out = []\n',
           (f"{T}/test_tenants.py",),
           "configured interfaces drop the tenant's own host"),
    Mutant("M06", f"{PKG}/tenants.py",
           "ok = bool(addrs) and matches and authoritative",
           "ok = bool(addrs) and matches",
           (f"{T}/test_tenants.py",),
           "DNS gate accepts a non-authoritative answer"),
    Mutant("M07", f"{PKG}/tls.py",
           'if host.endswith(suffix) and "." not in host[: -len(suffix)]:',
           "if host.endswith(suffix):",
           (f"{T}/test_tls.py",),
           "wildcard certificate covers more than one label"),
    Mutant("M08", f"{PKG}/tls.py",
           "        return self.state == VALID\n",
           "        return self.state in (VALID, EXPIRING)\n",
           (f"{T}/test_tls.py",),
           "an expiring certificate counts as ok"),
    Mutant("M09", f"{PKG}/tls.py",
           "        return bool(self.checks) and all(c.ok for c in self.checks)\n",
           "        return all(c.ok for c in self.checks)\n",
           (f"{T}/test_tls.py",),
           "a verdict with no checks is ok"),
    Mutant("M10", f"{PKG}/roles.py",
           "    return frozenset(r for r in held if r in ALL_ROLES)\n",
           "    return (frozenset(ALL_ROLES) if SYSTEM_OWNER in held\n"
           "            else frozenset(r for r in held if r in ALL_ROLES))\n",
           (f"{T}/test_administrators.py", f"{T}/test_auth.py"),
           "system_owner silently implies every role"),
    Mutant("M11", f"{PKG}/roles.py",
           "    return bool(name) and name.startswith(prefix)\n",
           "    return name in ALL_ROLES\n",
           (f"{T}/test_administrators.py", f"{T}/test_auth.py"),
           "unknown system_* roles are not recognised as deployment roles"),
    Mutant("M12", f"{PKG}/mfa.py",
           "return VERIFY_REQUIRED if st.enabled else ENROLLMENT_REQUIRED",
           "return VERIFY_REQUIRED if (st.enabled or st.pending) else ENROLLMENT_REQUIRED",
           (f"{T}/test_mfa.py",),
           "a pending (unconfirmed) enrolment counts as enrolled"),
    Mutant("M13", f"{PKG}/mfa.py",
           "        if m not in self.methods():\n",
           "        if False:\n",
           (f"{T}/test_mfa.py",),
           "MFA method allowlist dropped (email reachable)"),
    Mutant("M14", f"{PKG}/mfa.py",
           '            raise MfaUnavailable("the second-factor store could not be reached")\n',
           "            pass\n",
           (f"{T}/test_mfa.py::test_an_unreachable_store_says_so_rather_than_blaming_the_code",),
           "unreachable store no longer refuses (kills the fixed try/except test alone)"),
    Mutant("M15", f"{PKG}/auth.py",
           '    return f"{config.token_audience}:challenge"\n',
           "    return config.token_audience\n",
           (f"{T}/test_auth.py",),
           "challenge tokens share the session audience"),
    Mutant("M16", f"{PKG}/auth.py",
           "            v = escape_filter_chars(name)\n",
           "            v = name\n",
           (f"{T}/test_sign_in_name.py",),
           "sign-in name reaches the LDAP filter unescaped"),
    Mutant("M17", f"{PKG}/auth.py",
           "    if config.require_mfa and not principal.has_second_factor:\n",
           "    if False:\n",
           (f"{T}/test_auth.py",),
           "a password-only token is accepted as a session"),
    Mutant("M18", f"{PKG}/auth.py",
           "            raise DirectoryUnavailable(\n"
           "                    f\"the account OU {self.user_base} could not be searched ({desc})\")\n",
           "            return None\n",
           (f"{T}/test_sign_in_name.py",),
           "an unsearchable user OU reads as 'no such account'"),
    Mutant("M19", f"{PKG}/api.py",
           "        if len(name) > 200:\n",
           "        if len(name) > 201:\n",
           (f"{T}/test_fuzz.py::test_fuzz_display_name_put", f"{T}/test_boundaries.py"),
           "display_name length bound off by one"),
    Mutant("M20", f"{PKG}/api.py",
           "display_name=body.display_name.strip())",
           "display_name=body.display_name)",
           (f"{T}/test_fuzz.py::test_fuzz_tenant_request_body", f"{T}/test_boundaries.py"),
           "display_name at request is not trimmed"),
    Mutant("M21", f"{PKG}/registry.py",
           "STATE_TRANSITIONS = {(LIVE, SUSPENDED), (SUSPENDED, LIVE)}",
           "STATE_TRANSITIONS = {(LIVE, SUSPENDED), (SUSPENDED, LIVE), (REQUESTED, SUSPENDED)}",
           (f"{T}/test_tenant_state_change.py",),
           "suspend reachable from requested"),
    # ── fix/hardening-findings regressions (B1-B7) ───────────────────────────
    Mutant("M22", f"{PKG}/tenants.py",
           "if not TENANT_ID.fullmatch(tenant_id):",
           'if not re.match(r"^[a-z][a-z0-9]{1,30}$", tenant_id):',
           (f"{T}/test_known_bugs.py", f"{T}/test_fuzz.py"),
           "B1: tenant id matched with `$` (trailing newline accepted)"),
    Mutant("M23", f"{PKG}/api.py",
           "validate_base_domain(body.base_domain)",
           'body.base_domain or validate_base_domain("")',     # emptiness only
           (f"{T}/test_known_bugs.py", f"{T}/test_fuzz.py::test_fuzz_tenant_request_body"),
           "B3: base_domain checked only for emptiness"),
    Mutant("M24", f"{PKG}/tenants.py",
           "        ipaddress.ip_address(address)\n",
           "        str(address)\n",
           (f"{T}/test_known_bugs.py", f"{T}/test_fuzz.py::test_fuzz_tenant_request_body"),
           "B3: address not parsed as an IP"),
    Mutant("M25", f"{PKG}/api.py",
           'if "\\x00" in value:',
           "if False:",
           (f"{T}/test_known_bugs.py",),
           "B4: NUL accepted in stored free text"),
    Mutant("M26", f"{PKG}/api.py",
           'value.encode("utf-8")\n',
           'value.encode("utf-8", "surrogatepass")\n',
           (f"{T}/test_known_bugs.py", f"{T}/test_fuzz.py::test_fuzz_display_name_put"),
           "B5: lone surrogate stored and echoed"),
    Mutant("M27", f"{PKG}/mfa.py",
           'shown = (m if m.isprintable() else repr(m)) if m else "that"',
           'shown = m or "that"',
           (f"{T}/test_known_bugs.py",),
           "B5: unprintable MFA method echoed raw"),
    Mutant("M28", f"{PKG}/app.py",
           "    install_validation_handler(app)\n    app.state.config",
           "    app.state.config",
           (f"{T}/test_known_bugs.py",),
           "B5: FastAPI's echoing 422 handler"),
    Mutant("M29", f"{PKG}/auth.py",
           'raw = parts[1].strip() if len(parts) == 2 else ""',
           "raw = parts[1].strip()",
           (f"{T}/test_known_bugs.py",),
           "B6: `Bearer ` alone raises IndexError"),
    Mutant("M30", f"{PKG}/auth.py",
           "except UnicodeEncodeError as e:",
           "except UnicodeDecodeError as e:",
           (f"{T}/test_known_bugs.py", f"{T}/test_fuzz.py::test_fuzz_verify_token_refuses_everything_it_did_not_mint"),
           "B7: UnicodeEncodeError escapes verify_token"),
    Mutant("M31", "src/admin_master_control_runner/runner.py",
           "if not _EMAIL.fullmatch(admin):",
           "if not _EMAIL.match(admin):",
           (f"{T}/test_runner.py",),
           "runner email re-check with `$` (trailing newline accepted)"),
    # ── decision 1: the tenant name rule on request-borne ids ────────────────
    Mutant("M32", f"{PKG}/tenants.py",
           'return name if TENANT_NAME.fullmatch(name) else ""',
           'return name if TENANT_NAME.match(name) else ""',
           (f"{T}/test_tenant_name_rule.py", f"{T}/test_fuzz.py::test_fuzz_registry_lookup_id_matches_the_oracle"),
           "tenant name rule accepts a valid prefix (match, not fullmatch)"),
    Mutant("M33", f"{PKG}/tenants.py",
           "if not isinstance(value, str) or not value.isascii():",
           "if not isinstance(value, str):",
           (f"{T}/test_tenant_name_rule.py", f"{T}/test_fuzz.py::test_fuzz_registry_lookup_id_matches_the_oracle"),
           "non-ASCII id folded onto ASCII (KELVIN SIGN -> k)"),
    Mutant("M34", f"{PKG}/tenants.py",
           "    if isinstance(value, str) and LEGACY_REGISTRY_ID.fullmatch(value):\n        return value\n    return \"\"",
           "    return value if isinstance(value, str) else \"\"",
           (f"{T}/test_tenant_name_rule.py", f"{T}/test_fuzz.py::test_fuzz_registry_lookup_id_matches_the_oracle"),
           "any path id passed through to the lookup"),
    Mutant("M35", f"{PKG}/tenants.py",
           "    if isinstance(value, str) and LEGACY_REGISTRY_ID.fullmatch(value):\n        return value\n",
           "",
           (f"{T}/test_tenant_name_rule.py",),
           "legacy registry rows (filenginetest-drive) become unreadable"),
    Mutant("M36", f"{PKG}/api.py",
           "        if not key:\n            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=\"not found\")\n        return key",
           "        return key or tenant_id",
           (f"{T}/test_tenant_name_rule.py",),
           "console tenant routes look up the raw path id"),
    Mutant("M37", f"{PKG}/accounting_service.py",
           "        tenant_id = registry_lookup_id(tenant_id)\n        if not tenant_id:\n            raise UnknownTenant(tenant_id)\n",
           "",
           (f"{T}/test_tenant_name_rule.py",),
           "usage/billing tenant lookup skips the rule (case variant unknown)"),
    # ── web (vitest) ──────────────────────────────────────────────────────────
    Mutant("W01", "web/src/router/index.ts",
           "  if (required && !s.has(required)) return { name: 'denied' }\n",
           "  if (required && !s.has(required) && required !== SYSTEM_OWNER) return { name: 'denied' }\n",
           ("src/router/realGuard.spec.ts",),
           "production guard lets anyone into system_owner routes", runner="vitest"),
    Mutant("W02", "web/src/router/index.ts",
           "component: () => import('@/views/DeniedView.vue'),\n    meta: { role: null } },",
           "component: () => import('@/views/DeniedView.vue'),\n    meta: { role: SYSTEM_OBSERVER } },",
           ("src/router/realGuard.spec.ts",),
           "/denied requires a role (the redirect loop)", runner="vitest"),
    Mutant("W03", "web/src/router/index.ts",
           "  if (to.meta.anonymous) return true\n",
           "",
           ("src/router/realGuard.spec.ts",),
           "/login is guarded (no-session loop)", runner="vitest"),
]


def _dirty(paths: set[str]) -> list[str]:
    out = subprocess.run(["git", "status", "--porcelain", "--", *sorted(paths)],
                         cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return [line for line in out.splitlines() if line.strip()]


def run(mutant: Mutant) -> tuple[str, float]:
    path = ROOT / mutant.path
    original = path.read_bytes()
    text = original.decode("utf-8")
    if text.count(mutant.find) != 1:
        return f"STALE (found {text.count(mutant.find)}x)", 0.0
    t0 = time.time()
    try:
        path.write_bytes(text.replace(mutant.find, mutant.replace, 1).encode("utf-8"))
        if mutant.runner == "vitest":
            cmd, cwd = ["npx", "vitest", "run", *mutant.tests], ROOT / "web"
        else:
            cmd, cwd = [sys.executable, "-m", "pytest", "-x", "-q", "-p",
                        "no:cacheprovider", *mutant.tests], ROOT
        # Own process group, so a hung run (a redirect-loop mutant never settles and
        # starves vitest's own timeout) can be killed whole.
        p = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                             start_new_session=True)
        try:
            rc = p.wait(timeout=TIMEOUT_S)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            rc = None
        if rc is None:
            # The tests did not pass under the mutant: counted as killed, but listed
            # separately — a regression that HANGS the suite is a weaker signal than
            # one that fails it.
            verdict = "killed(timeout)"
        elif rc == 1:
            verdict = "killed"
        elif rc == 0:
            verdict = "SURVIVED"
        else:
            verdict = f"ERROR (exit {rc})"
    finally:
        path.write_bytes(original)
    return verdict, time.time() - t0


def main(argv: list[str]) -> int:
    chosen = [m for m in MUTANTS if not argv or m.id in argv]
    dirty = _dirty({m.path for m in chosen})
    if dirty:
        print("refusing to run: target files have uncommitted changes:\n  " + "\n  ".join(dirty))
        return 2
    bad = 0
    print(f"{'id':4}  {'result':15}  {'secs':>5}  file / mutation")
    for m in chosen:
        verdict, secs = run(m)
        bad += not verdict.startswith("killed")
        print(f"{m.id:4}  {verdict:15}  {secs:5.1f}  {m.path.split('/')[-1]}: {m.what}")
    killed = sum(1 for _ in chosen) - bad
    print(f"\n{killed}/{len(chosen)} killed")
    if _dirty({m.path for m in chosen}):
        print("WARNING: a target file differs from HEAD after the run")
        return 3
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
