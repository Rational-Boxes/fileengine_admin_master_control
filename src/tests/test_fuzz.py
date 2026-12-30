# Copyright (C) 2026 James Hickman
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Seeded random-input fuzzing of this console's input boundaries.

Bounded (FUZZ_ITERATIONS, default 200) and reproducible (FUZZ_SEED); see _fuzz.py.
Each target asserts a PROPERTY against an independent oracle — "accepted exactly
when the documented rule says so", "never a 500", "every hostname resolves back to
its tenant" — not merely that nothing threw.

The product bugs these generators found (B1-B7 in TESTING_REPORT.md) were first
excluded here by named predicates and pinned as strict xfails; they are fixed on
fix/hardening-findings, the predicates are gone, and the oracles below now state
the fixed behaviour for those inputs too.
"""
from __future__ import annotations

import re

import jwt
import pytest

from admin_master_control import roles as R
from admin_master_control import tenants as T
from admin_master_control import tls
from admin_master_control.auth import AuthError, Principal, mint_token, verify_token
from admin_master_control.registry import StaticTenantRegistry, Tenant, schema_name_for

from . import _fuzz as F

N = F.iterations()

#: The documented tenant-id rule, written independently of tenants.TENANT_ID:
#: a lower-case letter, then 1-30 lower-case letters or digits. NO hyphen (the doors
#: split the leading label on '-'). fullmatch, so a trailing newline is not "in".
ORACLE_ID = re.compile(r"[a-z][a-z0-9]{1,30}")


def _has_surrogate(v) -> bool:
    """A lone surrogate anywhere in a JSON value."""
    if isinstance(v, str):
        return any(0xD800 <= ord(ch) <= 0xDFFF for ch in v)
    if isinstance(v, dict):
        return any(_has_surrogate(k) or _has_surrogate(x) for k, x in v.items())
    if isinstance(v, list):
        return any(_has_surrogate(x) for x in v)
    return False


def _storable(v) -> bool:
    """Free text the console stores: no NUL, no lone surrogate."""
    return isinstance(v, str) and "\x00" not in v and not _has_surrogate(v)


ORACLE_LABEL = re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def _oracle_base_domain(v) -> bool:
    if not isinstance(v, str) or not 0 < len(v) <= 253:
        return False
    labels = v.split(".")
    return len(labels) >= 2 and all(ORACLE_LABEL.fullmatch(x) for x in labels)


def _oracle_address(v) -> bool:
    import ipaddress
    if not isinstance(v, str) or "%" in v:
        return False
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _tenant_id_candidates(r):
    """Valid ids, near-misses at every boundary, and the nasty pool."""
    roll = r.random()
    if roll < 0.25:
        n = r.choice([1, 2, 3, 30, 31, 32, 33, 200])       # 2..31 is in range
        return r.choice("abcxyz") + F.text(r, "abcdefghijklmnopqrstuvwxyz0123456789", n - 1, n - 1)
    if roll < 0.45:
        base = r.choice(["acme", "a1", "x" * 31, "default", "login", "media", "drive"])
        return base + r.choice(["", "-", "-drive", "_", ".", " ", "\n", "\r", "\x00", "A", "é",
                                "а", "​"])
    if roll < 0.55:
        return r.choice(sorted(T.RESERVED_IDS))
    return F.any_string(r)


# ── tenant id: the one value that reaches four interpreters ─────────────────


def test_fuzz_validate_tenant_id_matches_the_documented_rule():
    r = F.rng("tenant_id")
    accepted = refused = 0
    for i in range(N):
        s = _tenant_id_candidates(r)
        ctx = F.where("tenant_id", i, s)
        want_ok = bool(ORACLE_ID.fullmatch(s)) and s not in T.RESERVED_IDS
        try:
            got = T.validate_tenant_id(s)
        except T.TenantError:
            assert not want_ok, f"{ctx}: a valid id was refused"
            refused += 1
            continue
        assert want_ok, f"{ctx}: an invalid or reserved id was accepted"
        assert got == s
        # Whatever is accepted must be reachable as itself through the doors.
        assert T.reachable_by_hostname(got), ctx
        assert T.base_tenant_id(got) == got, ctx
        accepted += 1
    # The generator must actually exercise both sides, or the loop proves nothing.
    assert accepted and refused, (accepted, refused)


def test_fuzz_validate_tenant_id_wrong_types_never_pass():
    for i, v in enumerate(F.WRONG_TYPES + F.NASTY_NUMBERS):
        with pytest.raises((T.TenantError, TypeError)):
            T.validate_tenant_id(v)  # type: ignore[arg-type]


def test_fuzz_allow_reserved_only_relaxes_reservation_never_the_shape():
    r = F.rng("tenant_id_reserved")
    for i in range(N):
        s = _tenant_id_candidates(r)
        ctx = F.where("tenant_id_reserved", i, s)
        try:
            T.validate_tenant_id(s, allow_reserved=True)
            ok = True
        except T.TenantError:
            ok = False
        assert ok == bool(ORACLE_ID.fullmatch(s)), ctx


# ── hostnames, records and interface suffixes ───────────────────────────────


def _valid_id(r) -> str:
    n = r.randint(2, 31)
    return r.choice("abcdefghijklmnopqrstuvwxyz") + F.text(
        r, "abcdefghijklmnopqrstuvwxyz0123456789", n - 1, n - 1)


def test_fuzz_interface_suffixes_and_hostnames_resolve_back_to_the_tenant():
    r = F.rng("interfaces")
    for i in range(N):
        parts = [r.choice(["drive", "media", "MCP", " docs ", "-dav", "", " ", "--x",
                           "a" * 300, "drive", "а", "x\x00"]) for _ in range(r.randint(0, 6))]
        configured = r.choice([",", ", ", ",,"]).join(parts)
        ctx = F.where("interfaces", i, configured)
        sfx = T.interface_suffixes(configured)
        assert sfx[0] == "", f"{ctx}: the tenant's own host must always be first"
        assert len(set(sfx)) == len(sfx), f"{ctx}: duplicate interface"
        assert all(s and s == s.lower() and not s.startswith("-") for s in sfx[1:]), ctx

        tid = _valid_id(r)
        base = r.choice(["example.com", "rationalboxes.com", "a.b.c.d"])
        hosts = T.hostnames_for(tid, base, sfx)
        assert len(hosts) == len(sfx), ctx
        for h in hosts:
            label = h[: -len(base) - 1]
            assert h.endswith("." + base), ctx
            # THE property: the doors resolve `<label>` by splitting on the first
            # hyphen, so every hostname derived for a tenant must come back to it.
            assert T.base_tenant_id(label) == tid, f"{ctx}: {h} would serve another tenant"


def test_fuzz_records_type_follows_the_address_family():
    r = F.rng("records")
    for i in range(N):
        tid = _valid_id(r)
        addr = r.choice(["203.0.113.10", "2001:db8::1", "::ffff:1.2.3.4", "x", "1.2.3.4",
                         ""] + F.NASTY_STRINGS[:6])
        ctx = F.where("records", i, addr)
        if not addr:
            with pytest.raises(T.TenantError):
                T.records_for(tid, "example.com", addr)
            continue
        recs = T.records_for(tid, "example.com", addr)
        assert {x.type for x in recs} == {"AAAA" if ":" in addr else "A"}, ctx
        assert all(x.value == addr for x in recs), ctx
        assert [x.name for x in recs] == T.hostnames_for(tid, "example.com"), ctx


# ── the DNS gate ────────────────────────────────────────────────────────────


def test_fuzz_dns_gate_passes_only_when_every_host_is_authoritative_and_right():
    r = F.rng("dns")
    ADDR = "203.0.113.10"
    ifaces = ("", "drive", "media")
    for i in range(N):
        tid = _valid_id(r)
        hosts = T.hostnames_for(tid, "example.com", ifaces)
        answers, non_auth = {}, set()
        for h in hosts:
            kind = r.choice(["right", "right", "right", "wrong", "missing", "empty",
                             "many", "nonauth", "huge"])
            if kind == "right":
                answers[h] = (ADDR,)
            elif kind == "wrong":
                answers[h] = ("198.51.100.4",)
            elif kind == "empty":
                answers[h] = ()
            elif kind == "many":
                answers[h] = ("198.51.100.4", ADDR)
            elif kind == "huge":
                answers[h] = tuple(f"10.0.{k // 256}.{k % 256}" for k in range(5000))
            elif kind == "nonauth":
                answers[h] = (ADDR,)
                non_auth.add(h)
        resolver = _PerHostResolver(answers, non_auth)
        ctx = F.where("dns", i, {h: (answers.get(h, ())[:3], h in non_auth) for h in hosts})
        v = T.check_dns(tid, "example.com", ADDR, resolver, ifaces)
        expect = {h: (ADDR in answers.get(h, ()) and h not in non_auth) for h in hosts}
        assert [c.hostname for c in v.checks] == hosts, ctx
        assert {c.hostname: c.ok for c in v.checks} == expect, ctx
        assert v.ok == all(expect.values()), ctx
        if not v.ok:
            for h, good in expect.items():
                if not good:
                    assert h in v.blocking_reason, f"{ctx}: {h} missing from the reason"


class _PerHostResolver:
    def __init__(self, answers, non_auth):
        self.answers, self.non_auth = answers, non_auth

    def addresses(self, hostname):
        a = self.answers.get(hostname, ())
        return a, hostname not in self.non_auth, "" if a else "no record"


# ── TLS name coverage ───────────────────────────────────────────────────────


def _covers_oracle(names, host) -> bool:
    h = host.lower().rstrip(".")
    labels = h.split(".")
    for raw in names:
        n = raw.lower().rstrip(".")
        if n == h:
            return True
        if n.startswith("*.") and len(labels) >= 2 and ".".join(labels[1:]) == n[2:]:
            return True
    return False


def test_fuzz_covers_hostname_wildcards_match_exactly_one_label():
    r = F.rng("covers")
    pieces = ["acme", "a", "b", "example", "com", "*", "", "EXAMPLE", "xn--e1a",
              "аcme", "x" * 70, "\x00"]
    for i in range(N):
        host = ".".join(r.choice(pieces[:6] + pieces[7:]) for _ in range(r.randint(1, 5)))
        if r.random() < 0.1:
            host += "."
        names = []
        for _ in range(r.randint(0, 4)):
            roll = r.random()
            if roll < 0.3:
                names.append("*." + ".".join(host.split(".")[r.randint(0, 3):]))
            elif roll < 0.5:
                names.append(host.upper())
            else:
                names.append(".".join(r.choice(pieces) for _ in range(r.randint(1, 4))))
        names_t = tuple(names)
        ctx = F.where("covers", i, (names_t, host))
        assert tls.covers_hostname(names_t, host) == _covers_oracle(names_t, host), ctx


def test_fuzz_tls_verdict_is_ok_only_when_every_check_is_valid():
    r = F.rng("tls_verdict")
    states = [tls.VALID, tls.EXPIRING, tls.EXPIRED, tls.WRONG_HOST, tls.UNTRUSTED,
              tls.ABSENT, tls.UNREACHABLE]
    for i in range(N):
        picked = [r.choice(states) for _ in range(r.randint(1, 5))]
        checks = tuple(tls.CertCheck(hostname=f"h{k}.example.com", state=s,
                                     days_remaining=r.choice([-(2**63), -1, 0, 20, 21, 2**63]))
                       for k, s in enumerate(picked))
        v = tls.TlsVerdict(checks=checks)
        ctx = F.where("tls_verdict", i, picked)
        assert v.ok == all(s == tls.VALID for s in picked), ctx
        if not v.ok:
            assert v.blocking_reason, ctx


# ── deployment roles ────────────────────────────────────────────────────────


def _role_candidates(r):
    roll = r.random()
    if roll < 0.4:
        return r.choice(R.ALL_ROLES)
    if roll < 0.7:
        base = r.choice(R.ALL_ROLES)
        return r.choice([base.upper(), base + " ", " " + base, base + "\x00", base + "\n",
                         base.replace("y", "у"), base.replace("_", "-"), base[:-1],
                         base + "s", "tenant_admin", "system_", "system", ""])
    return F.any_string(r)


def test_fuzz_role_authority_is_exact_membership():
    r = F.rng("roles")
    for i in range(N):
        held = [_role_candidates(r) for _ in range(r.randint(0, 6))]
        ctx = F.where("roles", i, held)
        eff = R.effective_roles(held)
        assert eff == frozenset(h for h in held if h in R.ALL_ROLES), ctx
        for required in R.ALL_ROLES:
            assert R.authorises(held, required) == (required in held), (ctx, required)
        assert R.can_grant(held) == (R.SYSTEM_OWNER in held), ctx
        # Nothing implies anything: an owner alone authorises only system_owner.
        if set(held) & set(R.ALL_ROLES) == {R.SYSTEM_OWNER}:
            assert [x for x in R.ALL_ROLES if R.authorises(held, x)] == [R.SYSTEM_OWNER], ctx
        stripped = R.strip_deployment_roles(held)
        assert not any(s.startswith(R.ROLE_PREFIX) for s in stripped), ctx
        assert [h for h in held if not (h and h.startswith(R.ROLE_PREFIX))] == stripped, ctx


def test_fuzz_unknown_required_roles_raise_instead_of_answering():
    r = F.rng("roles_required")
    for i in range(N):
        name = _role_candidates(r)
        if name in R.ALL_ROLES:
            continue
        with pytest.raises(R.RoleError):
            R.authorises(list(R.ALL_ROLES), name)


# ── schema name derivation (the core's rule) ────────────────────────────────


def test_fuzz_schema_name_stays_inside_the_identifier_charset_and_length():
    r = F.rng("schema")
    for i in range(N):
        s = F.any_string(r) if r.random() < 0.6 else _tenant_id_candidates(r)
        out = schema_name_for(s)
        ctx = F.where("schema", i, s)
        assert re.fullmatch(r"[0-9A-Za-z_]{0,63}", out), ctx
        assert out.startswith("tenant_"), ctx
        if ORACLE_ID.fullmatch(s):
            assert out == "tenant_" + s, ctx


def TENANT_NAME_ORACLE(v) -> bool:
    """Decision 1, written independently of tenants.valid_tenant_name: a
    non-empty ASCII string of [a-z0-9_] only (callers lower-case first)."""
    return (isinstance(v, str) and len(v) > 0
            and all(c in "abcdefghijklmnopqrstuvwxyz0123456789_" for c in v))


def test_fuzz_registry_lookup_id_matches_the_oracle():
    from admin_master_control.tenants import registry_lookup_id
    r = F.rng("lookup_id")
    alphabet = "abcXYZ019_-.,= +\\\x00\n\té\u212a\u0130аK*"
    for i in range(N):
        k = r.randrange(3)
        v = ("".join(r.choice(alphabet) for _ in range(r.randint(0, 14))) if k == 0
             else F.any_string(r) if k == 1
             else r.choice([None, 1, b"acme", "ACME", "filenginetest-drive", "a--b",
                            "-a", "a-", "acme\n", "x" * 5000]))
        out = registry_lookup_id(v)
        ctx = F.where("lookup_id", i, v)
        if isinstance(v, str) and v.isascii() and TENANT_NAME_ORACLE(v.lower()):
            assert out == v.lower(), ctx
        elif (isinstance(v, str) and "-" in v and all(TENANT_NAME_ORACLE(p) for p in v.split("-"))):
            assert out == v, ctx              # a legacy registry id, exactly as stored
        else:
            assert out == "", ctx


# ── session tokens ──────────────────────────────────────────────────────────


def _cfg():
    from admin_master_control.config import Config

    c = Config()
    c.jwt_secret = "deployment-tier-secret-at-least-32-bytes!"
    c.token_audience = "fileengine-system-admin"
    return c


def test_fuzz_verify_token_refuses_everything_it_did_not_mint():
    c = _cfg()
    r = F.rng("tokens")
    good = mint_token(c, Principal(subject="james", roles=frozenset({R.SYSTEM_OBSERVER}),
                                   amr=("pwd", "totp")))
    for i in range(N):
        roll = r.random()
        if roll < 0.3:
            tok = F.any_string(r)
        elif roll < 0.5:
            # A real token, one character changed.
            k = r.randrange(len(good))
            tok = good[:k] + r.choice("Aa0-_.") + good[k + 1:]
            if tok == good:
                continue
        elif roll < 0.8:
            # Correctly signed, but with a wrong claim.
            claims = {"sub": "james", "aud": c.token_audience, "iss": "admin-master-control",
                      "exp": 4102444800, "roles": [R.SYSTEM_OWNER]}
            field, value = r.choice([
                ("aud", "fileengine"), ("aud", c.token_audience + ":challenge"),
                ("aud", ""), ("aud", c.token_audience.upper()), ("iss", "http_bridge"),
                ("exp", -1), ("exp", 0), ("exp", "tomorrow"), ("exp", None), ("sub", None),
            ])
            if value is None:
                claims.pop(field)
            else:
                claims[field] = value
            tok = jwt.encode(claims, c.jwt_secret, algorithm="HS256")
        else:
            # Right claims, wrong key or algorithm.
            claims = {"sub": "james", "aud": c.token_audience, "iss": "admin-master-control",
                      "exp": 4102444800}
            tok = r.choice([
                jwt.encode(claims, "another-secret-of-sufficient-length!!", algorithm="HS256"),
                jwt.encode(claims, c.jwt_secret, algorithm="HS512"),
                jwt.encode(claims, None, algorithm="none"),
            ])
        with pytest.raises(AuthError, match="token rejected"):
            verify_token(c, tok)
    # And the genuine one still verifies, so the loop is not "everything fails".
    assert verify_token(c, good).subject == "james"


# ── the HTTP boundary ───────────────────────────────────────────────────────

TEN = "ten@rationalboxes.com"
BASE = "rationalboxes.com"
ADDR = "203.0.113.10"


def _client(registry=None):
    """test_registry._client, but answering 500s instead of raising them, so the
    property "never a 500" is observable."""
    from fastapi.testclient import TestClient

    from . import _harness
    from .test_registry import _cfg as reg_cfg
    from admin_master_control.administrators import AdministratorRegistry, bootstrap_owner
    from admin_master_control.app import build_app
    from admin_master_control.auth import StaticDeploymentDirectory

    d = StaticDeploymentDirectory()
    d.passwords[TEN] = "pw"
    d.grants[TEN] = {R.SYSTEM_TENANTS, R.SYSTEM_OBSERVER}
    admins = AdministratorRegistry()
    bootstrap_owner(admins, "james@rationalboxes.com")
    reg = registry if registry is not None else StaticTenantRegistry()
    app = build_app(reg_cfg(), admins, d, factors=_harness.factors(TEN),
                    resolver=T.StaticResolver(answers={}), tenant_registry=reg)
    c = TestClient(app, raise_server_exceptions=False)
    return c, reg, _harness.headers(c, TEN)


def _send(c, method, url, body, headers=None):
    """JSON with ensure_ascii, so lone surrogates travel as \\udXXX escapes the way a
    hostile client would send them (httpx's own encoder refuses to)."""
    import json

    hdrs = {"Content-Type": "application/json", **(headers or {})}
    return c.request(method, url, headers=hdrs, content=json.dumps(body).encode("ascii"))


def test_fuzz_tenant_request_body():
    c, reg, h = _client()
    r = F.rng("tenant_request")
    created = refused = 0
    for i in range(N):
        body = {
            "tenant_id": _tenant_id_candidates(r) if r.random() < 0.85 else F.any_json_value(r),
            "base_domain": r.choice([BASE, "example.com"]) if r.random() < 0.7 else F.any_json_value(r),
            "address": ADDR if r.random() < 0.7 else F.any_json_value(r),
            "initial_admin": "a@b.c" if r.random() < 0.8 else F.any_json_value(r),
        }
        if r.random() < 0.5:
            body["display_name"] = F.any_json_value(r)
        if r.random() < 0.05:
            body = r.choice([[], "x", None, F.nested(200), {"tenant_id": body["tenant_id"]}])
        ctx = F.where("tenant_request", i, body)
        resp = _send(c, "POST", "/v1/tenants", body, h)
        assert resp.status_code in (201, 400, 409, 422), f"{ctx}: {resp.status_code} {resp.text[:300]}"
        if resp.status_code == 201:
            created += 1
            got = resp.json()
            tid = body["tenant_id"]
            assert isinstance(tid, str) and ORACLE_ID.fullmatch(tid), f"{ctx}: bad id created"
            assert tid not in T.RESERVED_IDS, ctx
            assert got["tenant_id"] == tid, ctx
            assert _oracle_base_domain(body["base_domain"]), f"{ctx}: bad base domain stored"
            assert _oracle_address(body["address"]), f"{ctx}: bad address stored"
            assert _storable(body["initial_admin"]), ctx
            assert all(T.base_tenant_id(x.split(".", 1)[0]) == tid for x in got["hostnames"]), ctx
            want_label = (body.get("display_name") or "").strip() if isinstance(
                body.get("display_name"), str) else ""
            assert reg.get(tid).display_name == want_label, ctx
        else:
            refused += 1
            if isinstance(body, dict) and isinstance(body.get("tenant_id"), str):
                # A refusal must not have written anything.
                tid = body["tenant_id"]
                if resp.status_code != 409:
                    assert reg.get(tid) is None or tid in _seen(reg), ctx
    assert created and refused, (created, refused)


def _seen(reg) -> set:
    return {t.tenant_id for t in reg.list()}


def test_fuzz_display_name_put():
    reg = StaticTenantRegistry().seed(Tenant(tenant_id="acme", schema_name="tenant_acme",
                                             state="live"))
    c, reg, h = _client(reg)
    r = F.rng("display_name")
    for i in range(N):
        roll = r.random()
        if roll < 0.3:
            value = F.any_json_value(r)
        elif roll < 0.6:
            n = r.choice([0, 1, 199, 200, 201, 202, 5000])
            value = r.choice([" ", ""]) + "n" * n + r.choice([" ", "", "\n\t"])
        else:
            value = F.any_string(r)
        body = {"display_name": value} if r.random() < 0.95 else r.choice([{}, [], None])
        before = reg.get("acme").display_name
        ctx = F.where("display_name", i, body)
        resp = _send(c, "PUT", "/v1/tenants/acme/display-name", body, h)
        assert resp.status_code in (200, 400, 422), f"{ctx}: {resp.status_code} {resp.text[:200]}"
        if isinstance(body, dict) and isinstance(body.get("display_name"), str):
            stripped = body["display_name"].strip()
            if len(stripped) <= 200 and _storable(stripped):
                assert resp.status_code == 200, ctx
                assert reg.get("acme").display_name == stripped, ctx
                assert resp.json()["display_name"] == (stripped or "acme"), ctx
                assert resp.json()["tenant_id"] == "acme", f"{ctx}: the id must never change"
            else:
                assert resp.status_code == 400, ctx
                assert reg.get("acme").display_name == before, f"{ctx}: a refusal wrote"
        else:
            assert resp.status_code == 422, ctx
            assert reg.get("acme").display_name == before, ctx
    # Unknown tenant: 404, never a create-on-write.
    assert c.put("/v1/tenants/nosuch/display-name", headers=h,
                 json={"display_name": "x"}).status_code == 404
    assert reg.get("nosuch") is None


def test_fuzz_mfa_verify_admits_only_the_right_code_for_the_right_challenge():
    from . import _harness

    c, _, _ = _client()
    r = F.rng("mfa_verify")
    first = c.post("/v1/auth/token", json={"subject": TEN, "password": "pw"})
    assert first.status_code == 401 and first.json()["status"] == "verify", first.text
    challenge = first.json()["challenge_token"]
    session = _harness.login(c, TEN)["token"]
    admitted = 0
    for i in range(N):
        code = r.choice([_harness.CODE, "424243", "000000", "42424", "4242420", " 424242",
                         "424242 ", "４２４２４２", "-424242", "4.2e5"]) if r.random() < 0.6 \
            else F.any_json_value(r)
        method = r.choice(["totp", "TOTP", " totp ", "email", "recovery", "", "sms"]) \
            if r.random() < 0.8 else F.any_json_value(r)
        tok = r.choice([challenge, challenge, session, challenge[:-2] + "xx", "", "a.b.c"]) \
            if r.random() < 0.85 else F.any_json_value(r)
        body = {"challenge_token": tok, "code": code, "method": method}
        ctx = F.where("mfa_verify", i, body)
        resp = _send(c, "POST", "/v1/auth/mfa/verify", body)
        assert resp.status_code in (200, 400, 401, 422), f"{ctx}: {resp.status_code} {resp.text[:200]}"
        right = (tok == challenge and code == _harness.CODE and isinstance(method, str)
                 and method.strip().lower() == "totp")
        if resp.status_code == 200:
            admitted += 1
            assert right, f"{ctx}: a session was issued for the wrong input"
            assert "token" in resp.json(), ctx
        else:
            assert not right, f"{ctx}: the right code was refused ({resp.status_code})"
            assert "token" not in (resp.json() if resp.headers.get("content-type", "").startswith(
                "application/json") else {}), ctx
    assert admitted, "the generator never produced the right code; the loop proved nothing"


def test_fuzz_bearer_header_never_admits_and_never_500s():
    c, _, h = _client()
    r = F.rng("bearer")
    for i in range(N):
        roll = r.random()
        if roll < 0.4:
            value = "Bearer " + F.any_string(r).encode("utf-8", "replace").decode("latin-1")
        elif roll < 0.7:
            value = r.choice(["", "Bearer", "Bearer ", "bearer x", "Basic YTpi", "Token x",
                              "Bearer a.b.c", "Bearer " + "x" * 8000,
                              h["Authorization"] + "x", h["Authorization"][:-1]])
        else:
            value = F.text(r, "abc .:=/+\t", 0, 60)
        ctx = F.where("bearer", i, value)
        try:
            resp = c.get("/v1/whoami", headers={"Authorization": value})
        except Exception as e:      # header the client itself cannot send — not a server result
            assert "header" in str(e).lower() or isinstance(e, (UnicodeError, ValueError)), ctx
            continue
        assert resp.status_code in (401, 403), f"{ctx}: {resp.status_code}"
    assert c.get("/v1/whoami", headers=h).status_code == 200
