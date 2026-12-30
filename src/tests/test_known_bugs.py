# Copyright (C) 2026 James Hickman
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Product bugs found by the 2026-12-30 test hardening, PINNED, not fixed.

Every test here is `xfail(strict=True)`: it states the CORRECT behaviour, fails
today, and turns into an XPASS — which strict mode reports as a FAILURE — the day
the product is fixed, so whoever fixes it must delete the marker and keep the test.
See TESTING_REPORT.md, "Product bugs found".
"""
from __future__ import annotations

import json

import pytest

from admin_master_control import tenants as T
from admin_master_control.auth import AuthError, principal_from_header, verify_token
from admin_master_control.registry import StaticTenantRegistry, Tenant

from .test_fuzz import TEN, _client, _send


def _cfg():
    from admin_master_control.config import Config

    c = Config()
    c.jwt_secret = "deployment-tier-secret-at-least-32-bytes!"
    c.token_audience = "fileengine-system-admin"
    return c


# ── B1: a tenant id with a trailing newline is valid ────────────────────────


@pytest.mark.xfail(strict=True, reason=(
    "B1: TENANT_ID uses re.match with `$`, which matches before a trailing newline, so "
    "'acme\\n' passes validate_tenant_id (and the runner's re-validation). Fix: "
    "fullmatch or \\Z."))
def test_b1_a_trailing_newline_is_not_a_valid_tenant_id():
    with pytest.raises(T.TenantError):
        T.validate_tenant_id("acme\n")


@pytest.mark.xfail(strict=True, reason=(
    "B1 at the HTTP boundary: POST /v1/tenants creates tenant 'acme\\n' (201), whose "
    "hostname label then carries a newline into DNS records and the runner's job."))
def test_b1_the_api_refuses_a_tenant_id_with_a_trailing_newline():
    c, reg, h = _client()
    r = c.post("/v1/tenants", headers=h, json={
        "tenant_id": "acme\n", "base_domain": "example.com", "address": "203.0.113.10",
        "initial_admin": "a@b.c"})
    assert r.status_code == 400, r.text
    assert reg.get("acme\n") is None


# ── B2: the refusal message says hyphens are allowed ────────────────────────


@pytest.mark.xfail(strict=True, reason=(
    "B2: validate_tenant_id's refusal says 'lower-case letters, digits and hyphens', but "
    "hyphens are refused (the doors split on '-'), so the message tells an operator to "
    "type the very character that was rejected."))
def test_b2_the_refusal_does_not_invite_a_hyphen():
    with pytest.raises(T.TenantError) as e:
        T.validate_tenant_id("acme-corp")
    assert "hyphen" not in str(e.value)


# ── B3: base_domain and address are not validated ───────────────────────────


@pytest.mark.xfail(strict=True, reason=(
    "B3: POST /v1/tenants checks base_domain only for emptiness. A value with "
    "whitespace, a newline or a path is stored and becomes the suffix of every "
    "hostname, DNS record and the runner's tenant_base_domain extra-var."))
@pytest.mark.parametrize("domain", ["exa mple.com", "example.com\nevil.com", "../../etc",
                                    "example..com"])
def test_b3_a_base_domain_must_be_a_hostname(domain):
    c, _, h = _client()
    r = c.post("/v1/tenants", headers=h, json={
        "tenant_id": "acme", "base_domain": domain, "address": "203.0.113.10",
        "initial_admin": "a@b.c"})
    assert r.status_code == 400, r.text


@pytest.mark.xfail(strict=True, reason=(
    "B3: the address is checked only for emptiness; 'not-an-ip' yields an A record "
    "with value 'not-an-ip' and a DNS gate that can never pass."))
@pytest.mark.parametrize("address", ["not-an-ip", "999.1.1.1", "203.0.113.10 "])
def test_b3_an_address_must_be_an_ip(address):
    c, _, h = _client()
    r = c.post("/v1/tenants", headers=h, json={
        "tenant_id": "acme", "base_domain": "example.com", "address": address,
        "initial_admin": "a@b.c"})
    assert r.status_code == 400, r.text


# ── B4: a NUL byte in display_name is a 500 on the real registry ────────────


class _PgTextRegistry(StaticTenantRegistry):
    """The in-memory registry, but adapting the name with psycopg's OWN text dumper
    first — which is what PostgresTenantRegistry.set_display_name's execute() does.
    (Postgres :5434 was down on 2026-12-30, so this is not the live table.)"""

    def set_display_name(self, tenant_id, name):
        from psycopg.types.string import StrDumper

        StrDumper(str).dump(name)       # raises psycopg.DataError on NUL
        return super().set_display_name(tenant_id, name)


@pytest.mark.xfail(strict=True, reason=(
    "B4: PUT display-name strips and length-checks the label but not NUL; psycopg "
    "refuses NUL in text with DataError, which the route does not catch -> 500."))
def test_b4_a_nul_in_display_name_is_a_400_not_a_500():
    reg = _PgTextRegistry().seed(Tenant(tenant_id="acme", schema_name="tenant_acme",
                                        state="live"))
    c, reg, h = _client(reg)
    r = c.put("/v1/tenants/acme/display-name", headers=h, json={"display_name": "Ac\x00me"})
    assert r.status_code == 400, r.status_code


# ── B5: a lone surrogate echoed into a response is a 500 ────────────────────


@pytest.mark.xfail(strict=True, reason=(
    "B5: a JSON \\ud800 escape decodes to a lone surrogate; display_name is stored and "
    "the response then fails UTF-8 encoding -> 500 (on the in-memory registry the bad "
    "label is also left stored, breaking GET /v1/tenants)."))
def test_b5_a_lone_surrogate_display_name_is_refused_cleanly():
    reg = StaticTenantRegistry().seed(Tenant(tenant_id="acme", schema_name="tenant_acme",
                                             state="live"))
    c, reg, h = _client(reg)
    r = _send(c, "PUT", "/v1/tenants/acme/display-name", {"display_name": "Acme\ud800"}, h)
    assert r.status_code in (400, 422), r.status_code


@pytest.mark.xfail(strict=True, reason=(
    "B5: an unpermitted MFA `method` is echoed into the 400 detail; a lone surrogate "
    "there makes it a 500 on the UNAUTHENTICATED second-factor endpoint."))
def test_b5_a_lone_surrogate_mfa_method_is_a_400():
    c, _, _ = _client()
    first = c.post("/v1/auth/token", json={"subject": TEN, "password": "pw"}).json()
    r = _send(c, "POST", "/v1/auth/mfa/verify", {
        "challenge_token": first["challenge_token"], "code": "424242", "method": "\ud800"})
    assert r.status_code == 400, r.status_code


@pytest.mark.xfail(strict=True, reason=(
    "B5: FastAPI's default 422 handler echoes the input; a lone surrogate in a body "
    "that fails validation is a 500 instead of a 422."))
def test_b5_a_lone_surrogate_in_an_invalid_body_is_a_422():
    c, _, h = _client()
    r = c.request("POST", "/v1/tenants", headers={**h, "Content-Type": "application/json"},
                  content=json.dumps({"tenant_id": "abc\ud800"}).encode("ascii"))
    assert r.status_code == 422, r.status_code


# ── B6: `Bearer ` with nothing after it ─────────────────────────────────────


@pytest.mark.xfail(strict=True, reason=(
    "B6: principal_from_header('Bearer ') passes the prefix check, then "
    "authorization.split(None, 1)[1] raises IndexError -> 500 instead of 401. uvicorn "
    "strips trailing header whitespace, so this is mostly unreachable over real HTTP; "
    "the TestClient reaches it."))
@pytest.mark.parametrize("value", ["Bearer ", "bearer \t"])
def test_b6_an_empty_bearer_is_an_autherror(value):
    with pytest.raises(AuthError):
        principal_from_header(_cfg(), value)


# ── B7: verify_token lets a UnicodeEncodeError out ──────────────────────────


@pytest.mark.xfail(strict=True, reason=(
    "B7: verify_token catches jwt.PyJWTError only; PyJWT encodes the token to UTF-8 "
    "first, so a lone surrogate raises UnicodeEncodeError. Unreachable via an HTTP "
    "header (decoded latin-1), so low severity — but the function's contract is "
    "'refuses anything it did not mint'."))
def test_b7_verify_token_refuses_an_unencodable_token():
    with pytest.raises(AuthError):
        verify_token(_cfg(), "\ud800.a.b")
