# Copyright (C) 2026 James Hickman
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Deterministic boundary tests added by the 2026-12-30 hardening to kill mutants
that survived the existing suite (see TESTING_REPORT.md, mutation table)."""
from __future__ import annotations

from .test_fuzz import _client


def test_the_display_name_given_at_request_is_trimmed():
    # Killed M20: the label was stored with its padding when given at request time,
    # while the PUT route trimmed it — two rules for one field.
    c, reg, h = _client()
    r = c.post("/v1/tenants", headers=h, json={
        "tenant_id": "acme", "base_domain": "example.com", "address": "203.0.113.10",
        "initial_admin": "a@b.c", "display_name": "  Acme Corporation Ltd \t\n"})
    assert r.status_code == 201, r.text
    assert reg.get("acme").display_name == "Acme Corporation Ltd"
    assert r.json()["display_name"] == "Acme Corporation Ltd"


def test_the_display_name_bound_is_exactly_200_after_trimming():
    from admin_master_control.registry import StaticTenantRegistry, Tenant

    reg = StaticTenantRegistry().seed(Tenant(tenant_id="acme", schema_name="tenant_acme",
                                             state="live"))
    c, reg, h = _client(reg)
    put = lambda v: c.put("/v1/tenants/acme/display-name", headers=h, json={"display_name": v})
    assert put("n" * 200).status_code == 200
    assert put("  " + "n" * 200 + "  ").status_code == 200     # padding is not counted
    assert put("n" * 201).status_code == 400
    assert reg.get("acme").display_name == "n" * 200
