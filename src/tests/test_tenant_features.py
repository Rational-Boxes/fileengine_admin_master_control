# Copyright (C) 2026 James Hickman
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""Plan features per tenant — the AEC (Project plan) gate.

The console WRITES `public.tenants.features`; the BCF and difference services
read it and enforce it. What is pinned here:

  * a NEW tenant starts with nothing (the Team plan);
  * switching one feature never disturbs another;
  * only `system_tenants` may switch, and only known feature ids;
  * existing tenants are given the features they had before the gate ONCE, when
    the column is introduced — never again, so switching a tenant off sticks.

Live Postgres tests skip without AMC_TEST_CORE_PG_DSN.
"""
from __future__ import annotations

import os

import pytest

from admin_master_control.registry import (
    AEC,
    FEATURES_BEFORE_GATING,
    KNOWN_FEATURES,
    LIVE,
    SUSPENDED,
    PostgresTenantRegistry,
    StaticTenantRegistry,
    Tenant,
)

from .test_registry import ADDR, BASE, TEN, _client, _hdr


def _t(tid="acme", state=LIVE, features=()):
    return Tenant(tenant_id=tid, schema_name=f"tenant_{tid}", state=state,
                  features=tuple(features))


# ── the registry ───────────────────────────────────────────────────────────

def test_aec_is_a_known_feature_and_existing_tenants_keep_it():
    assert AEC == "aec" and AEC in KNOWN_FEATURES
    # "All existing tenants on" was the rollout decision (2026-12-15).
    assert FEATURES_BEFORE_GATING == (AEC,)


def test_a_new_tenant_starts_on_the_base_plan():
    r = StaticTenantRegistry()
    t = r.request(tenant_id="acme", base_domain=BASE, address=ADDR,
                  initial_admin="a@acme.example", requested_by=TEN)
    assert t.features == () and not t.has_aec
    assert t.for_display()["features"] == [] and t.for_display()["aec"] is False


def test_switching_on_and_off():
    r = StaticTenantRegistry().seed(_t())
    assert r.set_feature("acme", AEC, True).has_aec
    assert r.set_feature("acme", AEC, True).features == (AEC,), "on twice is still once"
    assert not r.set_feature("acme", AEC, False).has_aec
    assert r.set_feature("acme", AEC, False).features == ()


def test_switching_one_feature_leaves_the_others():
    r = StaticTenantRegistry().seed(_t(features=("other", AEC)))
    assert r.set_feature("acme", AEC, False).features == ("other",)


def test_an_unknown_tenant_is_none():
    assert StaticTenantRegistry().set_feature("ghost", AEC, True) is None


# ── the API ────────────────────────────────────────────────────────────────

def _put(c, h, tid="acme", feature=AEC, enabled=True):
    return c.put(f"/v1/tenants/{tid}/features/{feature}", headers=h,
                 json={"enabled": enabled})


def test_system_tenants_switches_aec_on_and_off():
    c, reg = _client(StaticTenantRegistry().seed(_t()))
    h = _hdr(c)
    r = _put(c, h)
    assert r.status_code == 200, r.text
    assert r.json()["aec"] is True and r.json()["features"] == [AEC]
    assert reg.get("acme").has_aec
    r = _put(c, h, enabled=False)
    assert r.status_code == 200 and r.json()["aec"] is False
    assert not reg.get("acme").has_aec


def test_the_tenant_view_reports_features():
    c, _ = _client(StaticTenantRegistry().seed(_t(features=(AEC,))))
    body = c.get("/v1/tenants/acme", headers=_hdr(c)).json()
    assert body["aec"] is True and body["features"] == [AEC]
    listed = c.get("/v1/tenants", headers=_hdr(c)).json()["tenants"]
    assert listed[0]["aec"] is True


def test_a_suspended_tenant_can_still_change_plan():
    c, reg = _client(StaticTenantRegistry().seed(_t(state=SUSPENDED)))
    assert _put(c, _hdr(c)).status_code == 200
    assert reg.get("acme").has_aec


def test_an_observer_cannot_switch():
    c, reg = _client(StaticTenantRegistry().seed(_t()))
    r = _put(c, _hdr(c, "obs@x"))
    assert r.status_code == 403, r.text
    assert not reg.get("acme").has_aec


def test_an_unknown_feature_is_refused():
    c, reg = _client(StaticTenantRegistry().seed(_t()))
    r = _put(c, _hdr(c), feature="everything")
    assert r.status_code == 400 and "unknown feature" in r.json()["detail"]
    assert reg.get("acme").features == ()


def test_an_unknown_tenant_is_404():
    c, _ = _client(StaticTenantRegistry())
    assert _put(c, _hdr(c), tid="ghost").status_code == 404


def test_the_feature_list_is_readable_by_an_observer():
    c, _ = _client(StaticTenantRegistry())
    r = c.get("/v1/features", headers=_hdr(c, "obs@x"))
    assert r.status_code == 200
    assert [f["id"] for f in r.json()["features"]] == [AEC]


def test_the_registry_unreachable_is_503_not_a_silent_no():
    c, _ = _client(StaticTenantRegistry(unavailable=True))
    assert _put(c, _hdr(c)).status_code == 503


# ── live Postgres ──────────────────────────────────────────────────────────

live = pytest.mark.skipif(
    not os.environ.get("AMC_TEST_CORE_PG_DSN"),
    reason="set AMC_TEST_CORE_PG_DSN to run the live registry tests")


@pytest.fixture()
def pg():
    """Cleans only this file's rows (prefix zztest-feat-); never truncates — the
    table belongs to the core and holds every real tenant."""
    r = PostgresTenantRegistry(dsn=os.environ["AMC_TEST_CORE_PG_DSN"])
    r.ensure_schema()

    def clean():
        with r._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM public.tenants WHERE tenant_id LIKE 'zztest-feat-%'")
            conn.commit()
    clean()
    yield r
    clean()


@live
def test_live_a_new_tenant_starts_with_nothing_and_switches(pg):
    t = pg.request(tenant_id="zztest-feat-a", base_domain=BASE, address=ADDR,
                   initial_admin="a@x", requested_by=TEN)
    assert t.features == ()
    assert pg.set_feature("zztest-feat-a", AEC, True).features == (AEC,)
    assert pg.set_feature("zztest-feat-a", AEC, True).features == (AEC,)
    assert pg.set_feature("zztest-feat-a", "other", True).features == (AEC, "other")
    assert pg.set_feature("zztest-feat-a", AEC, False).features == ("other",)
    assert pg.get("zztest-feat-a").features == ("other",)


@live
def test_live_the_backfill_never_runs_twice(pg):
    # The column exists now (the fixture ensured it). A tenant switched off must
    # STAY off across a console restart — the backfill is for the column's birth only.
    pg.request(tenant_id="zztest-feat-b", base_domain=BASE, address=ADDR,
               initial_admin="a@x", requested_by=TEN)
    pg.ensure_schema()
    pg.ensure_schema()
    assert pg.get("zztest-feat-b").features == ()


@live
def test_live_the_core_can_still_insert_without_naming_the_column(pg):
    # The core inserts into this table too; the column must not break its insert.
    with pg._connect() as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO public.tenants (tenant_id, schema_name, state) "
                        "VALUES ('zztest-feat-c', 'tenant_zztestfeatc', 'live')")
        conn.commit()
    assert pg.get("zztest-feat-c").features == ()
