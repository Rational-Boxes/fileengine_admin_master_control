"""The billing API and the dashboard routes (PLAN_usage_accounting_api.md §3, §4, §6).

The access rules are the security boundary, so most of this file is about who
is let in on which listener: the local listener admits any caller with the
secret (D13); the public one also needs an allowlisted address, decided from
X-Forwarded-For only when the peer is the trusted proxy; an administrator
session and the accounting secret never stand in for each other.
"""
from __future__ import annotations

import datetime as dt

import pytest
from fastapi.testclient import TestClient

from admin_master_control.accounting import StorageLevel
from admin_master_control.accounting_api import AccountingGate
from admin_master_control.accounting_service import UsageService
from admin_master_control.accounting_store import (
    InMemorySnapshotStore,
    StaticAiReader,
    StaticCoreReader,
    StaticTenantDirectory,
    StorageScheduler,
    TenantRow,
)
from admin_master_control.administrators import AdministratorRegistry, bootstrap_owner
from admin_master_control.app import build_app, build_local_app, build_monitoring
from admin_master_control.auth import StaticDeploymentDirectory
from admin_master_control.config import Config
from admin_master_control.roles import SYSTEM_OBSERVER, SYSTEM_SECURITY

from . import _harness

UTC = dt.timezone.utc
SECRET = "s" * 40
SECRET2 = "t" * 40
NOW = dt.datetime(2026, 12, 2, 12, tzinfo=UTC)
NOV = {"from": "2026-11-01T00:00:00Z", "to": "2026-12-01T00:00:00Z"}
OBS = "obs@rationalboxes.com"
SEC = "sec@rationalboxes.com"


def T(*a):
    return dt.datetime(*a, tzinfo=UTC)


def _cfg(**over) -> Config:
    c = Config()
    c.jwt_secret = "deployment-tier-secret"
    c.token_audience = "fileengine-system-admin"
    c.require_mfa = True
    c.monitor_host = "127.0.0.1"
    c.audit_url = "http://audit:8097"
    c.mfa_url = "http://ldap-manager:8093"
    c.mfa_internal_secret = "internal-shared-secret"
    c.bootstrap_owner = ""
    c.accounting_tokens = f"{SECRET},{SECRET2}"
    c.accounting_allowed_cidrs = ""
    c.accounting_trusted_proxies = ""
    c.accounting_rate_per_minute = 1000
    for k, v in over.items():
        setattr(c, k, v)
    return c


def _service() -> UsageService:
    acme = TenantRow("acme", "tenant_acme", "live", None, T(2026, 1, 1))
    core = StaticCoreReader(
        tenant_rows=[acme],
        events={"acme": [
            (T(2026, 11, 3, 9), "alice@x.com", "http_bridge", 0, "list", 0),
            (T(2026, 11, 3, 9), "alice", "webdav_bridge", 1, "write", 0),      # same person
            (T(2026, 11, 3, 10), "bob@x.com", "webdav_bridge", 0, "read", 0),   # WebDAV only
            (T(2026, 11, 4, 10), "carol@x.com", "ldapadmin", 5, "role_add", 0), # admin only (D5)
            (T(2026, 11, 4, 11), "dave@x.com", "http_bridge", 2, "acl_grant", 0),  # sharing (D9)
            (T(2026, 11, 4, 11), "alice@x.com", "share", 0, "download_stream", 0),  # via a link
            (T(2026, 11, 5, 11), "svc-csai", "http_bridge", 0, "list", 0),
            (T(2026, 11, 5, 12), "erin@x.com", "http_bridge", 0, "list", 1),     # denied
            (T(2026, 11, 6, 8), "erin@x.com", "rest", 4, "login_success", 0),
            (T(2026, 11, 6, 9), "frank@x.com", "rest", 4, "token_refresh", 0),   # idle tab
            (T(2026, 11, 7, 9), "gina@x.com", "csai", 0, "download_stream", 0),  # machinery
        ]},
        levels={"acme": StorageLevel(taken_at=NOW, active_bytes=500, deleted_bytes=50,
                                     rendition_bytes=20)})
    snaps = InMemorySnapshotStore()
    for h in range(0, 24 * 30, 1):
        t = T(2026, 11, 1) + dt.timedelta(hours=h)
        snaps.insert("acme", StorageLevel(taken_at=t, active_bytes=100 + h, deleted_bytes=10,
                                          rendition_bytes=5))
    ai = StaticAiReader(records=[
        {"ts": T(2026, 11, 3), "service": "csai", "tenant_id": "acme", "feature": "chat",
         "origin": "tenant", "provider": "deepinfra", "model": "m1", "hosting": "external",
         "input_tokens": 100, "cached_input_tokens": 10, "output_tokens": 20, "metered": True,
         "input_chars": 0, "output_chars": 0, "outcome": "ok"},
        {"ts": T(2026, 11, 3), "service": "csai", "tenant_id": "acme", "feature": "chat",
         "origin": "tenant", "provider": "deepinfra", "model": "m1", "hosting": "external",
         "input_tokens": 0, "cached_input_tokens": 0, "output_tokens": 0, "metered": False,
         "input_chars": 400, "output_chars": 30, "outcome": "cancelled"},
        {"ts": T(2026, 11, 4), "service": "csai", "tenant_id": "acme", "feature": "index",
         "origin": "platform", "provider": "deepinfra", "model": "emb", "hosting": "external",
         "input_tokens": 999, "cached_input_tokens": 0, "output_tokens": 0, "metered": True,
         "input_chars": 0, "output_chars": 0, "outcome": "ok"},
        {"ts": T(2026, 11, 4), "service": "csai", "tenant_id": "", "feature": "unattributed",
         "origin": "tenant", "provider": "deepinfra", "model": "m1", "hosting": "external",
         "input_tokens": 5, "cached_input_tokens": 0, "output_tokens": 1, "metered": True,
         "input_chars": 0, "output_chars": 0, "outcome": "ok"},
    ])
    tdir = StaticTenantDirectory(names={"alice@x.com": "alice", "alice": "alice",
                                        "bob@x.com": "bob", "carol@x.com": "carol",
                                        "dave@x.com": "dave", "erin@x.com": "erin",
                                        "frank@x.com": "frank", "gina@x.com": "gina"},
                                 members={"acme": 9})
    return UsageService(core=core, snapshots=snaps, ai=ai, directory=tdir,
                        scheduler=StorageScheduler(core, snaps), now=lambda: NOW)


def _apps(**over):
    c = _cfg(**over)
    d = StaticDeploymentDirectory()
    for who, roles in ((OBS, {SYSTEM_OBSERVER}), (SEC, {SYSTEM_SECURITY})):
        d.passwords[who] = "pw"
        d.grants[who] = roles
    reg = AdministratorRegistry()
    bootstrap_owner(reg, "james@rationalboxes.com")
    svc = _service()
    gate = AccountingGate.from_config(c)
    app = build_app(c, reg, d, None, None, None, _harness.factors(OBS, SEC),
                    usage=svc, accounting_gate=gate)
    return TestClient(app), TestClient(build_local_app(c, svc, gate)), gate


def B(secret=SECRET):
    return {"Authorization": f"Bearer {secret}"}


# ── the local listener (D13) ───────────────────────────────────────────────


def test_local_listener_admits_any_caller_with_the_secret_and_no_allowlist():
    _pub, local, _g = _apps()
    r = local.get("/v1/accounting/tenants", headers=B())
    assert r.status_code == 200 and r.json()["tenants"][0]["tenant"] == "acme"


def test_both_rotation_secrets_work_and_anything_else_is_one_401():
    _pub, local, _g = _apps()
    assert local.get("/v1/accounting/tenants", headers=B(SECRET2)).status_code == 200
    bodies = set()
    for h in ({}, B("wrong" * 10), B("short"), {"Authorization": "Basic abc"}):
        r = local.get("/v1/accounting/tenants", headers=h)
        assert r.status_code == 401
        bodies.add(r.text)
    assert len(bodies) == 1


def test_a_short_configured_secret_refuses_everything_and_fails_readiness():
    c = _cfg(accounting_tokens="tooshort")
    gate = AccountingGate.from_config(c)
    local = TestClient(build_local_app(c, _service(), gate))
    assert local.get("/v1/accounting/tenants", headers=B("tooshort")).status_code == 401
    mon = TestClient(build_monitoring(c, accounting_gate=gate))
    assert any("shorter than" in p for p in mon.get("/readyz").json()["problems"])


def test_local_listener_serves_nothing_but_accounting():
    _pub, local, _g = _apps()
    for path in ("/v1/whoami", "/v1/usage", "/v1/tenants", "/", "/docs", "/openapi.json"):
        assert local.get(path, headers=B()).status_code == 404, path


def test_no_tokens_means_no_accounting_anywhere():
    pub, local, _g = _apps(accounting_tokens="", accounting_allowed_cidrs="203.0.113.0/24")
    assert local.get("/v1/accounting/tenants", headers=B()).status_code == 404
    assert pub.get("/v1/accounting/tenants", headers=B()).status_code == 404


def test_rate_limit_per_key():
    _pub, local, gate = _apps(accounting_rate_per_minute=3)
    codes = [local.get("/v1/accounting/tenants", headers=B()).status_code for _ in range(5)]
    assert codes == [200, 200, 200, 429, 429]
    assert local.get("/v1/accounting/tenants", headers=B(SECRET2)).status_code == 200


# ── the public listener ────────────────────────────────────────────────────


def test_public_listener_without_an_allowlist_has_no_accounting_routes():
    pub, _local, _g = _apps()
    assert pub.get("/v1/accounting/tenants", headers=B()).status_code == 404


def test_public_listener_checks_the_forwarded_address_from_the_trusted_proxy():
    from admin_master_control.accounting_api import AccountingGate as G, client_address

    class Req:
        def __init__(self, peer, xff=None):
            self.client = type("C", (), {"host": peer})()
            self.headers = {"x-forwarded-for": xff} if xff is not None else {}

    g = G.from_config(_cfg(accounting_allowed_cidrs="203.0.113.10",
                           accounting_trusted_proxies="10.89.0.1"))
    assert client_address(Req("10.89.0.1", "203.0.113.10"), g) == "203.0.113.10"
    # The proxy's own APPENDED entry is the last one; a client-supplied first
    # entry is ignored.
    assert client_address(Req("10.89.0.1", "127.0.0.1, 192.0.2.5"), g) == "192.0.2.5"
    # From the proxy with no header: refused, never "the proxy's own address".
    assert client_address(Req("10.89.0.1"), g) is None
    # From anyone else, the header is ignored and the peer is the client.
    assert client_address(Req("192.0.2.9", "203.0.113.10"), g) == "192.0.2.9"


def test_forwarded_loopback_is_judged_as_an_address_never_as_local(monkeypatch):
    import admin_master_control.accounting_api as api

    pub, _l, _g = _apps(accounting_allowed_cidrs="203.0.113.10",
                        accounting_trusted_proxies="10.89.0.1")
    monkeypatch.setattr(api, "client_address", lambda _r, _g: "127.0.0.1")
    assert pub.get("/v1/accounting/tenants", headers=B()).status_code == 403
    monkeypatch.setattr(api, "client_address", lambda _r, _g: "203.0.113.10")
    assert pub.get("/v1/accounting/tenants", headers=B()).status_code == 200


def test_outside_the_allowlist_is_403_before_the_token_is_looked_at(monkeypatch):
    import admin_master_control.accounting_api as api

    pub, _l, gate = _apps(accounting_allowed_cidrs="203.0.113.10")
    monkeypatch.setattr(api, "client_address", lambda _r, _g: "192.0.2.1")
    called = []
    orig = gate.match
    monkeypatch.setattr(gate, "match", lambda s: called.append(s) or orig(s))
    assert pub.get("/v1/accounting/tenants", headers=B()).status_code == 403
    assert called == []


def test_an_invalid_allowlist_refuses_remote_calls_but_not_local_ones(monkeypatch):
    import admin_master_control.accounting_api as api

    pub, local, gate = _apps(accounting_allowed_cidrs="203.0.113.10,not-an-address")
    monkeypatch.setattr(api, "client_address", lambda _r, _g: "203.0.113.10")
    assert pub.get("/v1/accounting/tenants", headers=B()).status_code == 403
    assert local.get("/v1/accounting/tenants", headers=B()).status_code == 200
    assert gate.problems


def test_empty_allowlist_leaves_readiness_green_with_a_note():
    c = _cfg()
    mon = TestClient(build_monitoring(c, accounting_gate=AccountingGate.from_config(c)))
    body = mon.get("/readyz").json()
    assert not any("accounting" in p for p in body.get("problems", []))
    assert any("local callers only" in n for n in body["notes"])


# ── the two credentials never stand in for each other ──────────────────────


def test_an_admin_session_is_refused_on_accounting_and_the_secret_on_admin_routes():
    pub, local, _g = _apps(accounting_allowed_cidrs="0.0.0.0/0,::/0")
    admin = _harness.headers(pub, OBS)
    assert local.get("/v1/accounting/tenants", headers=admin).status_code == 401
    assert pub.get("/v1/whoami", headers=B()).status_code == 401
    assert pub.get("/v1/usage", params=NOV, headers=B()).status_code == 401


# ── the figures ────────────────────────────────────────────────────────────


def test_users_count_people_using_the_product_through_its_doors():
    _p, local, _g = _apps()
    u = local.get("/v1/accounting/tenants/acme/users", params={**NOV, "series": "1"},
                  headers=B()).json()["users"]
    # alice (uid and mail = one person) and bob (WebDAV only) on the 3rd; erin
    # signed in on the 6th. NOT: carol (admin only), dave (sharing only), alice
    # via a share link, svc-csai, erin's denied call, frank's idle token
    # refresh, gina's events from csai's machinery.
    assert u["distinct_active"] == 3
    assert u["peak_daily_active"] == {"value": 2, "day": "2026-11-03"}
    assert u["members_now"] == 9
    assert len(u["series"]) == 30


def test_storage_window_and_live():
    _p, local, _g = _apps()
    s = local.get("/v1/accounting/tenants/acme/storage", params=NOV, headers=B()).json()
    assert s["final"] is True and s["method_version"] == "1"
    st = s["storage"]
    assert st["active"]["at_end"] == 100 + 719 and st["deleted"]["at_end"] == 10
    assert st["coverage"] == {"expected_measurements": 720, "present": 720,
                              "level_entering_window": False, "window_seconds": 2592000}
    live = local.get("/v1/accounting/tenants/acme/storage", headers=B()).json()["storage"]
    assert live["live"] is True and live["active"]["at_end"] == 500


def test_ai_excludes_platform_reindexes_and_keeps_cancelled_apart():
    _p, local, _g = _apps()
    a = local.get("/v1/accounting/tenants/acme/ai", params=NOV, headers=B()).json()["ai"]
    (m,) = a["by_model"]                      # the platform's "emb" re-index is not here (D7)
    assert m["model"] == "m1" and m["input_tokens"] == 100 and m["calls"] == 1
    assert m["cancelled"]["calls"] == 1 and m["cancelled"]["unmetered_calls"] == 1
    assert m["cancelled"]["unmetered_input_chars"] == 400


def test_all_tenants_reports_platform_and_unattributed_beside_the_tenants():
    _p, local, _g = _apps()
    body = local.get("/v1/accounting/usage", params=NOV, headers=B()).json()
    assert [t["tenant"] for t in body["tenants"]] == ["acme"]
    assert body["not_tenants"]["platform"]["by_model"][0]["input_tokens"] == 999
    assert body["not_tenants"]["unattributed"]["by_model"][0]["calls"] == 1


def test_errors_map_to_their_statuses():
    _p, local, _g = _apps()
    assert local.get("/v1/accounting/tenants/nope/users", params=NOV,
                     headers=B()).status_code == 404
    r = local.get("/v1/accounting/tenants/acme/users",
                  params={"from": "2026-12-01T00:00:00Z", "to": "2026-11-01T00:00:00Z"},
                  headers=B())
    assert r.status_code == 400 and r.json()["error"] == "window_empty"
    unsettled = {"from": "2026-12-02T00:00:00Z", "to": "2026-12-02T12:05:00Z"}
    assert local.get("/v1/accounting/tenants/acme/usage", params=unsettled,
                     headers=B()).json()["final"] is False


def test_a_window_before_the_retained_ledger_is_422_not_a_smaller_count():
    pub, local, _g = _apps()
    svc = pub.app.state.usage
    svc.core.floors["acme"] = T(2026, 11, 10)
    r = local.get("/v1/accounting/tenants/acme/users", params=NOV, headers=B())
    assert r.status_code == 422 and r.json()["earliest_from"] == "2026-11-10T00:00:00Z"


def test_core_unreachable_is_503():
    pub, local, _g = _apps()
    pub.app.state.usage.core.unavailable = True
    assert local.get("/v1/accounting/tenants", headers=B()).status_code == 503


# ── the dashboard ──────────────────────────────────────────────────────────


@pytest.mark.parametrize("measure", ["users", "storage", "ai"])
def test_the_dashboard_shows_exactly_what_billing_receives(measure):
    pub, local, _g = _apps()
    admin = _harness.headers(pub, OBS)
    dash = pub.get("/v1/usage/tenants/acme", params=NOV, headers=admin).json()
    bill = local.get("/v1/accounting/tenants/acme/usage", params={**NOV, "series": "1"},
                     headers=B()).json()
    assert dash[measure] == bill[measure]


def test_dashboard_needs_observer():
    pub, _l, _g = _apps()
    assert pub.get("/v1/usage", params=NOV).status_code == 401
    assert pub.get("/v1/usage", params=NOV,
                   headers=_harness.headers(pub, SEC)).status_code == 403
    assert pub.get("/v1/usage", params=NOV,
                   headers=_harness.headers(pub, OBS)).status_code == 200


def test_dashboard_works_with_the_billing_api_off():
    pub, _l, _g = _apps(accounting_tokens="")
    r = pub.get("/v1/usage", params=NOV, headers=_harness.headers(pub, OBS))
    assert r.status_code == 200 and r.json()["tenants"][0]["tenant"] == "acme"


def test_dashboard_caches_final_windows_and_refresh_bypasses():
    pub, _l, _g = _apps()
    admin = _harness.headers(pub, OBS)
    svc = pub.app.state.usage
    calls = []
    orig = svc.usage
    svc.usage = lambda *a, **k: calls.append(1) or orig(*a, **k)
    for _ in range(3):
        pub.get("/v1/usage/tenants/acme", params=NOV, headers=admin)
    assert len(calls) == 1
    pub.get("/v1/usage/tenants/acme", params={**NOV, "refresh": "1"}, headers=admin)
    assert len(calls) == 2


def test_not_final_cache_expires():
    from admin_master_control.usage_api import ResultCache

    now = [0.0]
    c = ResultCache(clock=lambda: now[0])
    c.put("k", {"x": 1}, final=False)
    c.put("f", {"x": 2}, final=True)
    now[0] = 61
    assert c.get("k") is None and c.get("f") == {"x": 2}


def test_hourly_detail_is_limited_to_two_weeks():
    pub, _l, _g = _apps()
    admin = _harness.headers(pub, OBS)
    assert pub.get("/v1/usage/tenants/acme/storage/hourly", params=NOV,
                   headers=admin).status_code == 400
    r = pub.get("/v1/usage/tenants/acme/storage/hourly",
                params={"from": "2026-11-01T00:00:00Z", "to": "2026-11-02T00:00:00Z"},
                headers=admin)
    assert r.status_code == 200 and len(r.json()["measurements"]) == 24


def test_csv_exports_exact_integers_and_name_the_period():
    pub, _l, _g = _apps()
    admin = _harness.headers(pub, OBS)
    r = pub.get("/v1/usage/export.csv", params=NOV, headers=admin)
    assert r.status_code == 200
    assert 'filename="usage_2026-11-01_2026-12-01_UTC_m1.csv"' in r.headers["content-disposition"]
    header, row = r.text.strip().splitlines()[:2]
    assert header.startswith("tenant,state,peak_daily_active")
    assert row.startswith("acme,live,2,2026-11-03,3,9,819,10,5,")
    t = pub.get("/v1/usage/tenants/acme/export.csv", params=NOV, headers=admin)
    assert "2026-11-03,active_users,,2" in t.text
    assert "ai_input_tokens,deepinfra/m1,100" in t.text


def test_health_reports_unattributed_calls_and_missing_recorders():
    pub, _l, _g = _apps()
    svc = pub.app.state.usage
    svc.ai.configured["discussion"] = False
    h = pub.get("/v1/usage/health", params=NOV, headers=_harness.headers(pub, OBS)).json()
    kinds = {p["kind"] for p in h["problems"]}
    assert "unattributed_ai_calls" in kinds and "recorder_missing" in kinds
    assert h["ok"] is False


# ── the scheduler ──────────────────────────────────────────────────────────


def test_scheduler_stamps_the_interval_and_one_replica_measures():
    svc = _service()
    snaps = InMemorySnapshotStore()
    s = StorageScheduler(svc.core, snaps, interval_s=3600)
    assert s.measure_once(T(2026, 12, 2, 12, 17)) == 1
    assert snaps.rows["acme"][-1].taken_at == T(2026, 12, 2, 12)
    snaps.locked = True                           # another replica holds the lock
    assert s.measure_once(T(2026, 12, 2, 13, 1)) == 0


def test_a_failed_tenant_is_a_missing_row_and_a_counter():
    svc = _service()
    snaps = InMemorySnapshotStore()
    s = StorageScheduler(svc.core, snaps)

    def boom(_t):
        raise RuntimeError("schema missing")
    svc.core.measure_storage = boom
    assert s.measure_once(T(2026, 12, 2, 12)) == 0
    assert s.failures == 1 and "acme" not in snaps.rows
