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

"""Decision 1 (2026-12-30): a tenant name taken from a request is a tenant only
if it FULLY matches ``[a-z0-9_]+`` (a case variant lower-cased first, ASCII).

The console's own rule for NEW tenant ids (``TENANT_ID``) is stricter and is
unchanged. What this covers is the ``{tenant_id}`` / ``{tenant}`` path segment
of every route that LOOKS UP an existing row: it is normalised first, legacy
registry ids (``filenginetest-drive``) stay readable exactly as stored, and any
other value is "not found" without the registry being asked."""
from __future__ import annotations

import pytest

from admin_master_control.registry import StaticTenantRegistry, Tenant
from admin_master_control.tenants import registry_lookup_id, valid_tenant_name

from . import test_accounting_api as A
from .test_registry import _client, _hdr


@pytest.mark.parametrize("v", ["acme\n", "a,ou=x", "a b", "a-b", "a.b", "é", "Kcme", "",
                               None, 3, b"acme"])
def test_not_a_tenant_name(v):
    assert valid_tenant_name(v) == ""


@pytest.mark.parametrize("v,want", [
    ("acme", "acme"), ("ACME", "acme"), ("filenginetest-drive", "filenginetest-drive"),
    ("a_1-b_2-c", "a_1-b_2-c"), ("-a", ""), ("a-", ""), ("a--b", ""), ("A-b", ""),
    ("a-b\n", ""), ("a-é", ""), ("a.b", ""), ("", ""), (None, "")])
def test_registry_lookup_id(v, want):
    assert registry_lookup_id(v) == want


class _CountingRegistry(StaticTenantRegistry):
    asked: list

    def get(self, tenant_id):
        self.asked.append(tenant_id)
        return super().get(tenant_id)


def _seeded():
    r = _CountingRegistry().seed(
        Tenant(tenant_id="acme", schema_name="tenant_acme", state="live"),
        Tenant(tenant_id="filenginetest-drive", schema_name="tenant_filenginetestdrive",
               state="live"))
    r.asked = []
    return r


def test_a_case_variant_path_id_reaches_the_tenant():
    c, r = _client(registry=_seeded())
    resp = c.get("/v1/tenants/ACME", headers=_hdr(c))
    assert resp.status_code == 200 and resp.json()["tenant_id"] == "acme"
    assert r.asked == ["acme"]


def test_a_legacy_registry_row_stays_readable():
    c, _ = _client(registry=_seeded())
    resp = c.get("/v1/tenants/filenginetest-drive", headers=_hdr(c))
    assert resp.status_code == 200 and resp.json()["tenant_id"] == "filenginetest-drive"


ROUTES = [("get", "/v1/tenants/{t}", None), ("put", "/v1/tenants/{t}/display-name", {"display_name": "x"}),
          ("put", "/v1/tenants/{t}/features/aec", {"enabled": True}),
          ("post", "/v1/tenants/{t}/state", {"state": "suspended", "reason": "r"}),
          ("post", "/v1/tenants/{t}/dns-check", None), ("post", "/v1/tenants/{t}/verify", None),
          ("post", "/v1/tenants/{t}/dns-override", {"reason": "r"}),
          ("post", "/v1/tenants/{t}/provision", None), ("get", "/v1/tenants/{t}/records", None)]


@pytest.mark.parametrize("bad", ["a%2Cou%3Dx", "a.b", "%C3%A9", "a%0A", "-a", "a--b", "%E2%84%AAcme"])
@pytest.mark.parametrize("method,path,body", ROUTES)
def test_an_unusable_path_id_is_404_and_never_reaches_the_registry(bad, method, path, body):
    c, r = _client(registry=_seeded())
    kw = {"json": body} if body is not None else {}
    resp = getattr(c, method)(path.replace("{t}", bad), headers=_hdr(c), **kw)
    assert resp.status_code == 404, (path, bad, resp.status_code, resp.text)
    assert r.asked == []


def test_every_tenant_id_route_normalises_first():
    """Every handler under ``/tenants/{tenant_id}`` starts (after its docstring)
    with ``tenant_id = _tenant_key(tenant_id)`` -- a new route that forgets it
    fails here, not in production."""
    import ast
    import inspect

    from admin_master_control import api
    tree = ast.parse(inspect.getsource(api))
    found = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue
        for d in node.decorator_list:
            if (isinstance(d, ast.Call) and d.args and isinstance(d.args[0], ast.Constant)
                    and "{tenant_id}" in str(d.args[0].value)):
                body = node.body[1:] if (isinstance(node.body[0], ast.Expr) and isinstance(
                    getattr(node.body[0], "value", None), ast.Constant)) else node.body
                found[d.args[0].value] = ast.unparse(body[0])
    assert len(found) == len(ROUTES), found
    assert set(found.values()) == {"tenant_id = _tenant_key(tenant_id)"}, found


# ── usage dashboard + billing API (both resolve through UsageService.tenant) ──

@pytest.mark.parametrize("bad", ["a%2Cb", "a.b", "%C3%A9", "-a", "%E2%84%AAcme"])
def test_usage_and_accounting_refuse_an_unusable_tenant_as_unknown(bad):
    pub, local, _g = A._apps()
    admin = A._harness.headers(pub, A.OBS)
    for path in (f"/v1/usage/tenants/{bad}", f"/v1/usage/tenants/{bad}/storage/hourly",
                 f"/v1/usage/tenants/{bad}/export.csv"):
        params = ({"from": "2026-11-01T00:00:00Z", "to": "2026-11-02T00:00:00Z"}
                  if path.endswith("hourly") else A.NOV)
        r = pub.get(path, params=params, headers=admin)
        assert r.status_code == 404 and r.json() == {"error": "unknown_tenant"}, (path, r.text)
    for m in ("users", "storage", "ai", "usage"):
        r = local.get(f"/v1/accounting/tenants/{bad}/{m}", params=A.NOV, headers=A.B())
        assert r.status_code == 404 and r.json()["error"] == "unknown_tenant", (m, r.text)


def test_usage_and_accounting_accept_a_case_variant():
    pub, local, _g = A._apps()
    admin = A._harness.headers(pub, A.OBS)
    assert pub.get("/v1/usage/tenants/ACME", params=A.NOV, headers=admin).json()["tenant"] == "acme"
    assert local.get("/v1/accounting/tenants/AcMe/users", params=A.NOV,
                     headers=A.B()).json()["tenant"] == "acme"


def test_an_unauthenticated_bad_id_is_still_401_not_404():
    c, _ = _client(registry=_seeded())
    assert c.get("/v1/tenants/a.b").status_code == 401
