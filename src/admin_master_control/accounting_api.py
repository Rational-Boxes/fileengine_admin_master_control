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

"""/v1/accounting/* — usage for an external billing system (plan §3, §4).

Authenticated by a cluster bearer secret (AMC_ACCOUNTING_TOKENS), NOT by an
administrator session; an administrator token is refused here, and this secret
is refused on every administrator route, because it is not a JWT this console
minted.

Two listeners serve these routes (§3.3):

* LOCAL  — accounting only, never proxied by nginx. Every caller is admitted
  (D13), with the secret.
* PUBLIC — the console's own listener, behind nginx. Mounted only when an
  allowlist is configured, and the caller's address (X-Forwarded-For, believed
  only from a trusted proxy) must be on it.

"Local" is decided by WHICH LISTENER a request arrives on, never by its source
address: nginx and the internet both arrive from loopback on the public one.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Optional

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse

from . import accounting as acc
from .accounting_service import OutsideLedger, UnknownTenant, UsageService
from .accounting_store import UsageUnavailable
from .config import Config

log = logging.getLogger("admin_master_control.accounting_api")

MIN_SECRET_LEN = 32


def fingerprint(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()[:8]


@dataclass
class AccountingGate:
    """What the accounting routes check, built once from the config."""

    digests: tuple[bytes, ...] = ()
    networks: tuple = ()
    proxies: tuple = ()
    problems: list[str] = field(default_factory=list)
    allowlist_invalid: bool = False
    tokens_invalid: bool = False
    rate_per_minute: int = 60
    requests: dict = field(default_factory=dict)       # (route, outcome) -> n
    _buckets: dict = field(default_factory=dict)       # fingerprint -> [window_start, n]
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @classmethod
    def from_config(cls, config: Config) -> "AccountingGate":
        g = cls(rate_per_minute=config.accounting_rate_per_minute)
        tokens = config.accounting_token_list()
        if any(len(t) < MIN_SECRET_LEN for t in tokens):
            g.tokens_invalid = True
            g.problems.append(f"an accounting secret is shorter than {MIN_SECRET_LEN} "
                              "characters — every accounting call is refused")
        g.digests = tuple(hashlib.sha256(t.encode()).digest() for t in tokens)
        try:
            g.networks = acc.parse_networks(config.accounting_cidr_list())
        except acc.AllowlistError as e:
            g.allowlist_invalid = True
            g.problems.append(f"AMC_ACCOUNTING_ALLOWED_CIDRS is invalid ({e}) — every "
                              "remote accounting call is refused")
        try:
            g.proxies = acc.parse_networks(config.accounting_proxy_list())
        except acc.AllowlistError as e:
            g.allowlist_invalid = True
            g.problems.append(f"AMC_ACCOUNTING_TRUSTED_PROXIES is invalid ({e})")
        if acc.opens_everything(g.networks):
            g.problems.append("the accounting allowlist admits every address (a /0 entry)")
        return g

    @property
    def enabled(self) -> bool:
        return bool(self.digests)

    @property
    def public_enabled(self) -> bool:
        return self.enabled and bool(self.networks or self.allowlist_invalid)

    def count(self, route: str, outcome: str) -> None:
        with self._lock:
            self.requests[(route, outcome)] = self.requests.get((route, outcome), 0) + 1

    def match(self, presented: str) -> Optional[str]:
        """The fingerprint of the matching secret, or None. Every configured value
        is compared, without stopping early, so timing says nothing about which."""
        digest = hashlib.sha256(presented.encode()).digest()
        ok = False
        for d in self.digests:
            ok = hmac.compare_digest(digest, d) | ok
        return fingerprint(presented) if ok else None

    def allow_rate(self, fp: str) -> bool:
        if self.rate_per_minute <= 0:
            return True
        now = time.monotonic()
        with self._lock:
            b = self._buckets.get(fp)
            if b is None or now - b[0] >= 60:
                self._buckets[fp] = [now, 1]
                return True
            b[1] += 1
            return b[1] <= self.rate_per_minute

    def collect(self, m) -> None:
        """Metrics collector for the monitoring listener."""
        m.family("amc_accounting_requests_total", "Accounting API calls by route and outcome",
                 "counter")
        with self._lock:
            items = list(self.requests.items())
        for (route, outcome), n in items:
            m.sample("amc_accounting_requests_total", n, {"route": route, "outcome": outcome})


def client_address(request: Request, gate: AccountingGate) -> Optional[str]:
    """The caller's address on the PUBLIC listener, or None to refuse.

    X-Forwarded-For is believed only from a trusted proxy, and only its LAST
    entry (the one the proxy itself wrote). A request from the proxy WITHOUT it
    is refused: that is a misconfigured nginx, and treating it as the proxy's
    own (local) address would make the whole internet look local."""
    peer = request.client.host if request.client else ""
    if peer and acc.address_in(peer, gate.proxies):
        xff = request.headers.get("x-forwarded-for", "")
        last = xff.split(",")[-1].strip() if xff else ""
        return last or None
    return peer or None


def _refuse(gate: AccountingGate, route: str, status: int, error: str) -> JSONResponse:
    gate.count(route, error)
    return JSONResponse({"error": error}, status_code=status)


def build_accounting_router(config: Config, service: UsageService, gate: AccountingGate,
                            *, listener: str) -> APIRouter:
    """The /v1/accounting routes for one listener ("local" or "public")."""
    assert listener in ("local", "public")
    r = APIRouter(prefix="/v1/accounting")

    class Refused(Exception):
        def __init__(self, status: int, error: str):
            self.status, self.error = status, error

    def gatekeeper(request: Request, authorization: Optional[str] = Header(None)) -> dict:
        who = "local" if listener == "local" else (client_address(request, gate) or "")
        if listener == "public":
            # WHERE FIRST: a caller outside the allowlist learns nothing about
            # the token, so the API cannot be used to test guesses from anywhere.
            if gate.allowlist_invalid or not who or not acc.address_in(who, gate.networks):
                log.info("accounting refused: %s not on the allowlist",
                         who or "<no forwarded address>")
                raise Refused(403, "forbidden")
        if gate.tokens_invalid:
            raise Refused(401, "unauthorized")
        if not authorization or not authorization.lower().startswith("bearer "):
            raise Refused(401, "unauthorized")
        fp = gate.match(authorization.split(None, 1)[1].strip())
        if fp is None:
            raise Refused(401, "unauthorized")
        if not gate.allow_rate(fp):
            raise Refused(429, "rate_limited")
        return {"fingerprint": fp, "client": who}

    def run(route: str, request: Request, authorization: Optional[str], fn,
            tenant: str = "") -> JSONResponse:
        started = time.monotonic()
        try:
            ctx = gatekeeper(request, authorization)
        except Refused as e:
            return _refuse(gate, route, e.status, e.error)
        q = request.query_params
        try:
            body = fn(q)
            status, outcome = 200, "ok"
        except acc.WindowError as e:
            body, status, outcome = {"error": e.code, "message": e.message}, 400, e.code
        except UnknownTenant:
            body, status, outcome = {"error": "unknown_tenant"}, 404, "unknown_tenant"
        except OutsideLedger as e:
            body = {"error": "window_outside_retained_ledger",
                    "earliest_from": acc.iso(e.earliest)}
            status, outcome = 422, "outside_ledger"
        except UsageUnavailable as e:
            log.error("accounting %s: %s", route, e)
            body, status, outcome = {"error": "unavailable"}, 503, "unavailable"
        gate.count(route, outcome)
        log.info("accounting %s key=%s client=%s tenant=%s from=%s to=%s -> %d in %.0f ms",
                 route, ctx["fingerprint"], ctx["client"], tenant or "-",
                 q.get("from", "-"), q.get("to", "-"), status,
                 (time.monotonic() - started) * 1000)
        return JSONResponse(body, status_code=status)

    def window(q, *, optional: bool = False):
        if optional and not q.get("from") and not q.get("to"):
            return None
        return acc.parse_window(q.get("from"), q.get("to"), q.get("tz"),
                                max_days=config.accounting_max_window_days)

    def series(q) -> bool:
        return (q.get("series") or "").lower() in ("1", "true", "yes")

    @r.get("/tenants")
    def tenants(request: Request, authorization: Optional[str] = Header(None)):
        return run("tenants", request, authorization,
                   lambda q: {"method_version": acc.METHOD_VERSION,
                              "tenants": service.tenants()})

    @r.get("/tenants/{tenant}/users")
    def users(tenant: str, request: Request, authorization: Optional[str] = Header(None)):
        return run("users", request, authorization,
                   lambda q: service.users(tenant, window(q), series=series(q)), tenant)

    @r.get("/tenants/{tenant}/storage")
    def storage(tenant: str, request: Request, authorization: Optional[str] = Header(None)):
        return run("storage", request, authorization,
                   lambda q: service.storage(tenant, window(q, optional=True),
                                             series=series(q)), tenant)

    @r.get("/tenants/{tenant}/ai")
    def ai(tenant: str, request: Request, authorization: Optional[str] = Header(None)):
        return run("ai", request, authorization,
                   lambda q: service.ai_usage(tenant, window(q), series=series(q)), tenant)

    @r.get("/tenants/{tenant}/usage")
    def usage(tenant: str, request: Request, authorization: Optional[str] = Header(None)):
        return run("usage", request, authorization,
                   lambda q: service.usage(tenant, window(q), series=series(q)), tenant)

    @r.get("/usage")
    def all_usage(request: Request, authorization: Optional[str] = Header(None)):
        return run("all_usage", request, authorization,
                   lambda q: service.all_usage(window(q), series=series(q)))

    return r
