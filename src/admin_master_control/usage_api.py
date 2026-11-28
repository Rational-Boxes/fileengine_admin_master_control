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

"""/v1/usage/* — the usage dashboard's routes (plan §6).

An ADMINISTRATOR SESSION with `system_observer`, never the accounting secret.
The figures come from the same UsageService the billing API uses, so the
dashboard shows exactly what billing received.

Always mounted: the dashboard works on a deployment with no billing system
(D14). It writes nothing.
"""
from __future__ import annotations

import csv
import io
import threading
import time
from collections import OrderedDict
from typing import Callable, Optional

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from . import accounting as acc
from .accounting_service import OutsideLedger, UnknownTenant, UsageService
from .accounting_store import UsageUnavailable
from .auth import Principal, make_require
from .config import Config
from .roles import SYSTEM_OBSERVER

#: The detailed (hourly) storage chart is for short windows only.
HOURLY_MAX_DAYS = 14
#: A window that is not final yet is cached this long.
NOT_FINAL_TTL_S = 60.0


class ResultCache:
    """Aggregate results by request. A FINAL window never changes, so it is kept
    until evicted; a settling one for a minute. Bounded, least recently used out."""

    def __init__(self, size: int = 256, clock: Callable[[], float] = time.monotonic):
        self.size, self.clock = size, clock
        self._d: OrderedDict = OrderedDict()
        self._lock = threading.Lock()
        self.hits = 0

    def get(self, key):
        with self._lock:
            v = self._d.get(key)
            if v is None:
                return None
            expires, body = v
            if expires is not None and self.clock() >= expires:
                del self._d[key]
                return None
            self._d.move_to_end(key)
            self.hits += 1
            return body

    def put(self, key, body, *, final: bool) -> None:
        with self._lock:
            self._d[key] = (None if final else self.clock() + NOT_FINAL_TTL_S, body)
            self._d.move_to_end(key)
            while len(self._d) > self.size:
                self._d.popitem(last=False)


def _csv(rows: list[list], filename: str) -> Response:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    for r in rows:
        w.writerow(["" if v is None else v for v in r])
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def _filename(prefix: str, w: acc.Window) -> str:
    f = w.start.astimezone(w.tz).date().isoformat()
    t = w.end.astimezone(w.tz).date().isoformat()
    tz = w.tz_name.replace("/", "-")
    return f"{prefix}_{f}_{t}_{tz}_m{acc.METHOD_VERSION}.csv"


def _external_tokens(ai: dict) -> tuple[int, int, int]:
    i = o = c = 0
    for m in ai.get("by_model", []):
        if m.get("hosting") == "external":
            i += m["input_tokens"]
            o += m["output_tokens"]
        c += m["cancelled"]["calls"]
    return i, o, c


TENANT_CSV_HEADER = [
    "tenant", "state", "peak_daily_active", "peak_day", "distinct_active", "members_now",
    "active_bytes_at_end", "deleted_bytes_at_end", "rendition_bytes_at_end",
    "active_bytes_peak", "active_bytes_average",
    "ai_external_input_tokens", "ai_external_output_tokens", "ai_cancelled_calls",
    "storage_measurements_present", "storage_measurements_expected", "users_error",
]


def tenant_csv_row(t: dict) -> list:
    u, s = t.get("users", {}), t.get("storage", {})
    peak = u.get("peak_daily_active") or {}
    i, o, c = _external_tokens(t.get("ai", {}))
    cov = s.get("coverage", {})
    return [t["tenant"], t.get("state"), peak.get("value"), peak.get("day"),
            u.get("distinct_active"), u.get("members_now"),
            s.get("active", {}).get("at_end"), s.get("deleted", {}).get("at_end"),
            s.get("renditions", {}).get("at_end"),
            (s.get("active", {}).get("peak") or {}).get("value"),
            s.get("active", {}).get("average"), i, o, c,
            cov.get("present"), cov.get("expected_measurements"), u.get("error")]


def build_usage_router(config: Config, service: UsageService,
                       cache: Optional[ResultCache] = None) -> APIRouter:
    r = APIRouter(prefix="/v1/usage")
    require = make_require(config)
    cache = cache if cache is not None else ResultCache()

    def window(q):
        return acc.parse_window(q.get("from"), q.get("to"), q.get("tz"),
                                max_days=config.accounting_max_window_days)

    def answer(request: Request, key: tuple, fn) -> JSONResponse:
        q = request.query_params
        try:
            w = window(q)
            full = key + (acc.METHOD_VERSION, w.start, w.end, w.tz_name)
            refresh = (q.get("refresh") or "").lower() in ("1", "true", "yes")
            body = None if refresh else cache.get(full)
            if body is None:
                body = fn(w)
                cache.put(full, body, final=bool(body.get("final")))
            return JSONResponse(body)
        except acc.WindowError as e:
            return JSONResponse({"error": e.code, "message": e.message}, status_code=400)
        except UnknownTenant:
            return JSONResponse({"error": "unknown_tenant"}, status_code=404)
        except OutsideLedger as e:
            return JSONResponse({"error": "window_outside_retained_ledger",
                                 "earliest_from": acc.iso(e.earliest)}, status_code=422)
        except UsageUnavailable as e:
            return JSONResponse({"error": "unavailable", "detail": str(e)}, status_code=503)

    @r.get("")
    def overview(request: Request, _p: Principal = Depends(require(SYSTEM_OBSERVER))):
        return answer(request, ("all",), lambda w: service.all_usage(w, series=False))

    @r.get("/health")
    def health(request: Request, _p: Principal = Depends(require(SYSTEM_OBSERVER))):
        return answer(request, ("health",), service.health)

    @r.get("/tenants/{tenant}")
    def tenant(tenant: str, request: Request,
               _p: Principal = Depends(require(SYSTEM_OBSERVER))):
        return answer(request, ("tenant", tenant),
                      lambda w: service.usage(tenant, w, series=True))

    @r.get("/tenants/{tenant}/storage/hourly")
    def hourly(tenant: str, request: Request,
               _p: Principal = Depends(require(SYSTEM_OBSERVER))):
        def fn(w):
            if (w.end - w.start).total_seconds() > HOURLY_MAX_DAYS * 86400:
                raise acc.WindowError("window_too_long",
                                      f"hourly detail is for windows up to {HOURLY_MAX_DAYS} days")
            return {"tenant": tenant, "window": w.as_json(),
                    "final": acc.is_final(w, service.now(), service.settle_minutes),
                    "method_version": acc.METHOD_VERSION,
                    "measurements": service.storage_hourly(tenant, w)}
        return answer(request, ("hourly", tenant), fn)

    @r.get("/export.csv")
    def export_all(request: Request, _p: Principal = Depends(require(SYSTEM_OBSERVER))):
        try:
            w = window(request.query_params)
            body = service.all_usage(w, series=False)
        except acc.WindowError as e:
            return JSONResponse({"error": e.code, "message": e.message}, status_code=400)
        except UsageUnavailable as e:
            return JSONResponse({"error": "unavailable", "detail": str(e)}, status_code=503)
        rows = [TENANT_CSV_HEADER] + [tenant_csv_row(t) for t in body["tenants"]]
        return _csv(rows, _filename("usage", w))

    @r.get("/tenants/{tenant}/export.csv")
    def export_tenant(tenant: str, request: Request,
                      _p: Principal = Depends(require(SYSTEM_OBSERVER))):
        try:
            w = window(request.query_params)
            body = service.usage(tenant, w, series=True)
        except acc.WindowError as e:
            return JSONResponse({"error": e.code, "message": e.message}, status_code=400)
        except UnknownTenant:
            return JSONResponse({"error": "unknown_tenant"}, status_code=404)
        except UsageUnavailable as e:
            return JSONResponse({"error": "unavailable", "detail": str(e)}, status_code=503)
        rows: list[list] = [["day", "measure", "model", "value"]]
        for d in body["users"].get("series", []):
            rows.append([d["day"], "active_users", "", d["active"]])
        for d in body["storage"].get("series", []):
            for cls in ("active", "deleted", "renditions"):
                rows.append([d["day"], f"{cls}_bytes_peak", "", d[cls]])
        for d in body["ai"].get("series", []):
            model = f'{d["provider"]}/{d["model"]}'
            for f in ("input_tokens", "cached_input_tokens", "output_tokens", "cancelled_calls"):
                rows.append([d["day"], f"ai_{f}", model, d[f]])
        return _csv(rows, _filename(f"usage_{tenant}", w))

    return r
