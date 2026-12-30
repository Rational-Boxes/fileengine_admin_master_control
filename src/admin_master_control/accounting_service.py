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

"""The usage figures, assembled — ONE implementation behind two doors.

The billing API (accounting_api.py, bearer secret) and the dashboard
(usage_api.py, administrator session) both call this. Neither computes
anything itself, which is what makes "the dashboard shows what billing
received" true by construction rather than by care (plan §6.1).
"""
from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field
from typing import Callable, Optional

from . import accounting as acc
from .accounting import UTC, Window
from .tenants import registry_lookup_id
from .accounting_store import (
    AiReader,
    CoreReader,
    SnapshotStore,
    StorageScheduler,
    TenantDirectory,
    TenantRow,
    UsageUnavailable,
)


class UnknownTenant(LookupError):
    pass


class OutsideLedger(ValueError):
    """The window starts before the oldest event still in the ledger (422)."""

    def __init__(self, earliest: _dt.datetime):
        super().__init__("window_outside_retained_ledger")
        self.earliest = earliest


@dataclass
class UsageService:
    core: CoreReader
    snapshots: SnapshotStore
    ai: AiReader
    directory: TenantDirectory
    scheduler: Optional[StorageScheduler] = None
    user_doors: frozenset = acc.USER_DOORS
    settle_minutes: int = 15
    interval_s: int = 3600
    now: Callable[[], _dt.datetime] = field(default=lambda: _dt.datetime.now(UTC))

    # ── tenants ────────────────────────────────────────────────────────────

    def tenants(self) -> list[dict]:
        return [{"tenant": t.tenant_id, "state": t.state,
                 "state_since": acc.iso(t.state_since) if t.state_since else None}
                for t in self.core.tenants()]

    def tenant(self, tenant_id: str) -> TenantRow:
        # The id arrives on a request path: only a tenant name (or a legacy
        # registry id) is looked up; anything else is unknown without a query.
        tenant_id = registry_lookup_id(tenant_id)
        if not tenant_id:
            raise UnknownTenant(tenant_id)
        for t in self.core.tenants():
            if t.tenant_id == tenant_id:
                return t
        raise UnknownTenant(tenant_id)

    def _envelope(self, w: Optional[Window]) -> dict:
        out = {"method_version": acc.METHOD_VERSION,
               "computed_at": acc.iso(self.now())}
        if w is not None:
            out["window"] = w.as_json()
            out["final"] = acc.is_final(w, self.now(), self.settle_minutes)
        return out

    # ── users ──────────────────────────────────────────────────────────────

    def _users(self, t: TenantRow, w: Window, *, series: bool) -> dict:
        floor = self.core.ledger_floor(t)
        if floor is not None and w.start < floor:
            raise OutsideLedger(floor)
        pairs = self.core.activity_pairs(t, w, sorted(self.user_doors))
        res = acc.resolve_actors((a for _d, a in pairs), self.directory.canonical,
                                 self.directory.is_service)
        out = acc.active_users(pairs, w, res)
        try:
            out["members_now"] = self.directory.member_count(t.tenant_id)
        except UsageUnavailable:
            out["members_now"] = None
        if not series:
            out.pop("series", None)
        return out

    def users(self, tenant_id: str, w: Window, *, series: bool = False) -> dict:
        t = self.tenant(tenant_id)
        return {"tenant": t.tenant_id, **self._envelope(w),
                "users": self._users(t, w, series=series)}

    # ── storage ────────────────────────────────────────────────────────────

    def _storage(self, t: TenantRow, w: Optional[Window], *, series: bool) -> dict:
        if w is None:
            return acc.storage_live(self.core.measure_storage(t))
        inside, before = self.snapshots.window(t.tenant_id, w)
        out = acc.storage_window(inside, before, w, interval_s=self.interval_s)
        if series:
            out["series"] = acc.daily_storage_peaks(inside, w)
        return out

    def storage(self, tenant_id: str, w: Optional[Window], *, series: bool = False) -> dict:
        t = self.tenant(tenant_id)
        return {"tenant": t.tenant_id, **self._envelope(w),
                "storage": self._storage(t, w, series=series)}

    def storage_hourly(self, tenant_id: str, w: Window) -> list[dict]:
        t = self.tenant(tenant_id)
        inside, before = self.snapshots.window(t.tenant_id, w)
        rows = ([before] if before is not None else []) + inside
        return [{"at": acc.iso(l.taken_at), "active": l.active_bytes,
                 "deleted": l.deleted_bytes, "renditions": l.rendition_bytes,
                 "total": l.total_bytes} for l in rows]

    # ── AI ─────────────────────────────────────────────────────────────────

    def _ai(self, scope: str, tenant: Optional[str], w: Window, *, series: bool) -> dict:
        rows, problems = self.ai.rows(scope, tenant, w)
        out = acc.ai_usage(rows)
        recorders = self.ai.recorders()
        out["coverage"] = {
            "recorders": sorted(s for s, ok in recorders.items() if ok and s not in problems),
            "missing": dict(sorted(problems.items())),
        }
        if scope == "tenant" and tenant is not None:
            first = self.ai.first_record(tenant)
            out["coverage"]["first_record"] = acc.iso(first) if first else None
        if series:
            out["series"] = acc.ai_daily(self.ai.daily(scope, tenant, w))
        return out

    def ai_usage(self, tenant_id: str, w: Window, *, series: bool = False) -> dict:
        t = self.tenant(tenant_id)
        return {"tenant": t.tenant_id, **self._envelope(w),
                "ai": self._ai("tenant", t.tenant_id, w, series=series)}

    # ── together ───────────────────────────────────────────────────────────

    def _usage(self, t: TenantRow, w: Window, *, series: bool) -> dict:
        out: dict = {"tenant": t.tenant_id, "state": t.state}
        try:
            out["users"] = self._users(t, w, series=series)
        except OutsideLedger as e:
            # In a combined answer one measure being out of reach must not hide
            # the others — but it must not read as zero either.
            out["users"] = {"error": "window_outside_retained_ledger",
                            "earliest_from": acc.iso(e.earliest)}
        out["storage"] = self._storage(t, w, series=series)
        out["ai"] = self._ai("tenant", t.tenant_id, w, series=series)
        return out

    def usage(self, tenant_id: str, w: Window, *, series: bool = False) -> dict:
        t = self.tenant(tenant_id)
        body = self._usage(t, w, series=series)
        return {**body, **self._envelope(w)}

    def all_usage(self, w: Window, *, series: bool = False) -> dict:
        """Every tenant, one after another (one scan at a time on the core), plus
        the AI spending no tenant is billed for."""
        tenants = [self._usage(t, w, series=series) for t in self.core.tenants()]
        return {**self._envelope(w), "tenants": tenants,
                "not_tenants": {
                    "platform": self._ai("platform", None, w, series=series),
                    "unattributed": self._ai("unattributed", None, w, series=series),
                }}

    # ── measurement health (dashboard) ─────────────────────────────────────

    def health(self, w: Window) -> dict:
        problems: list[dict] = []
        latest = {}
        try:
            latest = self.snapshots.latest()
        except UsageUnavailable as e:
            problems.append({"kind": "measurements_unreadable", "detail": str(e)})
        expected = acc.expected_measurements(w, self.interval_s)
        stale_after = _dt.timedelta(seconds=2 * self.interval_s + 300)
        now = self.now()
        tenants = []
        for t in self.core.tenants():
            inside, _before = self.snapshots.window(t.tenant_id, w)
            newest = latest.get(t.tenant_id)
            floor = self.core.ledger_floor(t)
            row = {"tenant": t.tenant_id, "measurements": len(inside),
                   "expected": expected,
                   "newest_measurement": acc.iso(newest) if newest else None,
                   "ledger_floor": acc.iso(floor) if floor else None}
            if len(inside) < expected:
                problems.append({"kind": "missing_measurements", "tenant": t.tenant_id,
                                 "present": len(inside), "expected": expected})
            if t.state == "live" and (newest is None or now - newest > stale_after):
                problems.append({"kind": "stale_measurement", "tenant": t.tenant_id,
                                 "newest": row["newest_measurement"]})
            tenants.append(row)
        un = self._ai("unattributed", None, w, series=False)
        un_calls = sum(m["calls"] + m["cancelled"]["calls"] for m in un["by_model"])
        if un_calls:
            features: dict[str, int] = {}
            for m in un["by_model"]:
                for f, v in m["by_feature"].items():
                    features[f] = features.get(f, 0) + v["calls"] + v["cancelled_calls"]
            problems.append({"kind": "unattributed_ai_calls", "calls": un_calls,
                             "by_feature": features})
        for service, why in un["coverage"]["missing"].items():
            problems.append({"kind": "recorder_missing", "service": service, "detail": why})
        if self.scheduler is not None and self.scheduler.failures:
            problems.append({"kind": "measurement_failures",
                             "count": self.scheduler.failures})
        return {**self._envelope(w), "ok": not problems, "problems": problems,
                "tenants": tenants}
