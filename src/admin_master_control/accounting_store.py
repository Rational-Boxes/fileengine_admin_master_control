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

"""Usage accounting: every read and write, and nothing that decides a number.

* ``CoreUsageReader``  — the core's database, READ-ONLY: tenants, the event
  ledger (who was active), and the storage measurement query (D3).
* ``SnapshotStore``    — this console's own database: the hourly storage
  measurements, insert-only.
* ``AiUsageReader``    — csai's and discussion's ``public.llm_usage``, read-only.
* ``TenantDirectory``  — LDAP: member counts and which accounts are services.
* ``StorageScheduler`` — the hourly measurement thread.

Each has an in-memory twin for tests. The arithmetic is in accounting.py.
"""
from __future__ import annotations

import datetime as _dt
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional, Protocol, Sequence

from .accounting import (
    ACTIVITY_CATEGORIES,
    AUTH_ACTIONS,
    CAT_AUTH,
    METHOD_VERSION,
    OUTCOME_OK,
    UTC,
    StorageLevel,
    Window,
    level_from_rows,
)
from .config import Config

log = logging.getLogger("admin_master_control.accounting")


class UsageUnavailable(RuntimeError):
    """A source of usage could not be read. Surfaces as 503, never as zero."""


def _dsn(host: str, port: int, db: str, user: str, password: str) -> str:
    parts = [f"host={host}", f"port={port}", f"dbname={db}"]
    if user:
        parts.append(f"user={user}")
    if password:
        parts.append(f"password={password}")
    return " ".join(parts)


def _connect_ro(dsn: str, what: str):
    """A connection whose transactions are READ ONLY, so a stray write fails at
    the database rather than depending on this code never issuing one."""
    import psycopg

    try:
        conn = psycopg.connect(dsn, autocommit=False, connect_timeout=10)
        conn.read_only = True
        return conn
    except Exception as e:  # noqa: BLE001
        raise UsageUnavailable(f"{what} could not be reached: {e}") from e


# ── the core ───────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class TenantRow:
    tenant_id: str
    schema_name: str
    state: str
    state_since: Optional[_dt.datetime]
    created_at: Optional[_dt.datetime]


#: One version row of a non-folder, non-erased file, classified (§5.2).
#: A rendition is a child of a FILE; a rendition of a deleted file is still a
#: rendition (and is reported again as of_deleted). `dead` is every soft-deleted
#: node and everything beneath it; UNION (not UNION ALL) also stops the walk at
#: the root, which is its own parent.
STORAGE_SQL = """
WITH RECURSIVE dead AS (
  SELECT uid FROM {s}.files WHERE deleted
  UNION
  SELECT f.uid FROM {s}.files f JOIN dead d ON f.parent_uid = d.uid
)
, classified AS (
  SELECT f.uid, v.size,
         (p.uid IS NOT NULL AND NOT p.is_container) AS is_rendition,
         (d.uid IS NOT NULL)                        AS in_bin
    FROM {s}.files f
    LEFT JOIN {s}.files p ON p.uid = f.parent_uid
    LEFT JOIN dead d      ON d.uid = f.uid
    JOIN {s}.versions v   ON v.file_uid = f.uid
   WHERE NOT f.is_container AND NOT COALESCE(f.erased, FALSE)
)
SELECT CASE WHEN is_rendition THEN 'renditions'
            WHEN in_bin       THEN 'deleted'
            ELSE                   'active' END AS class,
       (is_rendition AND in_bin)                AS rendition_of_deleted,
       COALESCE(SUM(size), 0)                   AS bytes,
       COUNT(DISTINCT uid)                      AS files,
       COUNT(*)                                 AS versions
  FROM classified
 GROUP BY 1, 2
"""


ACTIVITY_SQL = """
SELECT (ts AT TIME ZONE %(tz)s)::date AS day, actor
  FROM {s}.audit_log
 WHERE ts >= %(start)s AND ts < %(end)s
   AND outcome = %(ok)s
   AND source_iface = ANY(%(doors)s)
   AND (category = ANY(%(cats)s) OR (category = %(auth)s AND action = ANY(%(auth_actions)s)))
 GROUP BY 1, 2
"""


class CoreReader(Protocol):
    def tenants(self) -> list[TenantRow]: ...
    def activity_pairs(self, t: TenantRow, w: Window,
                       doors: Sequence[str]) -> list[tuple[_dt.date, str]]: ...
    def ledger_floor(self, t: TenantRow) -> Optional[_dt.datetime]: ...
    def measure_storage(self, t: TenantRow) -> StorageLevel: ...


@dataclass
class PostgresCoreReader:
    dsn: str

    def tenants(self) -> list[TenantRow]:
        with _connect_ro(self.dsn, "the core database") as conn, conn.cursor() as cur:
            cur.execute("SELECT tenant_id, schema_name, COALESCE(state, 'live'), state_since, "
                        "created_at FROM public.tenants ORDER BY tenant_id")
            rows = cur.fetchall()
        return [TenantRow(r[0], r[1], r[2], r[3], _aware(r[4])) for r in rows]

    def activity_pairs(self, t: TenantRow, w: Window,
                       doors: Sequence[str]) -> list[tuple[_dt.date, str]]:
        from psycopg import sql

        q = sql.SQL(ACTIVITY_SQL).format(s=sql.Identifier(t.schema_name))
        params = {"tz": w.tz_name, "start": w.start, "end": w.end, "ok": OUTCOME_OK,
                  "doors": list(doors), "cats": sorted(ACTIVITY_CATEGORIES),
                  "auth": CAT_AUTH, "auth_actions": sorted(AUTH_ACTIONS)}
        try:
            with _connect_ro(self.dsn, "the core database") as conn, conn.cursor() as cur:
                cur.execute(q, params)
                return [(r[0], r[1]) for r in cur.fetchall()]
        except UsageUnavailable:
            raise
        except Exception as e:  # noqa: BLE001
            raise UsageUnavailable(f"the ledger of {t.tenant_id} could not be read: {e}") from e

    def ledger_floor(self, t: TenantRow) -> Optional[_dt.datetime]:
        """The first instant still in Postgres, if retention has archived any.

        Read from audit_service's archive catalog: `cutoff` is the date before
        which a segment's rows were moved to the bucket. No catalog, or no
        segment for this tenant, means nothing was ever archived — NOT that the
        ledger starts at its oldest row, which for a young tenant is just its
        first event."""
        scope_table = f'"{t.schema_name}".audit_log'
        try:
            with _connect_ro(self.dsn, "the core database") as conn, conn.cursor() as cur:
                cur.execute("SELECT to_regclass('public.audit_archive_segments')")
                if cur.fetchone()[0] is None:
                    return None
                cur.execute("SELECT max(cutoff) FROM public.audit_archive_segments "
                            "WHERE scope_table = %s", (scope_table,))
                cutoff = cur.fetchone()[0]
        except UsageUnavailable:
            raise
        except Exception as e:  # noqa: BLE001
            raise UsageUnavailable(f"the archive catalog could not be read: {e}") from e
        if cutoff is None:
            return None
        return _dt.datetime(cutoff.year, cutoff.month, cutoff.day, tzinfo=UTC)

    def measure_storage(self, t: TenantRow) -> StorageLevel:
        from psycopg import sql

        q = sql.SQL(STORAGE_SQL).format(s=sql.Identifier(t.schema_name))
        try:
            with _connect_ro(self.dsn, "the core database") as conn, conn.cursor() as cur:
                cur.execute(q)
                cols = [d.name for d in cur.description]
                rows = [dict(zip(cols, r)) for r in cur.fetchall()]
        except UsageUnavailable:
            raise
        except Exception as e:  # noqa: BLE001
            raise UsageUnavailable(f"storage of {t.tenant_id} could not be measured: {e}") from e
        return level_from_rows(rows, _dt.datetime.now(UTC))


def _aware(t):
    if t is None:
        return None
    return t if t.tzinfo is not None else t.replace(tzinfo=UTC)


@dataclass
class StaticCoreReader:
    """In memory, for tests and an unconfigured dev run."""

    tenant_rows: list[TenantRow] = field(default_factory=list)
    #: tenant -> [(ts, actor, source_iface, category, action, outcome)]
    events: dict[str, list[tuple]] = field(default_factory=dict)
    levels: dict[str, StorageLevel] = field(default_factory=dict)
    floors: dict[str, _dt.datetime] = field(default_factory=dict)
    unavailable: bool = False

    def _check(self):
        if self.unavailable:
            raise UsageUnavailable("the core database could not be reached")

    def tenants(self) -> list[TenantRow]:
        self._check()
        return list(self.tenant_rows)

    def activity_pairs(self, t, w, doors):
        self._check()
        out = set()
        for ts, actor, iface, cat, action, outcome in self.events.get(t.tenant_id, []):
            if not (w.start <= ts < w.end) or outcome != OUTCOME_OK or iface not in doors:
                continue
            if cat in ACTIVITY_CATEGORIES or (cat == CAT_AUTH and action in AUTH_ACTIONS):
                out.add((ts.astimezone(w.tz).date(), actor))
        return sorted(out)

    def ledger_floor(self, t):
        self._check()
        return self.floors.get(t.tenant_id)

    def measure_storage(self, t):
        self._check()
        lvl = self.levels.get(t.tenant_id)
        if lvl is None:
            return StorageLevel(taken_at=_dt.datetime.now(UTC))
        return lvl


# ── the console's own measurements ─────────────────────────────────────────

SNAPSHOT_COLUMNS = ("active_bytes", "active_files", "active_versions",
                    "deleted_bytes", "deleted_files", "deleted_versions",
                    "rendition_bytes", "rendition_files", "rendition_versions",
                    "rendition_of_deleted_bytes")

SNAPSHOT_DDL = """
CREATE TABLE IF NOT EXISTS usage_storage_snapshot (
  tenant_id                  TEXT        NOT NULL,
  taken_at                   TIMESTAMPTZ NOT NULL,
  active_bytes               BIGINT      NOT NULL,
  active_files               BIGINT      NOT NULL,
  active_versions            BIGINT      NOT NULL,
  deleted_bytes              BIGINT      NOT NULL,
  deleted_files              BIGINT      NOT NULL,
  deleted_versions           BIGINT      NOT NULL,
  rendition_bytes            BIGINT      NOT NULL,
  rendition_files            BIGINT      NOT NULL,
  rendition_versions         BIGINT      NOT NULL,
  rendition_of_deleted_bytes BIGINT      NOT NULL,
  method_version             TEXT        NOT NULL,
  PRIMARY KEY (tenant_id, taken_at)
)
"""

#: Two console replicas must not both measure, and two starting together must
#: not race the DDL (tenant-provisioning-ddl-race: idempotent DDL is not
#: concurrency-safe DDL). One advisory lock key for both.
ADVISORY_KEY = 0x55534147  # "USAG"


class SnapshotStore(Protocol):
    def ensure_schema(self) -> None: ...
    def insert(self, tenant_id: str, level: StorageLevel) -> None: ...
    def window(self, tenant_id: str, w: Window) -> tuple[list[StorageLevel],
                                                        Optional[StorageLevel]]: ...
    def latest(self) -> dict[str, _dt.datetime]: ...
    def purge_older_than(self, cutoff: _dt.datetime) -> int: ...
    def try_lock(self) -> Optional[Callable[[], None]]: ...


def _level(row) -> StorageLevel:
    return StorageLevel(taken_at=_aware(row[0]), **dict(zip(SNAPSHOT_COLUMNS, row[1:])))


@dataclass
class PostgresSnapshotStore:
    dsn: str

    def _connect(self):
        import psycopg

        try:
            return psycopg.connect(self.dsn, autocommit=False, connect_timeout=10)
        except Exception as e:  # noqa: BLE001
            raise UsageUnavailable(f"the console database could not be reached: {e}") from e

    def ensure_schema(self) -> None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s)", (ADVISORY_KEY,))
            cur.execute(SNAPSHOT_DDL)
            conn.commit()

    def insert(self, tenant_id: str, level: StorageLevel) -> None:
        cols = ", ".join(SNAPSHOT_COLUMNS)
        marks = ", ".join(["%s"] * len(SNAPSHOT_COLUMNS))
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                f"INSERT INTO usage_storage_snapshot (tenant_id, taken_at, {cols}, method_version) "
                f"VALUES (%s, %s, {marks}, %s) ON CONFLICT (tenant_id, taken_at) DO NOTHING",
                (tenant_id, level.taken_at, *[getattr(level, c) for c in SNAPSHOT_COLUMNS],
                 METHOD_VERSION))
            conn.commit()

    def window(self, tenant_id: str, w: Window):
        cols = ", ".join(SNAPSHOT_COLUMNS)
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(f"SELECT taken_at, {cols} FROM usage_storage_snapshot "
                        "WHERE tenant_id = %s AND taken_at >= %s AND taken_at < %s "
                        "ORDER BY taken_at", (tenant_id, w.start, w.end))
            inside = [_level(r) for r in cur.fetchall()]
            cur.execute(f"SELECT taken_at, {cols} FROM usage_storage_snapshot "
                        "WHERE tenant_id = %s AND taken_at < %s "
                        "ORDER BY taken_at DESC LIMIT 1", (tenant_id, w.start))
            r = cur.fetchone()
        return inside, (_level(r) if r else None)

    def latest(self) -> dict[str, _dt.datetime]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT tenant_id, max(taken_at) FROM usage_storage_snapshot "
                        "GROUP BY tenant_id")
            return {r[0]: _aware(r[1]) for r in cur.fetchall()}

    def purge_older_than(self, cutoff: _dt.datetime) -> int:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("DELETE FROM usage_storage_snapshot WHERE taken_at < %s", (cutoff,))
            n = cur.rowcount
            conn.commit()
            return n

    def try_lock(self):
        """A session-level advisory lock held for one measuring pass. None when
        another replica holds it."""
        conn = self._connect()
        conn.autocommit = True
        got = conn.execute("SELECT pg_try_advisory_lock(%s)", (ADVISORY_KEY,)).fetchone()[0]
        if not got:
            conn.close()
            return None

        def release():
            try:
                conn.execute("SELECT pg_advisory_unlock(%s)", (ADVISORY_KEY,))
            finally:
                conn.close()

        return release


@dataclass
class InMemorySnapshotStore:
    rows: dict[str, list[StorageLevel]] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    locked: bool = False

    def ensure_schema(self) -> None:
        pass

    def insert(self, tenant_id: str, level: StorageLevel) -> None:
        with self._lock:
            lst = self.rows.setdefault(tenant_id, [])
            if all(l.taken_at != level.taken_at for l in lst):
                lst.append(level)
                lst.sort(key=lambda l: l.taken_at)

    def window(self, tenant_id: str, w: Window):
        lst = self.rows.get(tenant_id, [])
        inside = [l for l in lst if w.start <= l.taken_at < w.end]
        before = [l for l in lst if l.taken_at < w.start]
        return inside, (before[-1] if before else None)

    def latest(self):
        return {t: lst[-1].taken_at for t, lst in self.rows.items() if lst}

    def purge_older_than(self, cutoff):
        n = 0
        for t in list(self.rows):
            keep = [l for l in self.rows[t] if l.taken_at >= cutoff]
            n += len(self.rows[t]) - len(keep)
            self.rows[t] = keep
        return n

    def try_lock(self):
        if self.locked:
            return None
        self.locked = True

        def release():
            self.locked = False

        return release


# ── AI usage recorders ─────────────────────────────────────────────────────

AI_SQL = """
SELECT provider, model, hosting, feature, (outcome = 'cancelled') AS cancelled,
       count(*)                                       AS calls,
       COALESCE(sum(input_tokens), 0)                 AS input_tokens,
       COALESCE(sum(cached_input_tokens), 0)          AS cached_input_tokens,
       COALESCE(sum(output_tokens), 0)                AS output_tokens,
       count(*) FILTER (WHERE NOT metered)            AS unmetered_calls,
       COALESCE(sum(input_chars)  FILTER (WHERE NOT metered), 0) AS unmetered_input_chars,
       COALESCE(sum(output_chars) FILTER (WHERE NOT metered), 0) AS unmetered_output_chars
  FROM public.llm_usage
 WHERE {where}
 GROUP BY 1, 2, 3, 4, 5
"""

AI_DAILY_SQL = """
SELECT (ts AT TIME ZONE %(tz)s)::date AS day, provider, model, (outcome = 'cancelled') AS cancelled,
       count(*) AS calls,
       COALESCE(sum(input_tokens), 0) AS input_tokens,
       COALESCE(sum(cached_input_tokens), 0) AS cached_input_tokens,
       COALESCE(sum(output_tokens), 0) AS output_tokens
  FROM public.llm_usage
 WHERE {where}
 GROUP BY 1, 2, 3, 4
"""

#: Which rows a scope selects. A TENANT is its own rows that the tenant caused
#: (D7: never platform re-indexes). PLATFORM is the platform's own spending on
#: behalf of any tenant. UNATTRIBUTED is a call nothing claimed (tenant '').
SCOPES = {
    "tenant": "tenant_id = %(tenant)s AND origin = 'tenant'",
    "platform": "origin = 'platform' AND tenant_id <> ''",
    "unattributed": "tenant_id = ''",
}


def _where(scope: str) -> str:
    return SCOPES[scope] + " AND ts >= %(start)s AND ts < %(end)s"


def _scope_of(r: dict, scope: str, tenant: Optional[str]) -> bool:
    if scope == "tenant":
        return r["tenant_id"] == tenant and r["origin"] == "tenant"
    if scope == "platform":
        return r["origin"] == "platform" and r["tenant_id"] != ""
    return r["tenant_id"] == ""


@dataclass
class Recorder:
    """One service's llm_usage table."""

    service: str
    dsn: str


class AiReader(Protocol):
    def recorders(self) -> dict[str, bool]: ...
    def rows(self, scope: str, tenant: Optional[str],
             w: Window) -> tuple[list[dict], dict[str, str]]: ...
    def daily(self, scope: str, tenant: Optional[str], w: Window) -> list[dict]: ...
    def first_record(self, tenant: str) -> Optional[_dt.datetime]: ...


@dataclass
class PostgresAiReader:
    #: service -> Recorder, or None when that service's database is not configured
    recorders_by_service: dict[str, Optional[Recorder]]

    def recorders(self) -> dict[str, bool]:
        return {s: r is not None for s, r in self.recorders_by_service.items()}

    def _each(self, query: str, params: dict) -> tuple[list[dict], dict[str, str]]:
        rows: list[dict] = []
        problems: dict[str, str] = {}
        for service, rec in self.recorders_by_service.items():
            if rec is None:
                problems[service] = "not configured"
                continue
            try:
                with _connect_ro(rec.dsn, f"the {service} database") as conn, conn.cursor() as cur:
                    cur.execute("SELECT to_regclass('public.llm_usage')")
                    if cur.fetchone()[0] is None:
                        problems[service] = "no llm_usage table (recording not deployed)"
                        continue
                    cur.execute(query, params)
                    cols = [d.name for d in cur.description]
                    rows += [dict(zip(cols, r)) for r in cur.fetchall()]
            except Exception as e:  # noqa: BLE001
                problems[service] = f"unreachable: {e}"
        return rows, problems

    def rows(self, scope, tenant, w):
        return self._each(AI_SQL.format(where=_where(scope)),
                          {"tenant": tenant, "start": w.start, "end": w.end})

    def daily(self, scope, tenant, w):
        rows, _ = self._each(AI_DAILY_SQL.format(where=_where(scope)),
                             {"tenant": tenant, "tz": w.tz_name,
                              "start": w.start, "end": w.end})
        for r in rows:
            r["day"] = r["day"].isoformat() if hasattr(r["day"], "isoformat") else r["day"]
        return rows

    def first_record(self, tenant):
        rows, _ = self._each("SELECT min(ts) AS first FROM public.llm_usage "
                             "WHERE tenant_id = %(tenant)s", {"tenant": tenant})
        firsts = [_aware(r["first"]) for r in rows if r.get("first") is not None]
        return min(firsts) if firsts else None



@dataclass
class StaticAiReader:
    """In memory: rows are dicts as llm_usage records (ts, service, tenant_id,
    feature, origin, provider, model, hosting, input_tokens, cached_input_tokens,
    output_tokens, metered, input_chars, output_chars, outcome)."""

    records: list[dict] = field(default_factory=list)
    configured: dict[str, bool] = field(default_factory=lambda: {"csai": True,
                                                                 "discussion": True})

    def recorders(self):
        return dict(self.configured)

    def _pick(self, scope, tenant, w):
        return [r for r in self.records
                if _scope_of(r, scope, tenant) and w.start <= r["ts"] < w.end
                and self.configured.get(r.get("service", "csai"), False)]

    def rows(self, scope, tenant, w):
        out: dict[tuple, dict] = {}
        for r in self._pick(scope, tenant, w):
            cancelled = r["outcome"] == "cancelled"
            k = (r["provider"], r["model"], r["hosting"], r["feature"], cancelled)
            a = out.setdefault(k, {"provider": k[0], "model": k[1], "hosting": k[2],
                                   "feature": k[3], "cancelled": cancelled, "calls": 0,
                                   "input_tokens": 0, "cached_input_tokens": 0,
                                   "output_tokens": 0, "unmetered_calls": 0,
                                   "unmetered_input_chars": 0, "unmetered_output_chars": 0})
            a["calls"] += 1
            for f in ("input_tokens", "cached_input_tokens", "output_tokens"):
                a[f] += int(r.get(f) or 0)
            if not r.get("metered", True):
                a["unmetered_calls"] += 1
                a["unmetered_input_chars"] += int(r.get("input_chars") or 0)
                a["unmetered_output_chars"] += int(r.get("output_chars") or 0)
        problems = {s: "not configured" for s, ok in self.configured.items() if not ok}
        return list(out.values()), problems

    def daily(self, scope, tenant, w):
        out: dict[tuple, dict] = {}
        for r in self._pick(scope, tenant, w):
            cancelled = r["outcome"] == "cancelled"
            day = r["ts"].astimezone(w.tz).date().isoformat()
            k = (day, r["provider"], r["model"], cancelled)
            a = out.setdefault(k, {"day": day, "provider": k[1], "model": k[2],
                                   "cancelled": cancelled, "calls": 0, "input_tokens": 0,
                                   "cached_input_tokens": 0, "output_tokens": 0})
            a["calls"] += 1
            for f in ("input_tokens", "cached_input_tokens", "output_tokens"):
                a[f] += int(r.get(f) or 0)
        return list(out.values())

    def first_record(self, tenant):
        ts = [r["ts"] for r in self.records if r["tenant_id"] == tenant]
        return min(ts) if ts else None



# ── the directory ──────────────────────────────────────────────────────────


class TenantDirectory(Protocol):
    def canonical(self, name: str) -> Optional[str]: ...
    def is_service(self, uid: str) -> bool: ...
    def member_count(self, tenant: str) -> Optional[int]: ...


@dataclass
class LdapTenantDirectory:
    """Reads, with the console's read-only bind. Canonical names reuse the
    deployment directory's resolver (uid OR mail, exactly one account)."""

    url: str
    base_dn: str
    bind_dn: str
    bind_password: str
    tenant_ou: str
    service_ou: str
    resolve: Callable[[str], Optional[str]]

    def _connect(self):
        import ldap3

        server = ldap3.Server(self.url, get_info=ldap3.NONE)
        return ldap3.Connection(server, user=self.bind_dn, password=self.bind_password,
                                auto_bind=True, raise_exceptions=False)

    def canonical(self, name: str) -> Optional[str]:
        try:
            return self.resolve(name)
        except Exception as e:  # noqa: BLE001 - DirectoryUnavailable and friends
            raise UsageUnavailable(f"the directory could not be read: {e}") from e

    def _service_uids(self) -> set[str]:
        import ldap3

        try:
            conn = self._connect()
        except Exception as e:  # noqa: BLE001
            raise UsageUnavailable(f"the directory could not be reached: {e}") from e
        try:
            conn.search(f"{self.service_ou},{self.base_dn}", "(uid=*)",
                        search_scope=ldap3.SUBTREE, attributes=["uid"])
            out = set()
            for e in conn.entries:
                v = e.uid.value
                for u in (v if isinstance(v, (list, tuple)) else [v]):
                    if u:
                        out.add(str(u))
            return out
        finally:
            conn.unbind()

    _services: Optional[set] = None
    _services_at: float = 0.0

    def is_service(self, uid: str) -> bool:
        now = time.monotonic()
        if self._services is None or now - self._services_at > 300:
            self._services = self._service_uids()
            self._services_at = now
        return uid in self._services

    def member_count(self, tenant: str) -> Optional[int]:
        """Distinct members of any group under the tenant's OU, excluding service
        accounts. LDAP holds no history, so this is the count NOW."""
        import ldap3
        from ldap3.utils.dn import escape_rdn

        try:
            conn = self._connect()
        except Exception as e:  # noqa: BLE001
            raise UsageUnavailable(f"the directory could not be reached: {e}") from e
        try:
            base = f"ou={escape_rdn(tenant)},{self.tenant_ou},{self.base_dn}"
            conn.search(base, "(objectClass=groupOfNames)", search_scope=ldap3.SUBTREE,
                        attributes=["member"])
            if (getattr(conn, "result", None) or {}).get("result", 0) not in (0, 32):
                return None
            members: set[str] = set()
            svc_suffix = f"{self.service_ou},{self.base_dn}".lower()
            for e in conn.entries:
                vals = e.member.values if e.member is not None else []
                for dn in vals:
                    d = str(dn)
                    if d.lower().endswith(svc_suffix):
                        continue
                    members.add(d.lower())
            return len(members)
        finally:
            conn.unbind()


@dataclass
class StaticTenantDirectory:
    #: raw name (uid or mail) -> canonical uid
    names: dict[str, str] = field(default_factory=dict)
    services: set[str] = field(default_factory=set)
    members: dict[str, int] = field(default_factory=dict)

    def canonical(self, name: str) -> Optional[str]:
        if name in self.names.values():
            return name
        return self.names.get(name) or self.names.get(name.lower())

    def is_service(self, uid: str) -> bool:
        return uid in self.services

    def member_count(self, tenant: str) -> Optional[int]:
        return self.members.get(tenant)


# ── the hourly measurement ─────────────────────────────────────────────────


@dataclass
class StorageScheduler:
    """Measures every tenant on the interval, into the console's own table.

    Runs whether or not the accounting API is on: the dashboard reads the same
    measurements (§6.1). A failure is a MISSING row plus a counter, never a
    guessed one."""

    core: CoreReader
    store: SnapshotStore
    interval_s: int = 3600
    retention_months: int = 25
    failures: int = 0
    last_pass: Optional[_dt.datetime] = None
    _stop: threading.Event = field(default_factory=threading.Event)
    _thread: Optional[threading.Thread] = None

    def measure_once(self, now: Optional[_dt.datetime] = None) -> int:
        """One pass over every tenant, stamped on the interval boundary so
        replicas and restarts never produce two rows for one hour."""
        now = now or _dt.datetime.now(UTC)
        step = max(60, self.interval_s)
        slot = _dt.datetime.fromtimestamp(int(now.timestamp() // step) * step, UTC)
        release = self.store.try_lock()
        if release is None:
            return 0
        n = 0
        try:
            for t in self.core.tenants():
                try:
                    lvl = self.core.measure_storage(t)
                    self.store.insert(t.tenant_id, StorageLevel(
                        taken_at=slot, **{c: getattr(lvl, c) for c in (
                            "active_bytes", "active_files", "active_versions",
                            "deleted_bytes", "deleted_files", "deleted_versions",
                            "rendition_bytes", "rendition_files", "rendition_versions",
                            "rendition_of_deleted_bytes")}))
                    n += 1
                except Exception as e:  # noqa: BLE001 - one tenant must not stop the pass
                    self.failures += 1
                    log.warning("storage measurement of %s failed: %s", t.tenant_id, e)
            if self.retention_months > 0:
                cutoff = now - _dt.timedelta(days=31 * self.retention_months)
                self.store.purge_older_than(cutoff)
            self.last_pass = now
        except Exception as e:  # noqa: BLE001
            self.failures += 1
            log.warning("storage measurement pass failed: %s", e)
        finally:
            release()
        return n

    def start(self) -> None:
        if self._thread is not None:
            return

        def run():
            try:
                self.store.ensure_schema()
            except Exception as e:  # noqa: BLE001
                log.error("storage measurements cannot be stored: %s", e)
            while not self._stop.is_set():
                self.measure_once()
                step = max(60, self.interval_s)
                wait = step - (time.time() % step) + 5
                self._stop.wait(wait)

        self._thread = threading.Thread(target=run, name="usage-storage", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()


# ── construction ───────────────────────────────────────────────────────────


def core_dsn(config: Config) -> str:
    return _dsn(config.core_pg_host, config.core_pg_port, config.core_pg_database,
                config.core_pg_user, config.core_pg_password)


def readers_from_config(config: Config, directory) -> tuple:
    """(core, snapshots, ai, tenant_directory) — live when configured, in-memory
    otherwise, LOUDLY, like the registry and the job store."""
    if config.core_pg_user:
        core = PostgresCoreReader(core_dsn(config))
    else:
        log.warning("no core database configured — usage figures will be empty")
        core = StaticCoreReader()
    if config.pg_user:
        snaps = PostgresSnapshotStore(_dsn(config.pg_host, config.pg_port, config.pg_database,
                                           config.pg_user, config.pg_password))
    else:
        log.warning("no console database configured — storage measurements are held in memory")
        snaps = InMemorySnapshotStore()
    recs: dict[str, Optional[Recorder]] = {}
    for service, db in (("csai", config.csai_pg_database),
                        ("discussion", config.discussion_pg_database)):
        recs[service] = (Recorder(service, _dsn(config.core_pg_host, config.core_pg_port, db,
                                                config.core_pg_user, config.core_pg_password))
                         if db and config.core_pg_user else None)
    ai = PostgresAiReader(recs)
    if config.ldap_url and config.ldap_base_dn:
        resolve = getattr(directory, "canonical", None) or (lambda _n: None)
        tdir = LdapTenantDirectory(config.ldap_url, config.ldap_base_dn, config.ldap_bind_dn,
                                   config.ldap_bind_password, config.ldap_tenant_ou,
                                   config.ldap_service_ou, resolve)
    else:
        tdir = StaticTenantDirectory()
    return core, snaps, ai, tdir
