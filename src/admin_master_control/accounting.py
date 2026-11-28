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

"""Usage accounting: the arithmetic, with no I/O.

See design_documents/PLAN_usage_accounting_api.md. Everything that decides a
number a customer may be billed on lives here, as plain functions over rows,
so it is tested without a database and the billing API and the dashboard
cannot compute it two different ways.

Three measures:

* active users  — peak daily active (D1), from the event ledger (§5.1);
* storage       — active / deleted / renditions, from hourly measurements (§5.2);
* AI usage      — tokens per provider, model and feature (§5.3).

``METHOD_VERSION`` goes in every response. Change it whenever a rule here
changes what a number means.
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping, Optional, Sequence
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

METHOD_VERSION = "1"

UTC = _dt.timezone.utc


# ── windows ────────────────────────────────────────────────────────────────


class WindowError(ValueError):
    """A window the API refuses (400), with a stable reason code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Window:
    """``[start, end)`` in UTC, plus the zone that decides where a day starts."""

    start: _dt.datetime
    end: _dt.datetime
    tz: ZoneInfo

    @property
    def tz_name(self) -> str:
        return self.tz.key

    def as_json(self) -> dict:
        return {"from": iso(self.start), "to": iso(self.end), "tz": self.tz_name}


def iso(t: _dt.datetime) -> str:
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_instant(raw: str, name: str) -> _dt.datetime:
    """RFC 3339 with an offset. A naive time is refused rather than guessed."""
    if not raw:
        raise WindowError(f"{name}_missing", f"`{name}` is required")
    s = raw.strip()
    if s.endswith("Z") or s.endswith("z"):
        s = s[:-1] + "+00:00"
    try:
        t = _dt.datetime.fromisoformat(s)
    except ValueError as e:
        raise WindowError(f"{name}_invalid", f"`{name}` is not an RFC 3339 time") from e
    if t.tzinfo is None:
        raise WindowError(f"{name}_no_offset", f"`{name}` needs a UTC offset")
    return t.astimezone(UTC)


def parse_tz(raw: Optional[str]) -> ZoneInfo:
    name = (raw or "UTC").strip() or "UTC"
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError) as e:
        raise WindowError("tz_invalid", f"unknown time zone {name!r}") from e


def parse_window(frm: Optional[str], to: Optional[str], tz: Optional[str], *,
                 max_days: int) -> Window:
    zone = parse_tz(tz)
    start = parse_instant(frm or "", "from")
    end = parse_instant(to or "", "to")
    if start >= end:
        raise WindowError("window_empty", "`from` must be earlier than `to`")
    if max_days > 0 and end - start > _dt.timedelta(days=max_days):
        raise WindowError("window_too_long", f"a window may be at most {max_days} days")
    return Window(start, end, zone)


def is_final(w: Window, now: _dt.datetime, settle_minutes: int) -> bool:
    """A window is final once events still being delivered can no longer land in it."""
    return w.end <= now - _dt.timedelta(minutes=max(0, settle_minutes))


def local_day(t: _dt.datetime, tz: ZoneInfo) -> _dt.date:
    return t.astimezone(tz).date()


def days_of(w: Window) -> list[_dt.date]:
    """Every local day the window touches, in order."""
    first, last = local_day(w.start, w.tz), local_day(w.end - _dt.timedelta(microseconds=1), w.tz)
    out, d = [], first
    while d <= last:
        out.append(d)
        d += _dt.timedelta(days=1)
    return out


# ── active users (§5.1) ────────────────────────────────────────────────────

#: Audit category codes (audit_service codes.CATEGORY; never renumbered).
CAT_ACCESS, CAT_MUTATE, CAT_PERMISSION, CAT_USER, CAT_AUTH, CAT_ADMIN = 0, 1, 2, 3, 4, 5
OUTCOME_OK = 0

#: The interfaces a PERSON operates directly. An event counts only if it came
#: through one of these. Feature services (csai, discussion, difference,
#: folder_actions) also act under the user's name — re-checking permissions,
#: indexing, comparing — and counting them would make a dormant user look busy
#: every day (proposal §2.1, item 2). `share` is excluded by D9: neither using a
#: share nor the platform's reads on a link's behalf (which the core records
#: under the CREATOR's name) make anyone active. `ldapadmin` is administration
#: (D5). The core labels its own events with the calling service's id, so a
#: WebDAV-only user is seen through `webdav_bridge` even though that door emits
#: no events of its own.
#:
#: `grpc` — a core call with NO service identity — is deliberately absent. In
#: production every caller authenticates, and an unidentified caller cannot be
#: told apart from machinery. A dev stack whose doors run without service tokens
#: records them as `grpc`; AMC_ACCOUNTING_USER_DOORS can add it there.
USER_DOORS: frozenset[str] = frozenset({
    "http_bridge",    # the web app and REST API
    "rest",           # the bridge's own sign-in events
    "webdav_bridge",  # WebDAV clients (seen through the core's events)
    "mcp",            # a person's AI agent acting for them
    "bcf",            # BIM collaboration clients
})

#: Categories that are USING the product. permission (D9), user and admin (D5)
#: are not.
ACTIVITY_CATEGORIES: frozenset[int] = frozenset({CAT_ACCESS, CAT_MUTATE})

#: Signing in to use the product. NOT token_refresh: an idle open tab refreshes
#: its token all day, and that is not someone using anything.
AUTH_ACTIONS: frozenset[str] = frozenset({
    "login_success", "mfa_success", "integration_exchange", "sso_redeem",
})

#: Actors that are never a person.
EXCLUDED_ACTOR_PREFIXES: tuple[str, ...] = ("svc-", "system:", "share:", "cli:", "service:")


def actor_excluded(actor: str) -> Optional[str]:
    """Why ``actor`` is never counted, or None. The reason feeds the counters."""
    a = (actor or "").strip()
    if not a:
        return "empty"
    low = a.lower()
    if low.startswith("share:"):
        return "external_share"
    for p in EXCLUDED_ACTOR_PREFIXES:
        if low.startswith(p):
            return "service"
    return None


@dataclass
class ActorResolution:
    """How a call's raw actors map onto people."""

    #: raw actor -> person key (a canonical uid, or the raw string if unresolved)
    person: dict[str, str] = field(default_factory=dict)
    excluded: dict[str, int] = field(default_factory=lambda: {"service": 0, "external_share": 0})
    unresolved: int = 0


def resolve_actors(actors: Iterable[str],
                   canonical: Callable[[str], Optional[str]],
                   is_service: Callable[[str], bool] = lambda _c: False) -> ActorResolution:
    """Map each distinct raw actor to one person, once per call.

    ``canonical`` resolves a uid OR an email to the account's uid (None when no
    account answers). ``is_service`` says whether a canonical uid is a platform
    account. An actor that resolves to nobody still counts, keyed by its raw
    string: the person was active, we just cannot merge them with anyone.
    """
    res = ActorResolution()
    seen_service: set[str] = set()
    seen_share: set[str] = set()
    unresolved: set[str] = set()
    for raw in sorted(set(actors)):
        why = actor_excluded(raw)
        if why == "external_share":
            seen_share.add(raw)
            continue
        if why is not None:
            if why == "service":
                seen_service.add(raw)
            continue
        uid = canonical(raw)
        if uid is None:
            unresolved.add(raw)
            res.person[raw] = "raw:" + raw.lower()
            continue
        if is_service(uid) or actor_excluded(uid) == "service":
            seen_service.add(raw)
            continue
        res.person[raw] = uid
    res.excluded["service"] = len(seen_service)
    res.excluded["external_share"] = len(seen_share)
    res.unresolved = len(unresolved)
    return res


def active_users(pairs: Iterable[tuple[_dt.date, str]], w: Window,
                 resolution: ActorResolution) -> dict:
    """Peak daily active users (D1) and distinct active over the window.

    ``pairs`` are distinct ``(local day, raw actor)`` from the ledger, already
    filtered to qualifying events. Ties for the peak go to the EARLIEST day.
    """
    per_day: dict[_dt.date, set[str]] = {d: set() for d in days_of(w)}
    everyone: set[str] = set()
    for day, raw in pairs:
        who = resolution.person.get(raw)
        if who is None:
            continue
        per_day.setdefault(day, set()).add(who)
        everyone.add(who)
    peak_day, peak = None, 0
    for d in sorted(per_day):
        n = len(per_day[d])
        if n > peak:
            peak_day, peak = d, n
    if peak_day is None and per_day:
        peak_day = min(per_day)
    return {
        "peak_daily_active": {"value": peak,
                              "day": peak_day.isoformat() if peak_day else None},
        "distinct_active": len(everyone),
        "excluded_actors": dict(resolution.excluded),
        "unresolved_actors": resolution.unresolved,
        "series": [{"day": d.isoformat(), "active": len(per_day[d])} for d in sorted(per_day)],
    }


# ── storage (§5.2) ─────────────────────────────────────────────────────────

STORAGE_CLASSES: tuple[str, ...] = ("active", "deleted", "renditions")


@dataclass(frozen=True)
class StorageLevel:
    """One measurement of one tenant: bytes, files and versions per class."""

    taken_at: _dt.datetime
    active_bytes: int = 0
    active_files: int = 0
    active_versions: int = 0
    deleted_bytes: int = 0
    deleted_files: int = 0
    deleted_versions: int = 0
    rendition_bytes: int = 0
    rendition_files: int = 0
    rendition_versions: int = 0
    rendition_of_deleted_bytes: int = 0

    def bytes_of(self, cls: str) -> int:
        return {"active": self.active_bytes, "deleted": self.deleted_bytes,
                "renditions": self.rendition_bytes, "total": self.total_bytes}[cls]

    @property
    def total_bytes(self) -> int:
        return self.active_bytes + self.deleted_bytes + self.rendition_bytes

    def counts(self, cls: str) -> tuple[int, int]:
        return {"active": (self.active_files, self.active_versions),
                "deleted": (self.deleted_files, self.deleted_versions),
                "renditions": (self.rendition_files, self.rendition_versions)}[cls]


def level_from_rows(rows: Iterable[Mapping], taken_at: _dt.datetime) -> StorageLevel:
    """Fold the classifying query's rows (class, rendition_of_deleted, bytes,
    files, versions) into one level. Classes the query did not return are 0."""
    acc = {k: 0 for k in ("active_bytes", "active_files", "active_versions",
                          "deleted_bytes", "deleted_files", "deleted_versions",
                          "rendition_bytes", "rendition_files", "rendition_versions",
                          "rendition_of_deleted_bytes")}
    prefix = {"active": "active", "deleted": "deleted", "renditions": "rendition"}
    for r in rows:
        p = prefix[r["class"]]
        acc[f"{p}_bytes"] += int(r["bytes"] or 0)
        acc[f"{p}_files"] += int(r["files"] or 0)
        acc[f"{p}_versions"] += int(r["versions"] or 0)
        if r["class"] == "renditions" and r.get("rendition_of_deleted"):
            acc["rendition_of_deleted_bytes"] += int(r["bytes"] or 0)
    return StorageLevel(taken_at=taken_at, **acc)


def expected_measurements(w: Window, interval_s: int) -> int:
    """How many on-the-interval measurements fall in ``[start, end)``."""
    if interval_s <= 0:
        return 0
    step = interval_s
    first = int(w.start.timestamp() // step) * step
    if first < w.start.timestamp():
        first += step
    last = w.end.timestamp()
    return max(0, int((last - first + step - 1) // step)) if last > first else 0


def storage_window(levels: Sequence[StorageLevel], before: Optional[StorageLevel],
                   w: Window, *, interval_s: int) -> dict:
    """At-end, peak and time-weighted average per class and for the total.

    ``levels`` are the measurements inside ``[start, end)``, any order; ``before``
    is the last one at or before ``start`` (the level entering the window). Each
    measurement holds until the next. Nothing is interpolated or filled in: a
    window with no measurement at all reports nulls, and coverage says so.
    """
    inside = sorted((l for l in levels if w.start <= l.taken_at < w.end),
                    key=lambda l: l.taken_at)
    timeline: list[StorageLevel] = ([before] if before is not None else []) + inside
    out: dict = {"unit": "bytes (logical)"}
    span = (w.end - w.start).total_seconds()

    def avg(cls: str) -> Optional[int]:
        if not timeline:
            return None
        held = 0.0
        covered = 0.0
        for i, lvl in enumerate(timeline):
            seg_start = max(lvl.taken_at, w.start)
            seg_end = timeline[i + 1].taken_at if i + 1 < len(timeline) else w.end
            seg_end = min(seg_end, w.end)
            secs = (seg_end - seg_start).total_seconds()
            if secs > 0:
                held += lvl.bytes_of(cls) * secs
                covered += secs
        if covered <= 0:
            return None
        # Averaged over the time the level was KNOWN. Before the first
        # measurement nothing is known, and treating it as zero would understate.
        return int(round(held / covered))

    def peak(cls: str) -> Optional[dict]:
        cands = timeline
        if not cands:
            return None
        best = None
        for lvl in cands:
            if best is None or lvl.bytes_of(cls) > best.bytes_of(cls):
                best = lvl
        at = max(best.taken_at, w.start)
        return {"value": best.bytes_of(cls), "at": iso(at)}

    end_level = timeline[-1] if timeline else None
    for cls in STORAGE_CLASSES:
        block: dict = {
            "at_end": end_level.bytes_of(cls) if end_level else None,
            "peak": peak(cls),
            "average": avg(cls),
        }
        files, versions = end_level.counts(cls) if end_level else (None, None)
        block["files_at_end"] = files
        block["versions_at_end"] = versions
        if cls == "renditions":
            block["of_deleted"] = {"at_end": end_level.rendition_of_deleted_bytes
                                   if end_level else None}
        out[cls] = block
    out["total"] = {"at_end": end_level.total_bytes if end_level else None,
                    "peak": peak("total"), "average": avg("total")}
    out["coverage"] = {"expected_measurements": expected_measurements(w, interval_s),
                       "present": len(inside),
                       "level_entering_window": before is not None,
                       "window_seconds": int(span)}
    return out


def storage_live(level: StorageLevel) -> dict:
    out: dict = {"unit": "bytes (logical)", "live": True, "measured_at": iso(level.taken_at)}
    for cls in STORAGE_CLASSES:
        files, versions = level.counts(cls)
        block = {"at_end": level.bytes_of(cls), "files_at_end": files,
                 "versions_at_end": versions}
        if cls == "renditions":
            block["of_deleted"] = {"at_end": level.rendition_of_deleted_bytes}
        out[cls] = block
    out["total"] = {"at_end": level.total_bytes}
    return out


def daily_storage_peaks(levels: Sequence[StorageLevel], w: Window) -> list[dict]:
    """For ``series``: the highest measurement of each local day, per class."""
    by_day: dict[_dt.date, dict[str, int]] = {}
    for lvl in levels:
        if not (w.start <= lvl.taken_at < w.end):
            continue
        d = local_day(lvl.taken_at, w.tz)
        cur = by_day.setdefault(d, {c: 0 for c in (*STORAGE_CLASSES, "total")})
        for c in (*STORAGE_CLASSES, "total"):
            cur[c] = max(cur[c], lvl.bytes_of(c))
    out = []
    for d in days_of(w):
        if d in by_day:
            out.append({"day": d.isoformat(), **by_day[d]})
        else:
            out.append({"day": d.isoformat(), **{c: None for c in (*STORAGE_CLASSES, "total")}})
    return out


# ── AI usage (§5.3) ────────────────────────────────────────────────────────

_TOKEN_FIELDS = ("calls", "input_tokens", "cached_input_tokens", "output_tokens",
                 "unmetered_calls", "unmetered_input_chars", "unmetered_output_chars")


def _zero() -> dict:
    return {k: 0 for k in _TOKEN_FIELDS}


def _add(acc: dict, row: Mapping) -> None:
    for k in _TOKEN_FIELDS:
        acc[k] += int(row.get(k) or 0)


def ai_usage(rows: Iterable[Mapping]) -> dict:
    """Group recorder rows by provider and model (D11), then feature.

    Rows carry provider, model, hosting, feature, cancelled (bool) and the
    _TOKEN_FIELDS sums. Cancelled calls go into their own block and never into
    the completed totals (D12). The caller has already excluded platform rows
    for a tenant (D7).
    """
    models: dict[tuple[str, str], dict] = {}
    for r in rows:
        key = (str(r["provider"]), str(r["model"]))
        m = models.get(key)
        if m is None:
            m = {"provider": key[0], "model": key[1], "hosting": str(r.get("hosting") or ""),
                 **_zero(), "cancelled": _zero(), "by_feature": {}}
            models[key] = m
        feat = m["by_feature"].setdefault(str(r["feature"]),
                                          {**_zero(), "cancelled_calls": 0})
        if r.get("cancelled"):
            _add(m["cancelled"], r)
            feat["cancelled_calls"] += int(r.get("calls") or 0)
        else:
            _add(m, r)
            _add(feat, r)
    ordered = sorted(models.values(), key=lambda m: (m["provider"], m["model"]))
    for m in ordered:
        m["by_feature"] = dict(sorted(m["by_feature"].items()))
    return {"by_model": ordered}


def ai_daily(rows: Iterable[Mapping]) -> list[dict]:
    """For ``series``: per day and model, completed tokens and cancelled calls."""
    acc: dict[tuple[str, str, str], dict] = {}
    for r in rows:
        k = (str(r["day"]), str(r["provider"]), str(r["model"]))
        a = acc.setdefault(k, {"day": k[0], "provider": k[1], "model": k[2],
                               "calls": 0, "input_tokens": 0, "cached_input_tokens": 0,
                               "output_tokens": 0, "cancelled_calls": 0})
        if r.get("cancelled"):
            a["cancelled_calls"] += int(r.get("calls") or 0)
        else:
            for f in ("calls", "input_tokens", "cached_input_tokens", "output_tokens"):
                a[f] += int(r.get(f) or 0)
    return [acc[k] for k in sorted(acc)]


# ── network allowlist (§3) ─────────────────────────────────────────────────


class AllowlistError(ValueError):
    """An entry in the allowlist could not be parsed."""


def parse_networks(entries: Iterable[str]) -> tuple[ipaddress._BaseNetwork, ...]:
    """Single addresses (read as /32 or /128) and ranges, IPv4 and IPv6 (D10).
    One bad entry fails the whole list: silently dropping it would leave an
    operator believing an address is admitted when it is not, or the reverse."""
    nets = []
    for raw in entries:
        e = raw.strip()
        if not e:
            continue
        try:
            nets.append(ipaddress.ip_network(e, strict=False))
        except ValueError as err:
            raise AllowlistError(f"not an address or range: {e!r}") from err
    return tuple(nets)


def address_in(addr: str, nets: Sequence[ipaddress._BaseNetwork]) -> bool:
    try:
        ip = ipaddress.ip_address(addr.strip())
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip.version == n.version and ip in n for n in nets)


def opens_everything(nets: Sequence[ipaddress._BaseNetwork]) -> bool:
    return any(n.prefixlen == 0 for n in nets)
