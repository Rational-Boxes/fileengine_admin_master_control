"""The arithmetic behind every billed figure (PLAN_usage_accounting_api.md §5).

No database, no LDAP: accounting.py is pure, and these are the cases where a
plausible-looking implementation returns a confidently wrong number.
"""
from __future__ import annotations

import datetime as dt
import random

import pytest

from admin_master_control import accounting as acc
from admin_master_control.accounting import StorageLevel, Window

UTC = dt.timezone.utc


def T(*a) -> dt.datetime:
    return dt.datetime(*a, tzinfo=UTC)


def win(start, end, tz="UTC") -> Window:
    return Window(start, end, acc.parse_tz(tz))


# ── windows ────────────────────────────────────────────────────────────────


def test_a_window_is_half_open_and_needs_offsets():
    w = acc.parse_window("2026-11-01T00:00:00-05:00", "2026-12-01T00:00:00-05:00",
                         "America/New_York", max_days=93)
    assert w.start == T(2026, 11, 1, 5) and w.end == T(2026, 12, 1, 5)
    for bad in ("2026-11-01T00:00:00", "yesterday", ""):
        with pytest.raises(acc.WindowError):
            acc.parse_window(bad, "2026-12-01T00:00:00Z", None, max_days=93)


def test_window_refusals_have_stable_codes():
    with pytest.raises(acc.WindowError) as e:
        acc.parse_window("2026-12-01T00:00:00Z", "2026-11-01T00:00:00Z", None, max_days=93)
    assert e.value.code == "window_empty"
    with pytest.raises(acc.WindowError) as e:
        acc.parse_window("2026-01-01T00:00:00Z", "2026-06-01T00:00:00Z", None, max_days=93)
    assert e.value.code == "window_too_long"
    with pytest.raises(acc.WindowError) as e:
        acc.parse_window("2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z", "Mars/Olympus", max_days=93)
    assert e.value.code == "tz_invalid"


def test_final_only_after_the_settle_time():
    w = win(T(2026, 11, 1), T(2026, 12, 1))
    assert not acc.is_final(w, T(2026, 12, 1, 0, 10), 15)
    assert acc.is_final(w, T(2026, 12, 1, 0, 15), 15)


def test_days_follow_the_zone_including_dst():
    # Europe/London leaves summer time on 2026-10-25: that day is 25 hours long.
    w = acc.parse_window("2026-10-24T00:00:00+01:00", "2026-10-27T00:00:00Z",
                         "Europe/London", max_days=93)
    assert [d.isoformat() for d in acc.days_of(w)] == ["2026-10-24", "2026-10-25", "2026-10-26"]
    # 00:30 UTC on the 26th is still the 26th in London (GMT by then)...
    assert acc.local_day(T(2026, 10, 26, 0, 30), w.tz).isoformat() == "2026-10-26"
    # ...but 23:30 UTC on the 24th is already the 25th (BST, +1).
    assert acc.local_day(T(2026, 10, 24, 23, 30), w.tz).isoformat() == "2026-10-25"


# ── who is a person ────────────────────────────────────────────────────────


def _resolve(actors, names=None, services=()):
    names = names or {}
    return acc.resolve_actors(actors, lambda n: names.get(n, n if "@" in n else None),
                              lambda uid: uid in services)


def test_platform_and_share_actors_are_never_people():
    r = _resolve(["svc-csai", "system:share-retention", "share:abc|x@example.com",
                  "cli:e2e", "alice@example.com"])
    assert set(r.person) == {"alice@example.com"}
    assert r.excluded == {"service": 3, "external_share": 1}


def test_uid_and_email_of_one_person_count_once():
    names = {"alice@example.com": "alice", "alice": "alice"}
    r = _resolve(["alice", "alice@example.com"], names)
    w = win(T(2026, 11, 1), T(2026, 11, 2))
    out = acc.active_users([(dt.date(2026, 11, 1), "alice"),
                            (dt.date(2026, 11, 1), "alice@example.com")], w, r)
    assert out["peak_daily_active"]["value"] == 1 and out["distinct_active"] == 1


def test_an_account_in_the_service_ou_is_excluded_after_resolution():
    r = _resolve(["worker@example.com"], {"worker@example.com": "fa-worker"},
                 services={"fa-worker"})
    assert r.person == {} and r.excluded["service"] == 1


def test_an_unresolved_actor_still_counts():
    r = _resolve(["gone-user"])
    assert r.unresolved == 1 and r.person == {"gone-user": "raw:gone-user"}


# ── peak daily active ──────────────────────────────────────────────────────


def test_peak_ties_go_to_the_earliest_day_and_empty_days_are_listed():
    w = win(T(2026, 11, 1), T(2026, 11, 4))
    r = _resolve(["a@x", "b@x"])
    pairs = [(dt.date(2026, 11, 1), "a@x"), (dt.date(2026, 11, 3), "a@x"),
             (dt.date(2026, 11, 3), "b@x"), (dt.date(2026, 11, 1), "b@x")]
    out = acc.active_users(pairs, w, r)
    assert out["peak_daily_active"] == {"value": 2, "day": "2026-11-01"}
    assert [d["active"] for d in out["series"]] == [2, 0, 2]


def test_peak_le_distinct_for_any_activity():
    rnd = random.Random(7)
    w = win(T(2026, 11, 1), T(2026, 12, 1))
    for _ in range(200):
        people = [f"p{i}@x" for i in range(rnd.randint(1, 12))]
        pairs = [(dt.date(2026, 11, rnd.randint(1, 30)), rnd.choice(people))
                 for _ in range(rnd.randint(0, 60))]
        out = acc.active_users(pairs, w, _resolve(people))
        assert out["peak_daily_active"]["value"] <= out["distinct_active"] <= len(people)


def test_no_activity_is_zero_not_missing():
    w = win(T(2026, 11, 1), T(2026, 11, 3))
    out = acc.active_users([], w, _resolve([]))
    assert out["peak_daily_active"] == {"value": 0, "day": "2026-11-01"}
    assert out["distinct_active"] == 0


# ── storage ────────────────────────────────────────────────────────────────


def test_classifier_rows_fold_into_one_level():
    lvl = acc.level_from_rows([
        {"class": "active", "rendition_of_deleted": False, "bytes": 100, "files": 2, "versions": 3},
        {"class": "deleted", "rendition_of_deleted": False, "bytes": 40, "files": 1, "versions": 1},
        {"class": "renditions", "rendition_of_deleted": False, "bytes": 7, "files": 1, "versions": 1},
        {"class": "renditions", "rendition_of_deleted": True, "bytes": 5, "files": 1, "versions": 1},
    ], T(2026, 11, 1))
    assert (lvl.active_bytes, lvl.deleted_bytes, lvl.rendition_bytes) == (100, 40, 12)
    assert lvl.rendition_of_deleted_bytes == 5 and lvl.rendition_files == 2
    assert lvl.total_bytes == 152


def L(t, a=0, d=0, r=0) -> StorageLevel:
    return StorageLevel(taken_at=t, active_bytes=a, deleted_bytes=d, rendition_bytes=r)


def test_window_average_is_time_weighted_and_carries_the_entering_level():
    w = win(T(2026, 11, 1), T(2026, 11, 1, 4))
    before = L(T(2026, 10, 31, 23), a=100)          # holds 00:00-02:00
    inside = [L(T(2026, 11, 1, 2), a=300)]           # holds 02:00-04:00
    out = acc.storage_window(inside, before, w, interval_s=3600)
    assert out["active"]["average"] == 200
    assert out["active"]["at_end"] == 300
    assert out["active"]["peak"] == {"value": 300, "at": "2026-11-01T02:00:00Z"}
    assert out["coverage"]["expected_measurements"] == 4
    assert out["coverage"]["present"] == 1


def test_a_missing_measurement_is_not_zero():
    w = win(T(2026, 11, 1), T(2026, 11, 2))
    out = acc.storage_window([], None, w, interval_s=3600)
    assert out["active"]["at_end"] is None and out["active"]["average"] is None
    assert out["coverage"]["present"] == 0 and out["coverage"]["expected_measurements"] == 24


def test_boundary_measurements_belong_to_one_window():
    a, b = win(T(2026, 11, 1), T(2026, 11, 2)), win(T(2026, 11, 2), T(2026, 11, 3))
    edge = L(T(2026, 11, 2), a=5)
    assert acc.storage_window([edge], None, a, interval_s=3600)["coverage"]["present"] == 0
    assert acc.storage_window([edge], None, b, interval_s=3600)["coverage"]["present"] == 1


def test_classes_add_up_at_end_and_on_average_but_peaks_need_not():
    w = win(T(2026, 11, 1), T(2026, 11, 1, 2))
    inside = [L(T(2026, 11, 1, 0), a=10, d=50), L(T(2026, 11, 1, 1), a=60, d=0)]
    out = acc.storage_window(inside, None, w, interval_s=3600)
    total = out["total"]
    assert total["at_end"] == sum(out[c]["at_end"] for c in acc.STORAGE_CLASSES)
    assert total["average"] == sum(out[c]["average"] for c in acc.STORAGE_CLASSES)
    assert total["peak"]["value"] < out["active"]["peak"]["value"] + out["deleted"]["peak"]["value"]


def test_daily_storage_peaks_leave_gaps_as_none():
    w = win(T(2026, 11, 1), T(2026, 11, 3))
    s = acc.daily_storage_peaks([L(T(2026, 11, 1, 3), a=9), L(T(2026, 11, 1, 5), a=4)], w)
    assert s[0]["active"] == 9 and s[1]["active"] is None


# ── AI ─────────────────────────────────────────────────────────────────────


def _row(model, feature, *, cancelled=False, calls=1, i=0, o=0, c=0, unmetered=0,
         provider="deepinfra", hosting="external"):
    return {"provider": provider, "model": model, "hosting": hosting, "feature": feature,
            "cancelled": cancelled, "calls": calls, "input_tokens": i,
            "cached_input_tokens": c, "output_tokens": o, "unmetered_calls": unmetered,
            "unmetered_input_chars": 0, "unmetered_output_chars": 0}


def test_tokens_group_by_model_first_and_cancelled_stays_apart():
    out = acc.ai_usage([
        _row("chat-a", "chat", i=100, o=10, c=20),
        _row("chat-a", "extract", i=50, o=5),
        _row("chat-a", "chat", cancelled=True, calls=2, i=30, o=1, unmetered=1),
        _row("chat-b", "extract", i=7, o=7),
    ])
    a, b = out["by_model"]
    assert (a["model"], b["model"]) == ("chat-a", "chat-b")
    assert (a["calls"], a["input_tokens"], a["output_tokens"], a["cached_input_tokens"]) == (2, 150, 15, 20)
    assert a["cancelled"]["calls"] == 2 and a["cancelled"]["input_tokens"] == 30
    assert a["cancelled"]["unmetered_calls"] == 1
    assert a["by_feature"]["chat"]["cancelled_calls"] == 2
    assert a["by_feature"]["chat"]["input_tokens"] == 100      # cancelled not added in


# ── allowlist ──────────────────────────────────────────────────────────────


def test_allowlist_mixes_addresses_and_ranges_of_both_families():
    nets = acc.parse_networks(["203.0.113.10", "198.51.100.0/24", "2001:db8::/48"])
    for ok in ("203.0.113.10", "198.51.100.77", "2001:db8::1", "::ffff:203.0.113.10"):
        assert acc.address_in(ok, nets), ok
    for no in ("203.0.113.11", "10.0.0.1", "2001:db9::1", "not-an-ip"):
        assert not acc.address_in(no, nets), no


def test_one_bad_entry_fails_the_whole_list():
    with pytest.raises(acc.AllowlistError):
        acc.parse_networks(["203.0.113.10", "203.0.113.300"])
