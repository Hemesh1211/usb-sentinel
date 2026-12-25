"""Tests for unified timeline building and filtering."""

from __future__ import annotations

from usb_sentinel.cli import ingest_snapshot
from usb_sentinel.collector import load_demo_snapshot
from usb_sentinel.database import SentinelDB
from usb_sentinel.timeline import build_timeline


def test_timeline_ordering_and_filters(tmp_path):
    with SentinelDB(tmp_path / "tl.db") as db:
        ingest_snapshot(db, load_demo_snapshot())
        asc = build_timeline(db, ascending=True, limit=200)
        desc = build_timeline(db, ascending=False, limit=200)
        assert len(asc) > 10
        assert [e.timestamp for e in asc] == sorted(e.timestamp for e in asc)
        assert [e.timestamp for e in desc] == sorted((e.timestamp for e in desc), reverse=True)

        only_events = build_timeline(db, sources=["event_log"])
        assert all(e.source == "event_log" for e in only_events)

        high_only = build_timeline(db, min_severity="high")
        assert all(e.severity in ("high", "critical") for e in high_only)
        assert len(high_only) >= 1
