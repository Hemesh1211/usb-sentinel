"""Unified chronological investigation timeline builder."""

from __future__ import annotations

from typing import Dict, List, Optional

from .database import SentinelDB
from .models import TimelineEntry

SEVERITY_RANK: Dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def build_timeline(
    db: SentinelDB,
    device_fingerprint: Optional[str] = None,
    since: Optional[str] = None,
    until: Optional[str] = None,
    sources: Optional[List[str]] = None,
    min_severity: Optional[str] = None,
    limit: int = 500,
    ascending: bool = True,
) -> List[TimelineEntry]:
    """Merge connection events, Windows Event Logs, and alerts into one sorted timeline."""
    allowed_sources = {s.lower() for s in sources} if sources else {"connection", "event_log", "alert"}
    min_rank = SEVERITY_RANK.get((min_severity or "info").lower(), 0)

    devices_map = {d.fingerprint: d for d in db.list_devices()}
    entries: List[TimelineEntry] = []

    if "connection" in allowed_sources:
        for row in db.list_connection_events(device_fingerprint=device_fingerprint, since=since, limit=limit * 2):
            ts = row.get("timestamp") or ""
            if until and ts > until:
                continue
            fp = row.get("device_fingerprint")
            dev = devices_map.get(fp) if fp else None
            evt_type = str(row.get("event_type") or "observed")
            sev = "info"
            if evt_type == "first_seen" and dev and dev.trust_status == "unknown":
                sev = "low"
            if SEVERITY_RANK.get(sev, 0) < min_rank:
                continue
            mount = f" [Mount: {row['mount_point']}]" if row.get("mount_point") else ""
            entries.append(
                TimelineEntry(
                    timestamp=ts,
                    source="connection",
                    event_type=evt_type,
                    severity=sev,
                    title=f"Device {evt_type.replace('_', ' ')}: {row.get('device_name') or fp}",
                    details=f"{row.get('details') or ''}{mount}".strip(),
                    device_fingerprint=fp,
                    device_name=row.get("device_name") or (dev.friendly_name if dev else None),
                    category=row.get("category") or (dev.category if dev else None),
                    trust_status=row.get("trust_status") or (dev.trust_status if dev else None),
                    extra={"artifact_source": row.get("source"), "mount_point": row.get("mount_point")},
                )
            )

    if "event_log" in allowed_sources:
        for evt in db.list_event_logs(device_fingerprint=device_fingerprint, since=since, limit=limit * 2):
            ts = evt.timestamp or ""
            if until and ts > until:
                continue
            if SEVERITY_RANK.get(evt.severity.lower(), 0) < min_rank:
                continue
            dev = devices_map.get(evt.device_fingerprint) if evt.device_fingerprint else None
            entries.append(
                TimelineEntry(
                    timestamp=ts,
                    source="event_log",
                    event_type=f"EventID {evt.event_id}",
                    severity=evt.severity,
                    title=f"[{evt.category}] Event {evt.event_id}: {evt.action}",
                    details=evt.parsed_summary or evt.message[:200] or evt.log_name,
                    device_fingerprint=evt.device_fingerprint,
                    device_name=dev.friendly_name if dev else (evt.instance_id or "Unmapped USB Event"),
                    category=dev.category if dev else evt.category,
                    trust_status=dev.trust_status if dev else None,
                    extra={
                        "log_name": evt.log_name,
                        "provider": evt.provider,
                        "event_id": evt.event_id,
                        "record_id": evt.record_id,
                    },
                )
            )

    if "alert" in allowed_sources:
        for alert in db.list_alerts(device_fingerprint=device_fingerprint, limit=limit * 2):
            ts = alert.created_at or ""
            if since and ts < since:
                continue
            if until and ts > until:
                continue
            if SEVERITY_RANK.get(alert.severity.lower(), 0) < min_rank:
                continue
            dev = devices_map.get(alert.device_fingerprint) if alert.device_fingerprint else None
            entries.append(
                TimelineEntry(
                    timestamp=ts,
                    source="alert",
                    event_type=alert.alert_type,
                    severity=alert.severity,
                    title=f"ALERT: {alert.title}",
                    details=f"{alert.message} (status: {alert.status})",
                    device_fingerprint=alert.device_fingerprint,
                    device_name=dev.friendly_name if dev else None,
                    category=dev.category if dev else None,
                    trust_status=dev.trust_status if dev else None,
                    extra={"alert_id": alert.alert_id, "alert_status": alert.status, "notified": alert.notified},
                )
            )

    entries.sort(key=lambda e: (e.timestamp or "", e.source, e.event_type), reverse=not ascending)
    return entries[:limit]
