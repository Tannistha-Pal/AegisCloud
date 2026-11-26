from datetime import datetime
from uuid import uuid4

from sqlalchemy import String, func, or_, select

from .db import AuditLog, Detection, Event, Incident, iso_utc


def identifier(prefix):
    return f"{prefix}_{uuid4().hex[:16]}"


def audit(session, action, data):
    session.add(AuditLog(id=identifier("audit"), action=action, data=data))


def event_query(q="", source=None, since: datetime | None = None):
    query = select(Event)
    if source:
        query = query.where(Event.source_type == source)
    if since:
        query = query.where(Event.timestamp >= since)
    if q:
        escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        query = query.where(or_(
            Event.event_id.ilike(pattern, escape="\\"),
            Event.host_id.ilike(pattern, escape="\\"),
            Event.data.cast(String).ilike(pattern, escape="\\"),
        ))
    return query


def paginate(session, query, page, size):
    total = session.scalar(select(func.count()).select_from(query.subquery()))
    return total, list(session.scalars(query.offset((page - 1) * size).limit(size)))


def incident_dict(incident):
    return {
        "id": incident.id, "title": incident.title, "entity": incident.entity,
        "first_seen": iso_utc(incident.first_seen),
        "last_seen": iso_utc(incident.last_seen),
        "status": incident.status, "assignee": incident.assignee,
        "severity": incident.severity, "risk": incident.risk, **incident.data,
    }


def detail(session, incident):
    detections = list(session.scalars(select(Detection).where(Detection.incident_id == incident.id)))
    ids = list(dict.fromkeys(event_id for d in detections for event_id in d.data.get("evidence", [d.event_id])))
    events = list(session.scalars(select(Event).where(Event.event_id.in_(ids)).order_by(Event.timestamp))) if ids else []
    return {**incident_dict(incident), "detections": [d.data for d in detections], "events": [e.data for e in events]}
