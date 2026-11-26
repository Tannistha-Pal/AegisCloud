import csv
import io
import json
from collections import Counter
from datetime import datetime, timedelta, timezone

import networkx as nx
from pydantic import ValidationError
from sqlalchemy import func, select

from .db import Detection, Event, Incident, Setting, utcnow
from .detectors import rules
from .repository import audit, detail, identifier, incident_dict
from .schemas import EventIn, RiskConfig


def severity(score):
    return "critical" if score >= 85 else "high" if score >= 65 else "medium" if score >= 40 else "low"


def risk_score(findings, criticality=0.5, count=1, config=None):
    cfg = config or RiskConfig()
    components = {
        "strongest_detector": round(max(f["score"] for f in findings) * cfg.detector_weight, 2),
        "asset_criticality": round(100 * criticality * cfg.asset_weight, 2),
        "correlation": round(min(count / 5, 1) * 100 * cfg.correlation_weight, 2),
    }
    return round(min(sum(components.values()), 100), 2), components


def ingest(session, events, registry):
    accepted, duplicates, updates, warnings = [], [], [], []
    for event in events:
        if session.get(Event, event.event_id):
            duplicates.append(event.event_id)
            continue
        data = event.model_dump(mode="json")
        session.add(Event(event_id=event.event_id, timestamp=event.timestamp,
                          source_type=event.source_type, host_id=event.host_id, data=data))
        session.flush()
        findings = rules(data)
        for detector in registry.detectors:
            if detector.is_ready():
                detector_input = data
                if detector.name == "gru":
                    if not event.host_id:
                        warnings.append({"event_id": event.event_id, "detector": "gru", "reason": "host_id required for temporal inference"})
                        continue
                    history = list(session.scalars(select(Event).where(
                        Event.host_id == event.host_id, Event.timestamp <= event.timestamp
                    ).order_by(Event.timestamp.desc(), Event.event_id.desc()).limit(detector.sequence_length)))
                    detector_input = {**data, "_sequence_context": [e.data for e in reversed(history)]}
                finding = detector.predict(detector_input)
                if finding.get("unavailable"):
                    warnings.append({"event_id": event.event_id, "detector": detector.name, "reason": finding["reason"]})
                elif finding.get("triggered", finding["score"] >= 50):
                    findings.append(finding)
        if findings:
            entity = event.host_id or event.src_ip or event.user_id or event.event_id
            incident = session.scalar(select(Incident).where(
                Incident.entity == entity, Incident.status != "closed",
                Incident.last_seen >= event.timestamp - timedelta(minutes=30),
                Incident.first_seen <= event.timestamp + timedelta(minutes=30),
            ).order_by(Incident.last_seen.desc()).limit(1))
            if not incident:
                incident = Incident(
                    id=identifier("inc"), title=findings[0]["label"], entity=entity,
                    first_seen=event.timestamp, last_seen=event.timestamp, status="open",
                    assignee="", severity="low", risk=0,
                    data={"notes": [], "event_count": 0, "components": {}, "uncertainty": "Heuristic risk, not a probability."},
                )
                session.add(incident)
                session.flush()
            existing = list(session.scalars(select(Detection).where(Detection.incident_id == incident.id)))
            all_findings = [d.data for d in existing] + findings
            count = len({d.event_id for d in existing} | {event.event_id})
            asset = event.features.get("asset_criticality")
            criticality = float(asset) if asset is not None else 0.5
            configured = session.get(Setting, "risk")
            score, components = risk_score(all_findings, criticality, count, RiskConfig(**configured.data) if configured else None)
            incident.risk = max(incident.risk, score)
            incident.severity = severity(incident.risk)
            if incident.risk == score:
                incident.data = {**incident.data, "components": components}
            incident.first_seen = min(_aware(incident.first_seen), event.timestamp)
            incident.last_seen = max(_aware(incident.last_seen), event.timestamp)
            incident.data = {**incident.data, "event_count": count}
            for f in findings:
                f["id"] = identifier("det")
                f["event_id"] = event.event_id
                f["incident_id"] = incident.id
                session.add(Detection(id=f["id"], event_id=event.event_id, incident_id=incident.id,
                                      detector=f["detector"], score=f["score"], data=f))
            session.flush()
            updates.append(incident_dict(incident))
        accepted.append(data)
    audit(session, "events.ingest", {"accepted": len(accepted), "duplicates": len(duplicates), "model_warnings": warnings[:20]})
    session.commit()
    return {"accepted": len(accepted), "duplicates": duplicates, "events": accepted,
            "incidents": updates, "warnings": warnings}


def _aware(value):
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def parse_import(content, filename, mapping):
    text = content.decode("utf-8-sig")
    if filename.lower().endswith(".jsonl"):
        rows = []
        errors = []
        for line, value in enumerate(text.splitlines(), 1):
            if not value.strip():
                continue
            try:
                rows.append((line, json.loads(value)))
            except json.JSONDecodeError as exc:
                errors.append({"row": line, "error": f"Invalid JSON: {exc.msg}"})
    elif filename.lower().endswith(".csv"):
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames or len(reader.fieldnames) != len(set(reader.fieldnames)):
            raise ValueError("CSV requires unique column names")
        rows = list(enumerate(reader, 2))
        errors = []
    else:
        raise ValueError("Only .csv and .jsonl uploads are supported")
    if len(rows) + len(errors) > 5000:
        raise ValueError("Import limit is 5,000 records")
    valid = []
    for line, row in rows:
        try:
            if not isinstance(row, dict):
                raise ValueError("Record must be an object")
            if not all(isinstance(key, str) for key in row):
                raise ValueError("CSV row has more values than column headers")
            row = {mapping.get(key, key): value for key, value in row.items()}
            for key in ("features", "labels"):
                if isinstance(row.get(key), str):
                    row[key] = json.loads(row[key] or "{}")
            features = dict(row.get("features") or {})
            for key in list(row):
                if key.startswith("feature."):
                    value = row.pop(key)
                    if value is not None and value != "":
                        try:
                            value = float(value)
                        except (TypeError, ValueError):
                            if str(value).lower() in {"true", "false"}:
                                value = str(value).lower() == "true"
                        features[key[8:]] = value
            row["features"] = features
            row = {k: v for k, v in row.items() if v != ""}
            valid.append(EventIn.model_validate(row))
        except (ValidationError, ValueError, TypeError) as exc:
            errors.append({"row": line, "error": str(exc)[:700]})
    return valid, errors


def graph_data(session, incident_id=None, limit=500):
    query = select(Event).order_by(Event.timestamp.desc()).limit(limit)
    if incident_id:
        detections = session.scalars(select(Detection).where(Detection.incident_id == incident_id))
        ids = list({event_id for d in detections for event_id in d.data.get("evidence", [d.event_id])})
        query = select(Event).where(Event.event_id.in_(ids)).order_by(Event.timestamp).limit(limit)
    graph = nx.Graph()
    for event in session.scalars(query):
        data = event.data
        entities = [(kind, str(value)) for kind, value in [
            ("host", data.get("host_id")), ("user", data.get("user_id")),
            ("ip", data.get("src_ip")), ("ip", data.get("dst_ip")),
            ("process", data["features"].get("process_name")),
            ("resource", data["features"].get("resource")),
        ] if value]
        if not entities:
            entities = [("event", event.event_id)]
        for kind, value in entities:
            key = f"{kind}:{value}"
            if not graph.has_node(key):
                graph.add_node(key, kind=kind, label=value, evidence=[])
            if event.event_id not in graph.nodes[key]["evidence"]:
                graph.nodes[key]["evidence"].append(event.event_id)
        anchor = f"{entities[0][0]}:{entities[0][1]}"
        for kind, value in entities[1:]:
            target = f"{kind}:{value}"
            if anchor == target:
                continue
            if not graph.has_edge(anchor, target):
                graph.add_edge(anchor, target, evidence=[])
            if event.event_id not in graph.edges[anchor, target]["evidence"]:
                graph.edges[anchor, target]["evidence"].append(event.event_id)
    return {"nodes": [{"id": n, **d} for n, d in graph.nodes(data=True)],
            "edges": [{"source": a, "target": b, **d} for a, b, d in graph.edges(data=True)],
            "limit": limit, "scope": "Most recent events; bounded graph, not complete history"}


def explain(session, incident):
    item = detail(session, incident)
    claims = [{
        "text": f"{d['label']}: {d['reason']}. Detector {d['detector']} version {d['model_version']}; score {d['score']:.1f}.",
        "event_ids": d["evidence"], "detection_id": d["id"],
    } for d in item["detections"]]
    cited_ids = {event_id for d in item["detections"] for event_id in d["evidence"]}
    allowed = set(session.scalars(select(Event.event_id).where(Event.event_id.in_(cited_ids))))
    if any(not set(c["event_ids"]) <= allowed for c in claims):
        raise ValueError("Explanation references missing evidence")
    return {
        "incident_id": incident.id, "mode": "deterministic-evidence-summary",
        "model": "evidence-template/1.0", "prompt_version": "evidence-only/1",
        "claims": claims, "uncertainty": "Signals require analyst review. Intent, compromise, and attribution are not established.",
        "questions": ["Was this activity authorized?", "Does independent endpoint or identity evidence corroborate it?"],
        "generated_at": utcnow().isoformat(),
    }


def demo_events():
    start = utcnow().replace(second=0, microsecond=0) - timedelta(hours=8)
    output = []
    for i in range(240):
        source = ("network", "auth", "endpoint", "system")[i % 4]
        host = f"host-{i % 12 + 1:02d}"
        f = {"bytes_out": 1200 + (i * 911 % 85000), "flow_duration": round(0.5 + i % 23 / 3, 2),
             "asset_criticality": 0.85 if i % 12 < 3 else 0.4}
        if i % 17 == 0:
            f["bytes_out"] = 68_000_000 + i * 1200
        if source == "auth":
            f["failed_attempts"] = 14 if i % 9 == 0 else i % 3
        if source == "endpoint":
            f.update(process_name=("powershell.exe" if i % 7 == 0 else "service-host"),
                     suspicious_process=i % 7 == 0)
        if i % 19 == 0:
            f["unique_ports"] = 45
        output.append(EventIn(
            event_id=f"demo_{i:04d}", timestamp=start + timedelta(minutes=i * 2),
            source_type=source, host_id=host, user_id=f"analyst-{i % 5 + 1}",
            src_ip=f"192.0.2.{i % 12 + 10}", dst_ip=f"198.51.100.{i % 7 + 20}",
            protocol="TCP" if i % 3 else "UDP",
            event_name={"network": "connection", "auth": "sign_in", "endpoint": "process_start", "system": "service_health"}[source],
            features=f, labels={"origin": "synthetic-demo"},
        ))
    return output


def overview(session, since):
    events = list(session.scalars(select(Event).where(Event.timestamp >= since).order_by(Event.timestamp)))
    incidents = list(session.scalars(select(Incident).where(Incident.last_seen >= since)))
    counts = Counter(e.source_type for e in events)
    buckets = Counter(_aware(e.timestamp).strftime("%Y-%m-%dT%H:00:00Z") for e in events)
    hosts = Counter(e.host_id for e in events if e.host_id)
    protocols = Counter(e.data.get("protocol") or "unknown" for e in events)
    return {
        "event_count": len(events), "active_incidents": sum(i.status != "closed" for i in incidents),
        "critical_incidents": sum(i.severity == "critical" and i.status != "closed" for i in incidents),
        "host_count": len(hosts), "sources": dict(counts), "protocols": dict(protocols),
        "top_hosts": [{"host": h, "count": n} for h, n in hosts.most_common(10)],
        "series": [{"time": t, "events": n} for t, n in sorted(buckets.items())],
        "severity": dict(Counter(i.severity for i in incidents)),
        "demo": any(e.data.get("labels", {}).get("origin") == "synthetic-demo" for e in events),
        "events_per_minute": round(len(events) / max((utcnow() - since).total_seconds() / 60, 1), 3),
    }
