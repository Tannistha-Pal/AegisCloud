import hashlib
import json
import logging
import os
import pickle
from pathlib import Path
from typing import Protocol

from .db import ROOT

logger = logging.getLogger("aegiscloud.models")


def inference_frame(rows, preprocessor):
    import numpy as np
    import pandas as pd
    frame = pd.DataFrame(rows).replace([np.inf, -np.inf], np.nan)
    for name, _, columns in preprocessor.transformers_:
        if name == "categorical":
            for column in columns:
                frame[column] = frame[column].map(lambda value: str(value) if pd.notna(value) else np.nan)
    return frame


class Detector(Protocol):
    name: str
    version: str

    def is_ready(self) -> bool: ...
    def predict(self, normalized_event: dict) -> dict: ...


def number(features, key):
    try:
        return float(features.get(key, 0) or 0)
    except (TypeError, ValueError):
        return 0.0


def rules(event):
    f = event["features"]
    findings = []
    checks = [
        ("auth-burst", event["source_type"] == "auth" and number(f, "failed_attempts") >= 8,
         78, "Repeated authentication failures", "failed_attempts >= 8"),
        ("egress-volume", number(f, "bytes_out") >= 50_000_000,
         88, "Unusual outbound transfer", "bytes_out >= 50,000,000"),
        ("port-sweep", number(f, "unique_ports") >= 30,
         74, "Broad destination port activity", "unique_ports >= 30"),
        ("endpoint-signal", event["source_type"] == "endpoint" and f.get("suspicious_process") is True,
         90, "Endpoint suspicious-process signal", "suspicious_process = true (upstream signal, not proof)"),
    ]
    for rule_id, matched, score, title, evidence in checks:
        if matched:
            findings.append({
                "detector": "rules", "model_version": "1.0.0", "rule_id": rule_id,
                "score": score, "confidence": None, "label": title,
                "evidence": [event["event_id"]], "reason": evidence,
            })
    return findings


class ArtifactDetector:
    def __init__(self, path: Path):
        self.path = path
        self.name = path.name
        self.version = "unavailable"
        self.bundle = None
        self.metadata = {}
        self.error = "No manifest found"
        manifest_path = path / "manifest.json"
        if not manifest_path.exists():
            return
        if os.getenv("AEGIS_TRUST_LOCAL_MODELS", "false").lower() != "true":
            self.error = "Local model loading disabled. Only enable AEGIS_TRUST_LOCAL_MODELS for trusted artifacts."
            return
        try:
            import joblib
            metadata = json.loads(manifest_path.read_text(encoding="utf-8"))
            if metadata.get("contract_version") != "1":
                raise ValueError("Unsupported artifact contract")
            artifact = (path / metadata["artifact"]).resolve()
            if artifact.parent != path.resolve() or artifact.suffix != ".joblib":
                raise ValueError("Artifact must be a .joblib file inside its bundle directory")
            if hashlib.sha256(artifact.read_bytes()).hexdigest() != metadata["sha256"]:
                raise ValueError("Artifact checksum mismatch")
            bundle = joblib.load(artifact)
            if bundle["feature_columns"] != metadata["feature_columns"]:
                raise ValueError("Ordered feature schema mismatch")
            columns = bundle["feature_columns"]
            if not columns or len(columns) != len(set(columns)) or not all(isinstance(c, str) for c in columns):
                raise ValueError("Feature schema must contain unique string names")
            if not callable(getattr(bundle["preprocessor"], "transform", None)):
                raise ValueError("Missing compatible preprocessor")
            if metadata["detector"] not in {"random_forest", "isolation_forest"}:
                raise ValueError("Unsupported detector")
            if metadata["detector"] == "random_forest" and list(bundle["label_encoder"].classes_) != metadata["label_classes"]:
                raise ValueError("Label mapping mismatch")
            import sklearn
            trained_version = metadata.get("training", {}).get("versions", {}).get("sklearn")
            if trained_version and trained_version != sklearn.__version__:
                raise ValueError(f"scikit-learn version mismatch: trained {trained_version}, runtime {sklearn.__version__}")
            self.bundle, self.metadata = bundle, metadata
            self.name, self.version, self.error = metadata["detector"], metadata["version"], None
        except (OSError, ValueError, KeyError, TypeError, ImportError, EOFError, AttributeError, IndexError, pickle.UnpicklingError) as exc:
            self.error = f"Model unavailable: {type(exc).__name__}: {exc}"
            logger.exception("Could not load model %s", path)

    def is_ready(self):
        return self.bundle is not None

    def predict(self, normalized_event):
        import numpy as np
        import pandas as pd
        b = self.bundle
        columns = b["feature_columns"]
        missing = [c for c in columns if c not in normalized_event["features"]]
        if missing:
            return {"unavailable": True, "reason": f"Missing required features: {', '.join(missing)}"}
        try:
            frame = inference_frame([{c: normalized_event["features"][c] for c in columns}], b["preprocessor"])
            x = b["preprocessor"].transform(frame)
            if self.name == "random_forest":
                probability = b["model"].predict_proba(x)[0]
                index = int(np.argmax(probability))
                label = str(b["label_encoder"].inverse_transform([index])[0])
                confidence = float(probability[index])
                benign_names = {str(value).lower() for value in self.metadata.get("training", {}).get("config", {}).get("benign_labels", ["benign", "normal"])}
                benign_columns = [i for i, value in enumerate(b["label_encoder"].classes_) if str(value).lower() in benign_names]
                if not benign_columns:
                    return {"unavailable": True, "reason": "No configured benign class in model label schema"}
                score = float(1 - sum(probability[i] for i in benign_columns)) * 100
                triggered = score >= 50
                decision = {"non_benign_probability": score / 100, "threshold": .5}
                if triggered and label.lower() in benign_names:
                    label = f"Attack-like aggregate (top individual class: {label})"
            else:
                raw = float(-b["model"].score_samples(x)[0])
                low, high = b["score_bounds"]
                score = float(np.clip((raw - low) / max(high - low, 1e-9), 0, 1) * 100)
                confidence = None
                label = "anomalous" if raw >= b["threshold"] else "within training baseline"
                triggered = raw >= b["threshold"]
                decision = {"raw_anomaly_score": raw, "threshold": b["threshold"]}
            return {"detector": self.name, "model_version": self.version, "score": score,
                    "triggered": triggered, "decision": decision, "confidence": confidence, "label": label, "evidence": [normalized_event["event_id"]],
                    "reason": ("RF decision: sum of non-benign probabilities >= 0.5. " if self.name == "random_forest" else "IF decision: raw anomaly score >= benign-validation threshold. ")
                              + "Uncalibrated local inference; inspect artifact metrics and training limits."}
        except (ValueError, TypeError, KeyError, AttributeError, IndexError, RuntimeError) as exc:
            logger.warning("Incompatible event for %s: %s", self.name, exc)
            return {"unavailable": True, "reason": f"Incompatible features: {exc}"}

    def status(self):
        return {"name": self.name, "version": self.version, "ready": self.is_ready(),
                "reason": self.error, "metrics": self.metadata.get("metrics"),
                "training": self.metadata.get("training")}


class ModelRegistry:
    def __init__(self):
        root = Path(os.getenv("AEGIS_MODEL_DIR", str(ROOT / "ml" / "artifacts")))
        self.detectors = [ArtifactDetector(root / name) for name in ("random_forest", "isolation_forest")]
        from .sequence_detector import SequenceDetector
        self.detectors.append(SequenceDetector(root / "gru"))

    def status(self):
        return [
            {"name": "rules", "version": "1.0.0", "ready": True, "reason": None, "metrics": None},
            *[d.status() for d in self.detectors],
            {"name": "LLM", "version": None, "ready": False,
             "reason": "No local LLM enabled. Investigations use deterministic evidence-grounded summaries.", "metrics": None},
        ]
