import hashlib
import json
import logging
import os
import pickle
from pathlib import Path

logger = logging.getLogger("aegiscloud.sequence")


class SequenceDetector:
    name = "gru"
    version = "unavailable"
    sequence_length = 20

    def __init__(self, path: Path):
        self.model = None
        self.metadata = {}
        self.error = "No GRU artifact manifest found"
        manifest = path / "manifest.json"
        if not manifest.exists():
            return
        if os.getenv("AEGIS_TRUST_LOCAL_MODELS", "false").lower() != "true":
            self.error = "Local model loading disabled; only enable for trusted artifacts"
            return
        try:
            import joblib
            import torch
            from torch import nn
            metadata = json.loads(manifest.read_text(encoding="utf-8"))
            if metadata.get("contract_version") != "1" or metadata.get("detector") != "gru":
                raise ValueError("Unsupported GRU artifact contract")
            for key, hash_key, suffix in (("artifact", "sha256", ".pt"), ("preprocessor", "preprocessor_sha256", ".joblib")):
                file = (path / metadata[key]).resolve()
                if file.parent != path.resolve() or file.suffix != suffix:
                    raise ValueError("Unsafe artifact path")
                if hashlib.sha256(file.read_bytes()).hexdigest() != metadata[hash_key]:
                    raise ValueError("GRU artifact checksum mismatch")

            class ThreatGRU(nn.Module):
                def __init__(self):
                    super().__init__()
                    self.gru = nn.GRU(metadata["input_size"], metadata["hidden_size"], batch_first=True)
                    self.head = nn.Linear(metadata["hidden_size"], 1)
                def forward(self, x):
                    hidden, _ = self.gru(x)
                    return self.head(hidden[:, -1]).squeeze(-1)

            model = ThreatGRU()
            model.load_state_dict(torch.load(path / metadata["artifact"], map_location="cpu", weights_only=True))
            model.eval()
            self.preprocessor = joblib.load(path / metadata["preprocessor"])
            self.sequence_length = int(metadata["sequence_length"])
            if not 2 <= self.sequence_length <= 1000:
                raise ValueError("Invalid GRU sequence length")
            self.model, self.metadata, self.version, self.error = model, metadata, metadata["version"], None
        except (OSError, ValueError, KeyError, TypeError, ImportError, EOFError, AttributeError, RuntimeError, pickle.UnpicklingError) as exc:
            self.error = f"GRU unavailable: {type(exc).__name__}: {exc}"
            logger.exception("Could not load optional GRU")

    def is_ready(self):
        return self.model is not None

    def predict(self, normalized_event):
        import numpy as np
        import pandas as pd
        import torch
        context = normalized_event.get("_sequence_context", [])
        if len(context) < self.sequence_length:
            return {"unavailable": True, "reason": f"GRU warming up: needs {self.sequence_length} ordered same-host events"}
        context = context[-self.sequence_length:]
        columns = self.metadata["feature_columns"]
        if any(c not in e["features"] for e in context for c in columns):
            return {"unavailable": True, "reason": "GRU context does not match trained feature schema"}
        try:
            from .detectors import inference_frame
            frame = inference_frame([{c: e["features"][c] for c in columns} for e in context], self.preprocessor)
            encoded = self.preprocessor.transform(frame)
            encoded = encoded.toarray() if hasattr(encoded, "toarray") else encoded
            values = torch.tensor(np.asarray(encoded, dtype=np.float32)[None, :, :])
            with torch.no_grad():
                score = float(torch.sigmoid(self.model(values)).item())
            return {"detector": "gru", "model_version": self.version, "score": score * 100,
                    "confidence": None, "label": "Suspicious sequence" if score >= .5 else "Baseline sequence",
                    "evidence": [e["event_id"] for e in context],
                    "reason": "Last-event score in a same-host chronological window; uncalibrated. Online host_id must match training entity semantics."}
        except (ValueError, TypeError, RuntimeError) as exc:
            logger.warning("Incompatible GRU features: %s", exc)
            return {"unavailable": True, "reason": f"GRU incompatible features: {exc}"}

    def status(self):
        return {"name": self.name, "version": self.version, "ready": self.is_ready(),
                "reason": self.error, "metrics": self.metadata.get("metrics"), "training": self.metadata.get("training")}
