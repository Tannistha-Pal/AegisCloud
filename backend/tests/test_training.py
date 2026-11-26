import json

import numpy as np
import pandas as pd
import pytest

from app.detectors import ArtifactDetector
from ml.sequence import window_indices
from ml.training import Config, partition, run


def sample(rows=400):
    rng = np.random.default_rng(42)
    labels = np.array(["Benign", "Attack", "Novel", "Benign"] * (rows // 4))
    return pd.DataFrame({
        "Timestamp": pd.date_range("2026-01-01", periods=rows, freq="min", tz="UTC").astype(str),
        "Host": [f"host-{i % 3}" for i in range(rows)],
        "flow_duration": rng.uniform(0, 10, rows),
        "bytes_out": np.where(labels == "Benign", rng.uniform(100, 1000, rows), rng.uniform(10000, 20000, rows)),
        "Label": labels,
    })


def test_chronological_split_removes_duplicate_vectors_and_holds_out_before_fitting():
    df = sample()
    duplicate = df.iloc[[0]].copy()
    duplicate["Timestamp"] = "2026-02-01T00:00:00Z"
    df = pd.concat([df, duplicate], ignore_index=True)
    config = Config(data_dir="", group="Host", held_out=["Novel"])
    train, val, test, features, metadata = partition(df, config)
    assert "Novel" not in set(train.Label) | set(val.Label)
    assert "Novel" in set(test.Label)
    assert train.Timestamp.max() < val.Timestamp.min() < test.Timestamp.min()
    assert metadata["duplicates_removed"] == 1
    assert not {"Timestamp", "Host", "Label"}.intersection(features)


def test_invalid_time_does_not_silently_switch_to_random_split():
    frame = sample()
    frame.loc[0, "Timestamp"] = "invalid"
    with pytest.raises(ValueError, match="invalid timestamps"):
        partition(frame, Config(data_dir=""))
    with pytest.raises(ValueError, match="Random row splitting is disabled"):
        partition(sample(), Config(data_dir="", timestamp=None))


def test_group_split_and_windows_are_entity_and_partition_scoped():
    frame = sample()
    frame["Capture"] = [f"capture-{i % 20}" for i in range(len(frame))]
    train, val, test, _, _ = partition(frame, Config(data_dir="", timestamp=None, group="Capture"))
    assert set(train.Capture).isdisjoint(val.Capture)
    assert set(train.Capture).isdisjoint(test.Capture)
    indices = window_indices(train, "Timestamp", "Host", 3)
    for window in indices:
        rows = train.reset_index(drop=True).iloc[window]
        assert rows.Host.nunique() == 1
        assert rows.Timestamp.is_monotonic_increasing


def test_measured_training_exports_loadable_checked_artifacts(tmp_path, monkeypatch):
    data = tmp_path / "input"; data.mkdir()
    sample().to_csv(data / "synthetic.csv", index=False)
    output = tmp_path / "artifacts"
    metrics = run(Config(data_dir=str(data), output_dir=str(output), group="Host", trees=8,
                         held_out=["Novel"], dataset="SYNTHETIC SOFTWARE TEST, NOT RESEARCH"))
    assert metrics["held_out_family"]["rows"] > 0
    assert metrics["comparison"]["rules_only"]["rows"] > 0
    monkeypatch.setenv("AEGIS_TRUST_LOCAL_MODELS", "true")
    detector = ArtifactDetector(output / "random_forest")
    assert detector.is_ready(), detector.error
    result = detector.predict({"event_id": "evt-test", "features": {"flow_duration": 3.2, "bytes_out": 16000}})
    assert result["evidence"] == ["evt-test"]
    assert 0 <= result["score"] <= 100
    expected = detector.bundle["model"].predict_proba(
        detector.bundle["preprocessor"].transform(pd.DataFrame([{"flow_duration": 3.2, "bytes_out": 16000}])))[0]
    benign_index = list(detector.bundle["label_encoder"].classes_).index("Benign")
    assert result["score"] == pytest.approx((1 - expected[benign_index]) * 100)
    assert result["triggered"] == (result["score"] >= 50)
    assert detector.predict({"event_id": "evt-test", "features": {}})["unavailable"]
    artifact = output / "random_forest" / "model.joblib"
    artifact.write_bytes(b"corrupted")
    assert not ArtifactDetector(artifact.parent).is_ready()


def test_artifact_path_traversal_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_TRUST_LOCAL_MODELS", "true")
    (tmp_path / "manifest.json").write_text(json.dumps({"contract_version": "1", "artifact": "../outside.joblib"}))
    value = ArtifactDetector(tmp_path)
    assert not value.is_ready()
    assert "inside its bundle" in value.error


def test_optional_gru_training_export_and_online_inference(tmp_path, monkeypatch):
    torch = pytest.importorskip("torch", reason="Optional CPU/CUDA research dependency not installed")
    torch.set_num_threads(1)
    from app.sequence_detector import SequenceDetector
    data = tmp_path / "input"; data.mkdir()
    frame = sample()
    frame.to_csv(data / "synthetic.csv", index=False)
    output = tmp_path / "artifacts"
    result = run(Config(data_dir=str(data), output_dir=str(output), group="Host",
                        trees=8, train_sequence=True, sequence_length=3, epochs=1,
                        dataset="SYNTHETIC SOFTWARE TEST, NOT RESEARCH"))
    assert result["comparison"]["sequence_only"]["rows"] > 0
    monkeypatch.setenv("AEGIS_TRUST_LOCAL_MODELS", "true")
    detector = SequenceDetector(output / "gru")
    assert detector.is_ready(), detector.error
    context = [{"event_id": f"seq-{i}", "features": {"flow_duration": float(i + 1), "bytes_out": 1000 + i}} for i in range(3)]
    prediction = detector.predict({"event_id": "seq-2", "_sequence_context": context})
    assert prediction["evidence"] == ["seq-0", "seq-1", "seq-2"]
    assert 0 <= prediction["score"] <= 100
    assert detector.predict({"event_id": "seq-0", "_sequence_context": context[:1]})["unavailable"]


def test_llm_examples_reject_unsupported_evidence():
    from ml.llm_experiment import validate_example
    row = {"instruction": "Summarize evidence", "input": {"events": [{"event_id": "evt-known"}]},
           "output": {"claims": [{"text": "Claim for review", "event_ids": ["evt-invented"]}]}}
    with pytest.raises(ValueError, match="only supplied evidence"):
        validate_example(row)
