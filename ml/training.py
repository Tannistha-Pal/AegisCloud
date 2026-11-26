import argparse
import hashlib
import json
import platform
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    average_precision_score, classification_report, confusion_matrix, f1_score,
    precision_recall_curve, roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, OneHotEncoder, StandardScaler


@dataclass
class Config:
    data_dir: str
    output_dir: str = "ml/artifacts"
    label: str = "Label"
    timestamp: str | None = "Timestamp"
    group: str | None = None
    max_rows: int = 50_000
    seed: int = 42
    drop_columns: list[str] = field(default_factory=list)
    held_out: list[str] = field(default_factory=list)
    benign_labels: list[str] = field(default_factory=lambda: ["benign", "normal"])
    dataset: str = "CSE-CIC-IDS2018 (user-supplied; not independently verified)"
    trees: int = 250
    train_sequence: bool = False
    sequence_length: int = 20
    epochs: int = 5


def dump_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, allow_nan=False), encoding="utf-8")


def inspect_files(config):
    frames, remaining, files = [], config.max_rows, []
    if not 100 <= remaining <= 1_000_000:
        raise ValueError("max_rows must be between 100 and 1,000,000")
    for path in sorted(Path(config.data_dir).glob("*.csv")):
        frame = pd.read_csv(path, nrows=remaining, low_memory=False)
        frame.columns = frame.columns.str.strip()
        if frame.columns.duplicated().any():
            raise ValueError(f"Duplicate columns in {path.name}")
        if frames and set(frame.columns) != set(frames[0].columns):
            raise ValueError(f"Schema mismatch in {path.name}; map schemas explicitly before combining")
        frames.append(frame)
        files.append({"file": path.name, "rows": len(frame)})
        remaining -= len(frame)
        if remaining <= 0:
            break
    if not frames:
        raise FileNotFoundError("No user-supplied CSV files found")
    raw = pd.concat(frames, ignore_index=True)
    return raw, {
        "files": files, "rows": len(raw), "types": raw.dtypes.astype(str).to_dict(),
        "missing": raw.isna().sum().astype(int).to_dict(), "exact_duplicates": int(raw.duplicated().sum()),
    }


def partition(raw, config):
    if config.label not in raw:
        raise ValueError(f"Label column {config.label!r} missing. Inspect and configure schema.")
    df = raw.dropna(subset=[config.label]).copy()
    df[config.label] = df[config.label].astype(str).str.strip()
    df = df[df[config.label] != ""]
    reserved = [config.label, config.timestamp, config.group, *config.drop_columns]
    features = [c for c in df.columns if c not in reserved]
    if not features:
        raise ValueError("No feature columns remain")
    # Remove repeated feature vectors globally before splitting, independent of labels and IDs.
    duplicated = df.duplicated(subset=features)
    removed = int(duplicated.sum())
    df = df.loc[~duplicated].copy()
    if len(df) < 100:
        raise ValueError("Fewer than 100 unique usable rows after de-duplication")
    if config.timestamp:
        if config.timestamp not in df:
            raise ValueError("Configured timestamp column missing; configure a group split explicitly instead")
        parsed = pd.to_datetime(df[config.timestamp], errors="coerce", utc=True, format="mixed", dayfirst=True)
        if parsed.isna().any():
            raise ValueError(f"{int(parsed.isna().sum())} invalid timestamps. Clean or explicitly configure a defensible group split.")
        df[config.timestamp] = parsed
        df = df.sort_values(config.timestamp, kind="stable").reset_index(drop=True)
        times = df[config.timestamp].drop_duplicates().sort_values().tolist()
        if len(times) < 10:
            raise ValueError("Insufficient unique timestamps for chronological evaluation")
        t1, t2 = times[int(len(times) * .70)], times[int(len(times) * .85)]
        train = df[df[config.timestamp] < t1].copy()
        val = df[(df[config.timestamp] >= t1) & (df[config.timestamp] < t2)].copy()
        test = df[df[config.timestamp] >= t2].copy()
        method = "chronological; equal timestamps never cross partitions; globally unique feature vectors"
    elif config.group:
        if config.group not in df or df[config.group].isna().any() or df[config.group].nunique() < 7:
            raise ValueError("Group split requires at least 7 non-null groups")
        splitter = GroupShuffleSplit(n_splits=1, test_size=.30, random_state=config.seed)
        train_idx, tail_idx = next(splitter.split(df, groups=df[config.group]))
        train, tail = df.iloc[train_idx].copy(), df.iloc[tail_idx].copy()
        splitter = GroupShuffleSplit(n_splits=1, test_size=.5, random_state=config.seed)
        val_idx, test_idx = next(splitter.split(tail, groups=tail[config.group]))
        val, test = tail.iloc[val_idx].copy(), tail.iloc[test_idx].copy()
        method = "capture/entity group-disjoint; globally unique feature vectors"
    else:
        raise ValueError("A trustworthy timestamp or capture/entity group is required. Random row splitting is disabled.")
    held = set(config.held_out)
    train = train[~train[config.label].isin(held)].copy()
    tuning = val[~val[config.label].isin(held)].copy()
    if min(len(train), len(tuning), len(test)) == 0:
        raise ValueError("A partition is empty after splitting/holdout")
    return train, tuning, test, features, {
        "method": method, "duplicates_removed": removed, "train_rows": len(train),
        "validation_rows": len(tuning), "test_rows": len(test),
        "held_out_excluded_from_training_and_tuning": sorted(held),
        "feature_exclusions": {c: ("label" if c == config.label else "time/group/explicit identifier exclusion") for c in reserved if c},
    }


def frames_and_preprocessor(train, val, test, columns):
    frames = [d[columns].replace([np.inf, -np.inf], np.nan).copy() for d in (train, val, test)]
    numeric = frames[0].select_dtypes(include=np.number).columns.tolist()
    categorical = [c for c in columns if c not in numeric]
    for frame in frames:
        for col in categorical:
            frame[col] = frame[col].map(lambda v: str(v) if pd.notna(v) else np.nan)
    preprocessor = ColumnTransformer([
        ("numeric", Pipeline([("imputer", SimpleImputer(strategy="median", keep_empty_features=True)), ("scaler", StandardScaler())]), numeric),
        ("categorical", Pipeline([("imputer", SimpleImputer(strategy="most_frequent", keep_empty_features=True)),
                                  ("encoder", OneHotEncoder(handle_unknown="ignore", min_frequency=5))]), categorical),
    ])
    encoded = [preprocessor.fit_transform(frames[0]), preprocessor.transform(frames[1]), preprocessor.transform(frames[2])]
    return frames, preprocessor, encoded


def binary_metrics(truth, scores, threshold):
    truth = np.asarray(truth, dtype=int)
    scores = np.asarray(scores, dtype=float)
    predicted = scores >= threshold
    tn, fp, fn, tp = confusion_matrix(truth, predicted, labels=[0, 1]).ravel()
    both = len(np.unique(truth)) == 2
    precision, recall, pr_thresholds = precision_recall_curve(truth, scores) if both else ([], [], [])
    return {
        "rows": len(truth), "threshold": float(threshold),
        "classification": classification_report(truth, predicted, labels=[0, 1], target_names=["benign", "attack"], output_dict=True, zero_division=0),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "false_positive_rate": float(fp / (fp + tn)) if fp + tn else None,
        "false_negative_rate": float(fn / (fn + tp)) if fn + tp else None,
        "roc_auc": float(roc_auc_score(truth, scores)) if both else None,
        "pr_auc_average_precision": float(average_precision_score(truth, scores)) if both else None,
        "pr_curve": {"precision": list(map(float, precision)), "recall": list(map(float, recall)), "thresholds": list(map(float, pr_thresholds))},
        "auc_limitation": None if both else "AUC unavailable: this partition contains only one binary class",
    }


def export_bundle(root, name, bundle, metrics, training, labels=None):
    directory = Path(root) / name
    directory.mkdir(parents=True, exist_ok=True)
    artifact = directory / "model.joblib"
    joblib.dump(bundle, artifact)
    load_start = time.perf_counter()
    joblib.load(artifact)
    metrics["artifact_load_seconds"] = time.perf_counter() - load_start
    manifest = {
        "contract_version": "1", "detector": name, "version": "1.0.0",
        "artifact": artifact.name, "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
        "feature_columns": bundle["feature_columns"], "label_classes": labels or [],
        "training": training, "metrics": metrics,
        "created_utc": datetime.now(timezone.utc).isoformat(),
    }
    dump_json(directory / "manifest.json", manifest)
    return manifest


def rule_scores(frame):
    keys = {"failed_attempts", "bytes_out", "unique_ports", "suspicious_process"}
    if not keys.intersection(frame.columns):
        return None
    def numeric(key):
        return pd.to_numeric(frame[key], errors="coerce").fillna(0).to_numpy() if key in frame else np.zeros(len(frame))
    return np.maximum.reduce([
        (numeric("failed_attempts") >= 8) * .78, (numeric("bytes_out") >= 50_000_000) * .88,
        (numeric("unique_ports") >= 30) * .74, (numeric("suspicious_process") == 1) * .90,
    ])


def run(config: Config):
    np.random.seed(config.seed)
    output = Path(config.output_dir)
    output.mkdir(parents=True, exist_ok=True)
    raw, quality = inspect_files(config)
    train, val, test, columns, split = partition(raw, config)
    frames, preprocessor, (xtr, xva, xte) = frames_and_preprocessor(train, val, test, columns)
    encoder = LabelEncoder().fit(train[config.label])
    if len(encoder.classes_) < 2:
        raise ValueError("Supervised training needs at least two training classes; choose a different time/capture split")
    model = RandomForestClassifier(n_estimators=config.trees, min_samples_leaf=2, class_weight="balanced_subsample",
                                   random_state=config.seed, n_jobs=-1)
    fit_started = time.perf_counter()
    model.fit(xtr, encoder.transform(train[config.label]))
    fit_seconds = time.perf_counter() - fit_started
    start = time.perf_counter()
    probabilities = model.predict_proba(xte)
    inference_seconds = time.perf_counter() - start
    predicted = encoder.inverse_transform(model.classes_[np.argmax(probabilities, axis=1)])
    labels = sorted(set(train[config.label]) | set(test[config.label]))
    benign = {n.lower() for n in config.benign_labels}
    benign_columns = [i for i, label in enumerate(encoder.classes_) if label.lower() in benign]
    if not benign_columns:
        raise ValueError("No configured benign label in training data")
    attack_probability = 1 - probabilities[:, benign_columns].sum(axis=1)
    ytest = (~test[config.label].str.lower().isin(benign)).astype(int).to_numpy()
    supervised = {
        "classification": classification_report(test[config.label], predicted, labels=labels, output_dict=True, zero_division=0),
        "labels": labels, "confusion_matrix": confusion_matrix(test[config.label], predicted, labels=labels).tolist(),
        "macro_f1": float(f1_score(test[config.label], predicted, labels=labels, average="macro", zero_division=0)),
        "binary": binary_metrics(ytest, attack_probability, .5),
        "batch_inference_seconds": inference_seconds, "rows_per_second": len(test) / max(inference_seconds, 1e-9),
        "mean_seconds_per_row": inference_seconds / len(test), "fit_seconds": fit_seconds,
    }
    training = {"config": asdict(config), "split": split, "hardware": platform.platform(),
                "versions": {"numpy": np.__version__, "pandas": pd.__version__, "sklearn": __import__("sklearn").__version__}}
    export_bundle(output, "random_forest", {
        "model": model, "preprocessor": preprocessor, "feature_columns": columns, "label_encoder": encoder,
    }, supervised, training, list(encoder.classes_))
    benign_train = train[config.label].str.lower().isin(benign).to_numpy()
    benign_val = val[config.label].str.lower().isin(benign).to_numpy()
    if benign_train.sum() < 20 or benign_val.sum() < 5:
        raise ValueError("Isolation Forest requires >=20 benign training and >=5 benign validation observations")
    iso = IsolationForest(n_estimators=config.trees, contamination="auto", random_state=config.seed, n_jobs=-1)
    iso.fit(xtr[benign_train])
    validation_scores = -iso.score_samples(xva)
    threshold = float(np.quantile(validation_scores[benign_val], .95))
    calibration = -iso.score_samples(xtr[benign_train])
    bounds = [float(np.quantile(calibration, .01)), float(np.quantile(calibration, .99))]
    start = time.perf_counter()
    anomaly_scores = -iso.score_samples(xte)
    anomaly_seconds = time.perf_counter() - start
    anomaly = binary_metrics(ytest, anomaly_scores, threshold)
    anomaly["batch_inference_seconds"] = anomaly_seconds
    anomaly["calibration"] = "Threshold: 95th percentile of benign validation scores. Display bounds: benign training 1st/99th percentiles; never test min/max."
    export_bundle(output, "isolation_forest", {
        "model": iso, "preprocessor": preprocessor, "feature_columns": columns,
        "threshold": threshold, "score_bounds": bounds,
    }, anomaly, training)
    novel_mask = test[config.label].isin(config.held_out).to_numpy()
    novel_scope = novel_mask | (ytest == 0)
    novelty = binary_metrics(ytest[novel_scope], anomaly_scores[novel_scope], threshold) if novel_mask.any() else {
        "status": "not measured", "reason": "No configured held-out attack family present in test partition"}
    sequence = {"status": "not run", "reason": "Enable train_sequence with a trustworthy time and entity column"}
    common_indices = np.arange(len(test))
    sequence_scores = None
    if config.train_sequence:
        from .sequence import train_gru
        sequence, common_indices, sequence_scores = train_gru(config, train, val, test, columns, preprocessor, benign, output)
    rule = rule_scores(frames[2])
    compare = {
        "scope": "Identical test rows (GRU window endpoints if enabled)", "rows": len(common_indices),
        "supervised_only": binary_metrics(ytest[common_indices], attack_probability[common_indices], .5),
        "anomaly_only": binary_metrics(ytest[common_indices], anomaly_scores[common_indices], threshold),
        "rules_only": binary_metrics(ytest[common_indices], rule[common_indices], .5) if rule is not None else {
            "status": "unavailable", "reason": "Dataset lacks explicitly normalized rule input features; no semantic mapping is invented"},
    }
    anomaly_binary = (anomaly_scores >= threshold).astype(float)
    hybrid = np.maximum(attack_probability, anomaly_binary)
    if rule is not None:
        hybrid = np.maximum(hybrid, rule)
    if sequence_scores is not None:
        compare["sequence_only"] = binary_metrics(ytest[common_indices], sequence_scores, .5)
        hybrid[common_indices] = np.maximum(hybrid[common_indices], sequence_scores)
    compare["hybrid"] = binary_metrics(ytest[common_indices], hybrid[common_indices], .5)
    compare["limitations"] = "Hybrid max/OR is an uncalibrated baseline. Rules comparison unavailable without explicit equivalent features. No zero-day claim."
    results = {"quality": quality, "training": training, "supervised": supervised, "anomaly": anomaly,
               "held_out_family": novelty, "sequence": sequence, "comparison": compare}
    dump_json(output / "evaluation_metrics.json", results)
    pd.DataFrame([{ "track": name, "macro_f1": value.get("classification", {}).get("macro avg", {}).get("f1-score"),
                    "fpr": value.get("false_positive_rate"), "fnr": value.get("false_negative_rate"), "pr_auc": value.get("pr_auc_average_precision")}
                  for name, value in compare.items() if isinstance(value, dict)]).to_csv(output / "comparison.csv", index=False)
    (output / "MODEL_CARD.md").write_text(
        "# Local research model card\n\n"
        f"Dataset: {config.dataset}. Not verified by this software.\n\n"
        f"Split: {split['method']}. Training-only preprocessing; class-weighted RF. "
        "Exact feature-vector duplicates are removed globally; near-duplicates and capture-specific leakage may remain. "
        "Review identifiers manually with drop_columns. Ordered input features must match normalized event.features exactly.\n\n"
        "Intended use: offline research and analyst triage, not autonomous containment, attribution or guaranteed zero-day detection. "
        "Scores are not calibrated probabilities. Old datasets, time confounding, sampling and domain shift limit generalization. "
        "Held-out labels are excluded from both fitting and threshold tuning. The OR hybrid can increase false positives.\n\n"
        "See evaluation_metrics.json for measured outcomes and platform metadata. No dataset or claim of production performance is included.\n",
        encoding="utf-8",
    )
    return results


def main():
    parser = argparse.ArgumentParser(description="Leakage-aware AegisCloud offline training")
    parser.add_argument("--config", required=True, help="JSON configuration file")
    args = parser.parse_args()
    config = Config(**json.loads(Path(args.config).read_text(encoding="utf-8")))
    result = run(config)
    print(json.dumps({"macro_f1": result["supervised"]["macro_f1"], "split": result["training"]["split"]}, indent=2))


if __name__ == "__main__":
    main()
