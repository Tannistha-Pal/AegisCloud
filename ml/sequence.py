import hashlib
from pathlib import Path

import numpy as np
import pandas as pd
import joblib

from .training import binary_metrics, dump_json


def window_indices(frame, timestamp, entity, length):
    if not timestamp or not entity or timestamp not in frame or entity not in frame:
        raise ValueError("GRU requires trustworthy timestamp and entity columns")
    if frame[entity].isna().any():
        raise ValueError("GRU entity keys must not be null")
    numbered = frame.reset_index(drop=True).copy()
    numbered["_position"] = np.arange(len(numbered))
    windows = []
    for _, group in numbered.groupby(entity, sort=True):
        positions = group.sort_values(timestamp, kind="stable")["_position"].to_numpy()
        windows.extend(positions[i:i + length] for i in range(len(positions) - length + 1))
    if not windows:
        raise ValueError("No complete entity windows in a partition. Reduce length or supply more data.")
    return np.stack(windows)


def train_gru(config, train, val, test, columns, preprocessor, benign, output):
    import torch
    from torch import nn
    from torch.utils.data import DataLoader, TensorDataset

    torch.manual_seed(config.seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(config.seed)
    if config.sequence_length < 2 or not 1 <= config.epochs <= 100:
        raise ValueError("Sequence length must be >=2 and epochs between 1 and 100")
    device = "cuda" if torch.cuda.is_available() else "cpu"
    datasets, endpoints = [], []
    width = None
    for frame in (train, val, test):
        raw = frame[columns].replace([np.inf, -np.inf], np.nan).copy()
        for col in raw.select_dtypes(exclude=np.number).columns:
            raw[col] = raw[col].map(lambda v: str(v) if pd.notna(v) else np.nan)
        x = preprocessor.transform(raw)
        if x.shape[1] > 2048:
            raise ValueError("GRU dense feature width exceeds 2048; remove identifiers/high-cardinality features")
        x = x.toarray() if hasattr(x, "toarray") else x
        indices = window_indices(frame, config.timestamp, config.group, config.sequence_length)
        labels = (~frame[config.label].str.lower().isin(benign)).to_numpy(dtype=np.float32)
        x = np.asarray(x, dtype=np.float32)
        endpoints.append(indices[:, -1])
        datasets.append((x, indices, labels[indices[:, -1]]))
        width = x.shape[1]

    class Windows(torch.utils.data.Dataset):
        def __init__(self, value):
            self.x, self.indices, self.y = value
        def __len__(self):
            return len(self.indices)
        def __getitem__(self, index):
            return torch.from_numpy(self.x[self.indices[index]]), torch.tensor(self.y[index])

    class ThreatGRU(nn.Module):
        def __init__(self, input_size):
            super().__init__()
            self.gru = nn.GRU(input_size, 64, batch_first=True)
            self.head = nn.Linear(64, 1)
        def forward(self, x):
            hidden, _ = self.gru(x)
            return self.head(hidden[:, -1]).squeeze(-1)

    model = ThreatGRU(width).to(device)
    optimizer = torch.optim.Adam(model.parameters(), lr=1e-3)
    labels = datasets[0][2]
    if len(np.unique(labels)) < 2:
        raise ValueError("GRU training windows require benign and attack labels")
    positive_weight = torch.tensor(float((labels == 0).sum() / (labels == 1).sum()), device=device)
    loss_fn = nn.BCEWithLogitsLoss(pos_weight=positive_weight)
    train_loader = DataLoader(Windows(datasets[0]), batch_size=128, shuffle=True)
    history, best, best_state = [], float("inf"), None
    for epoch in range(config.epochs):
        model.train()
        total, count = 0., 0
        for x, y in train_loader:
            optimizer.zero_grad()
            loss = loss_fn(model(x.to(device)), y.to(device))
            loss.backward()
            optimizer.step()
            total += loss.item() * len(y); count += len(y)
        model.eval()
        val_total, val_count = 0., 0
        with torch.no_grad():
            for x, y in DataLoader(Windows(datasets[1]), batch_size=128):
                val_total += loss_fn(model(x.to(device)), y.to(device)).item() * len(y); val_count += len(y)
        val_loss = val_total / val_count
        history.append({"epoch": epoch + 1, "training_loss": total / count, "validation_loss": val_loss})
        if val_loss < best:
            best, best_state = val_loss, {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
    model.load_state_dict(best_state)
    model.eval()
    scores = []
    with torch.no_grad():
        for x, _ in DataLoader(Windows(datasets[2]), batch_size=128):
            scores.extend(torch.sigmoid(model(x.to(device))).cpu().tolist())
    directory = Path(output) / "gru"
    directory.mkdir(exist_ok=True)
    artifact = directory / "weights.pt"
    torch.save(best_state, artifact)
    preprocessing_path = directory / "preprocessor.joblib"
    joblib.dump(preprocessor, preprocessing_path)
    result = binary_metrics(datasets[2][2], scores, .5)
    result.update(history=history, device=device, label_semantics="Last event in entity window",
                  online_adapter="Requires trusted exports, PyTorch and matching host_id semantics")
    dump_json(directory / "manifest.json", {"contract_version": "1", "detector": "gru", "version": "1.0.0", "artifact": "weights.pt",
        "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(), "input_size": width, "hidden_size": 64,
        "sequence_length": config.sequence_length, "feature_columns": columns, "preprocessor": "preprocessor.joblib",
        "preprocessor_sha256": hashlib.sha256(preprocessing_path.read_bytes()).hexdigest(),
        "metrics": result, "training": {"entity_column": config.group, "timestamp_column": config.timestamp},
        "status": "Optional online adapter requires torch and trusted artifacts"})
    return result, endpoints[2], np.asarray(scores)
