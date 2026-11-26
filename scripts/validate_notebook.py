"""Execute the full updated notebook against temporary synthetic software-test data."""
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "backend"))


def main():
    import nbformat
    import numpy as np
    import pandas as pd
    from nbclient import NotebookClient

    notebook_path = ROOT / "ml" / "notebooks" / "aegiscloud_training.ipynb"
    notebook = nbformat.read(notebook_path, as_version=4)
    nbformat.validate(notebook)
    with tempfile.TemporaryDirectory(prefix="aegis-notebook-") as directory:
        temporary = Path(directory)
        data = temporary / "input"; data.mkdir()
        rng = np.random.default_rng(42)
        rows = 400
        pd.DataFrame({
            "Timestamp": pd.date_range("2026-01-01", periods=rows, freq="min", tz="UTC").astype(str),
            "flow_duration": rng.uniform(0, 10, rows),
            "bytes_out": rng.uniform(100, 100000, rows),
            "Label": ["Benign", "SyntheticAttack"] * (rows // 2),
        }).to_csv(data / "synthetic.csv", index=False)
        environment = dict(os.environ, AEGIS_TRAINING_DATA_DIR=str(data),
                           AEGIS_TRAINING_OUTPUT_DIR=str(temporary / "artifacts"), MPLBACKEND="Agg")
        # A temporary kernelspec pins execution to this project's interpreter, not a global kernel.
        from jupyter_client.kernelspec import KernelSpecManager
        from jupyter_client.manager import KernelManager
        spec = temporary / "kernel"; spec.mkdir()
        (spec / "kernel.json").write_text(json.dumps({
            "argv": [sys.executable, "-m", "ipykernel_launcher", "-f", "{connection_file}"],
            "display_name": "Aegis validation", "language": "python",
        }))
        manager = KernelSpecManager(kernel_dirs=[str(temporary)])
        manager.install_kernel_spec(str(spec), kernel_name="aegis-validation", prefix=str(temporary))
        manager.kernel_dirs.insert(0, str(temporary / "share" / "jupyter" / "kernels"))
        notebook.metadata.kernelspec = {"name": "aegis-validation", "display_name": "Aegis validation", "language": "python"}
        kernel = KernelManager(kernel_name="aegis-validation", kernel_spec_manager=manager)
        client = NotebookClient(notebook, km=kernel, timeout=180, kernel_name="aegis-validation",
                                resources={"metadata": {"path": str(ROOT)}})
        try:
            client.execute(env=environment)
        finally:
            if kernel.has_kernel:
                kernel.shutdown_kernel(now=True)
        assert (temporary / "artifacts" / "evaluation.png").exists()
        assert (temporary / "artifacts" / "random_forest" / "manifest.json").exists()
        code_cells = sum(cell.cell_type == "code" for cell in notebook.cells)
        print(json.dumps({"result": "PASS", "executed_code_cells": code_cells,
                          "dataset": "400 generated synthetic software-test rows, NOT CSE-CIC-IDS2018",
                          "optional_gpu_experiments": "Not enabled",
                          "outputs": "Temporary artifacts and kernelspec cleaned automatically"}, indent=2))


if __name__ == "__main__":
    main()
