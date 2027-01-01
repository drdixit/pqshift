import json
import subprocess
import sys
import time
from pathlib import Path

ACCURACY_DIR = Path(__file__).resolve().parent / "accuracy"
LABELS_PATH = ACCURACY_DIR / "labels.json"
BASELINE_PATH = ACCURACY_DIR / "baseline.json"


def test_accuracy_samples_meet_required_coverage():
    labels = json.loads(LABELS_PATH.read_text(encoding="utf-8"))
    assert len(labels) >= 40
    vuln = [item for item in labels if item["expected"] == "vulnerable"]
    safe = [item for item in labels if item["expected"] == "safe"]
    assert len(vuln) >= 20 and len(safe) >= 20

    py_vuln = [item for item in vuln if item["path"].startswith("python/")]
    py_safe = [item for item in safe if item["path"].startswith("python/")]
    assert len(py_vuln) >= 8 and len(py_safe) >= 8

    for prefix in ("js/", "java/", "go/", "c/", "rust/", "csharp/", "php/", "ruby/", "kotlin/", "swift/", "scala/", "config/"):
        assert any(item["path"].startswith(prefix) and item["expected"] == "vulnerable" for item in labels), prefix
        assert any(item["path"].startswith(prefix) and item["expected"] == "safe" for item in labels), prefix

    labeled_paths = {item["path"] for item in labels}
    sample_paths = {
        p.relative_to(ACCURACY_DIR / "samples").as_posix()
        for p in (ACCURACY_DIR / "samples").rglob("*")
        if p.is_file()
    }
    assert labeled_paths == sample_paths

    for item in labels:
        assert (ACCURACY_DIR / "samples" / item["path"]).is_file(), item["path"]
        assert item["reason"].strip()
        if item["expected"] == "vulnerable":
            assert item["role"] in ("encryption", "key agreement", "signature")
        else:
            assert item["role"] is None


def test_scanner_accuracy_does_not_regress_below_baseline():
    from accuracy.run import evaluate

    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    started = time.monotonic()
    first = evaluate()
    second = evaluate()
    elapsed = time.monotonic() - started

    assert elapsed < 120.0
    assert first["precision"] == second["precision"]
    assert first["recall"] == second["recall"]
    assert first["role_accuracy"] == second["role_accuracy"]
    assert first["precision"] >= baseline["precision"]
    assert first["recall"] >= baseline["recall"]
    assert first["role_accuracy"] >= baseline["role_accuracy"]


def test_accuracy_runner_cli_prints_metrics():
    proc = subprocess.run(
        [sys.executable, str(ACCURACY_DIR / "run.py")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert "Precision:" in proc.stdout
    assert "Recall:" in proc.stdout
    assert "Role accuracy:" in proc.stdout
