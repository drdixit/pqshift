"""Run the scanner accuracy benchmark against tests/accuracy/labels.json."""

from __future__ import annotations

import json
from pathlib import Path

from pqshift import config, scanner

HERE = Path(__file__).resolve().parent
SAMPLES_DIR = HERE / "samples"
LABELS_PATH = HERE / "labels.json"


def evaluate() -> dict:
    labels = json.loads(LABELS_PATH.read_text(encoding="utf-8"))
    folders = tuple(sorted(p.name for p in SAMPLES_DIR.iterdir() if p.is_dir()))
    project = config.Project(
        root=SAMPLES_DIR,
        source=folders,
        test_command=(),
        policy=config.Policy(),
        assets={},
        name="accuracy-samples",
    )
    report = scanner.survey(project)
    flagged = {site.path: site for site in report.sites if not site.legacy_only}

    tp = fp = fn = tn = role_ok = 0
    misses: list[dict] = []

    for item in labels:
        path = item["path"]
        expected_vuln = item["expected"] == "vulnerable"
        site = flagged.get(path)
        predicted_vuln = site is not None

        if expected_vuln and predicted_vuln:
            tp += 1
            actual_roles = sorted(site.roles)
            if actual_roles == [item["role"]]:
                role_ok += 1
            else:
                misses.append(
                    {
                        "kind": "role_mismatch",
                        "path": path,
                        "expected_role": item["role"],
                        "actual_roles": actual_roles,
                        "reason": item["reason"],
                    }
                )
        elif expected_vuln and not predicted_vuln:
            fn += 1
            misses.append(
                {
                    "kind": "false_negative",
                    "path": path,
                    "expected_role": item["role"],
                    "actual_roles": [],
                    "reason": item["reason"],
                }
            )
        elif not expected_vuln and predicted_vuln:
            fp += 1
            misses.append(
                {
                    "kind": "false_positive",
                    "path": path,
                    "expected_role": None,
                    "actual_roles": sorted(site.roles),
                    "reason": item["reason"],
                }
            )
        else:
            tn += 1

    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    role_accuracy = round(role_ok / tp, 4) if tp else 0.0

    return {
        "total": len(labels),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "role_ok": role_ok,
        "precision": precision,
        "recall": recall,
        "role_accuracy": role_accuracy,
        "misses": misses,
    }


def main() -> int:
    result = evaluate()
    print(f"Samples: {result['total']} (TP={result['tp']}, FP={result['fp']}, FN={result['fn']}, TN={result['tn']})")
    print(f"Precision: {result['precision']:.4f}")
    print(f"Recall: {result['recall']:.4f}")
    print(f"Role accuracy: {result['role_accuracy']:.4f} ({result['role_ok']}/{result['tp']})")
    if result["misses"]:
        print("Misses:")
        for miss in result["misses"]:
            print(f"  - [{miss['kind']}] {miss['path']} (expected={miss['expected_role']}, actual={miss['actual_roles']}): {miss['reason']}")
    else:
        print("Misses: none")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
