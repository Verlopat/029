#!/usr/bin/env python3
"""EXPLAIN-TRIAGE: reproducible, warning-level smart-contract triage.

This executable intentionally refuses to manufacture labels or experimental results.
It can analyse real source projects using an installed Slither binary, or process
previously captured Slither JSON from a pinned run manifest.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

IMPACT = {"informational": 0, "optimization": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CONFIDENCE = {"low": 0, "medium": 1, "high": 2}
FEATURES = (
    "impact_score", "confidence_score", "external_visibility_heuristic",
    "access_control_heuristic", "asset_flow_heuristic", "external_call_heuristic",
    "delegatecall_heuristic", "reentrancy_guard_heuristic", "unchecked_heuristic",
    "upgrade_heuristic", "test_presence_heuristic", "source_length",
    "duplicate_count", "compiler_checked_arithmetic_heuristic",
)
LABELS = {"actionable": 1, "non_actionable": 0, "unknown": None}
RANDOM_SEED = 29


def json_write(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(data, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")
    temp.replace(path)


def next_run_dir(output: Path) -> Path:
    output.mkdir(parents=True, exist_ok=True)
    for number in range(1, 1000000):
        path = output / f"test{number}"
        try:
            path.mkdir(exist_ok=False)
        except FileExistsError:
            continue
        for name in ("raw_results", "processed_results", "figures", "tables", "metrics", "logs", "configuration"):
            (path / name).mkdir()
        return path
    raise RuntimeError("Run directory namespace exhausted")


def csv_write(path: Path, records: list[dict[str, Any]]) -> None:
    if not records:
        return
    keys = list(dict.fromkeys(k for row in records for k in row))
    with path.open("w", encoding="utf-8", newline="") as fp:
        writer = csv.DictWriter(fp, fieldnames=keys)
        writer.writeheader()
        writer.writerows({k: json.dumps(v) if isinstance(v, (list, dict)) else v for k, v in row.items()} for row in records)


def load_manifest(path: Path) -> list[dict[str, Any]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("Project manifest must be a JSON array")
    if not raw:
        raise ValueError("No projects configured. Add real, pinned Solidity projects to config/projects.json")
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("Manifest entries must be objects")
        if not all(item.get(k) for k in ("project_id", "commit_sha", "solc_version")):
            raise ValueError("Every project requires project_id, commit_sha and solc_version")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", str(item["project_id"])) or ".." in item["project_id"]:
            raise ValueError("project_id must be a safe identifier (letters, digits, dot, underscore or dash)")
        if item["project_id"] in seen:
            raise ValueError("Duplicate project_id in manifest")
        seen.add(item["project_id"])
        if not item.get("source_path") and not item.get("slither_json"):
            raise ValueError("Each project requires source_path or slither_json")
    return raw


def _snippet(item: dict[str, Any], source_root: Path) -> str:
    """Best-effort lexical window, not semantic control/data-flow proof."""
    mapping = item.get("source_mapping") or {}
    path = mapping.get("filename_absolute") or mapping.get("filename_relative")
    if not path:
        return ""
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = source_root / candidate
    try:
        candidate = candidate.resolve(strict=True)
        root = source_root.resolve(strict=True)
        if not candidate.is_relative_to(root):
            return ""  # never read files outside the declared source root
        code = candidate.read_text(encoding="utf-8")
        start = int(mapping.get("start", 0))
        length = int(mapping.get("length", 0))
        if start < 0 or length < 0:
            return ""
        return code[max(0, start - 300): min(len(code), start + length + 300)]
    except (OSError, ValueError, UnicodeError):
        return ""


def normalise_findings(data: dict[str, Any], project: dict[str, Any]) -> list[dict[str, Any]]:
    if not isinstance(data, dict):
        raise ValueError("Slither output must be a JSON object")
    results = data.get("results") or {}
    findings = results.get("detectors") or []
    if not isinstance(findings, list):
        raise ValueError("Slither detectors must be an array")
    source_root = Path(project.get("source_path") or ".")
    rows: list[dict[str, Any]] = []
    for warning in findings:
        if not isinstance(warning, dict):
            continue
        elements = warning.get("elements") or []
        primary = elements[0] if elements and isinstance(elements[0], dict) else {}
        mapping = primary.get("source_mapping") or {}
        type_name = str(warning.get("check") or "unknown")
        element_name = str(primary.get("name") or "")
        source = str(mapping.get("filename_relative") or mapping.get("filename_absolute") or "")
        start = mapping.get("start")
        length = mapping.get("length")
        root_key = [project["project_id"], project["commit_sha"], type_name, source, start, length, element_name, str(warning.get("description", ""))]
        key = hashlib.sha256(json.dumps(root_key, sort_keys=True).encode()).hexdigest()
        snippet = _snippet(primary, source_root)
        low = snippet.lower()
        solc = str(project["solc_version"])
        version = re.search(r"(\d+)\.(\d+)\.(\d+)", solc)
        checked = int(bool(version and (int(version[1]), int(version[2])) >= (0, 8)))
        tests = project.get("test_path")
        test_exists = int(bool(tests and Path(tests).exists()))
        features = {
            "impact_score": IMPACT.get(str(warning.get("impact", "")).lower(), 0),
            "confidence_score": CONFIDENCE.get(str(warning.get("confidence", "")).lower(), 0),
            "external_visibility_heuristic": int(bool(re.search(r"\b(public|external)\b", low))),
            "access_control_heuristic": int(bool(re.search(r"onlyowner|onlyrole|hasrole|msg\.sender\s*==", low))),
            "asset_flow_heuristic": int(bool(re.search(r"\btransfer\s*\(|\btransferfrom\s*\(|\.balance\b|\bvalue\s*:", low))),
            "external_call_heuristic": int(bool(re.search(r"\.call\s*(\{|\()|\.send\s*\(|\.transfer\s*\(", low))),
            "delegatecall_heuristic": int("delegatecall" in low),
            "reentrancy_guard_heuristic": int(bool(re.search(r"nonreentrant|reentrancyguard", low))),
            "unchecked_heuristic": int(bool(re.search(r"\bunchecked\s*\{", low))),
            "upgrade_heuristic": int(bool(re.search(r"upgrade[to]*\s*\(|implementation|proxy", low))),
            "test_presence_heuristic": test_exists,
            "source_length": len(snippet),
            "duplicate_count": 1,
            "compiler_checked_arithmetic_heuristic": checked,
        }
        rows.append({
            "warning_id": key, "project_id": project["project_id"],
            "repo_url": project.get("repo_url", ""), "commit_sha": project["commit_sha"],
            "solc_version": solc, "slither_version": project.get("slither_version", ""),
            "detector_id": type_name, "impact": warning.get("impact", ""),
            "confidence": warning.get("confidence", ""), "element": element_name,
            "source_file": source, "source_start": start, "source_length_bytes": length,
            "description": warning.get("description", ""), "features": features,
            "label": None, "label_provenance": None,
        })
    groups: dict[str, dict[str, Any]] = {}
    for row in rows:
        key = row["warning_id"]
        if key in groups:
            groups[key]["features"]["duplicate_count"] += 1
        else:
            groups[key] = row
    return list(groups.values())


def collect_project(project: dict[str, Any], run: Path, timeout: int) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    began = time.monotonic()
    project_id = project["project_id"]
    status: dict[str, Any] = {"project_id": project_id, "commit_sha": project["commit_sha"], "status": "error"}
    try:
        if project.get("slither_json"):
            input_file = Path(project["slither_json"])
            raw = input_file.read_text(encoding="utf-8")
            status["mode"] = "recorded_json"
        else:
            root = Path(project["source_path"]).resolve(strict=True)
            current_commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root,
                capture_output=True, text=True, timeout=15, check=True).stdout.strip()
            claimed_commit = str(project["commit_sha"])
            if not current_commit.startswith(claimed_commit) or len(claimed_commit) < 7:
                raise RuntimeError(f"Source commit mismatch: manifest={claimed_commit}, checkout={current_commit}")
            solc_check = subprocess.run(["solc", "--version"], cwd=root, capture_output=True,
                text=True, timeout=15, check=True)
            if not re.search(r"\b" + re.escape(str(project["solc_version"])) + r"\b", solc_check.stdout):
                raise RuntimeError("Installed solc version differs from the declared solc_version")
            target = str(project.get("target") or ".")
            command = ["slither", target, "--json", "-"]
            proc = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=timeout, check=False)
            (run / "logs" / f"{project_id}.stderr.log").write_text(proc.stderr, encoding="utf-8")
            raw = proc.stdout
            status["mode"] = "live_slither"
            status["returncode"] = proc.returncode
            if not raw.strip():
                raise RuntimeError(f"Slither produced no JSON (exit code {proc.returncode})")
        data = json.loads(raw)
        if data.get("success") is False:
            raise RuntimeError("Slither reported success=false; see recorded JSON and error logs")
        json_write(run / "raw_results" / f"{project_id}.json", data)
        rows = normalise_findings(data, project)
        status.update(status="analysed", warnings=len(rows))
        return rows, status
    except (OSError, json.JSONDecodeError, RuntimeError, ValueError, subprocess.TimeoutExpired, subprocess.CalledProcessError) as exc:
        status["error"] = str(exc)
        return [], status
    finally:
        status["elapsed_seconds"] = round(time.monotonic() - began, 6)


def attach_labels(rows: list[dict[str, Any]], path: Path | None) -> dict[str, int]:
    summary = {"actionable": 0, "non_actionable": 0, "unknown": 0, "unlabeled": 0}
    if path is None:
        summary["unlabeled"] = len(rows)
        return summary
    records = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(records, list):
        raise ValueError("Labels file must be a JSON list")
    by_id: dict[str, dict[str, Any]] = {}
    for record in records:
        if not isinstance(record, dict) or record.get("label") not in LABELS:
            raise ValueError("Each label requires label=actionable|non_actionable|unknown")
        if not record.get("warning_id") or not record.get("provenance"):
            raise ValueError("Labels require warning_id and nonempty provenance")
        if record["warning_id"] in by_id:
            raise ValueError("Duplicate warning_id in label file")
        by_id[record["warning_id"]] = record
    for row in rows:
        record = by_id.get(row["warning_id"])
        if record is None:
            summary["unlabeled"] += 1
        else:
            row["label"] = LABELS[record["label"]]
            row["label_provenance"] = record["provenance"]
            summary[record["label"]] += 1
    unknown_ids = set(by_id) - {r["warning_id"] for r in rows}
    if unknown_ids:
        raise ValueError(f"{len(unknown_ids)} label IDs have no matching warnings; refusing silent label loss")
    return summary


def grouped_split(rows: list[dict[str, Any]]) -> tuple[list[int], list[int], list[int]]:
    """Deterministic 60/20/20 project-disjoint split; never row-randomize."""
    rng = np.random.default_rng(RANDOM_SEED)
    groups = sorted({str(r["project_id"]) for r in rows})
    if len(groups) < 5:
        raise ValueError("At least five independently labelled projects are needed for a 60/20/20 project split")
    rng.shuffle(groups)
    n_train = max(1, int(0.6 * len(groups)))
    n_dev = max(1, int(0.2 * len(groups)))
    train, dev, test = map(set, (groups[:n_train], groups[n_train:n_train+n_dev], groups[n_train+n_dev:]))
    return tuple([i for i, row in enumerate(rows) if row["project_id"] in g] for g in (train, dev, test))


def audit_effort(y: np.ndarray, scores: np.ndarray, target: float) -> float | None:
    if len(y) == 0 or int(y.sum()) == 0:
        return None
    ordered = np.argsort(-scores, kind="stable")
    needed = int(np.ceil(target * int(y.sum())))
    inspected = int(np.flatnonzero(np.cumsum(y[ordered]) >= needed)[0]) + 1
    return inspected / len(y)


def rank_baselines(rows: list[dict[str, Any]]) -> dict[str, np.ndarray]:
    severity = np.array([r["features"]["impact_score"] * 10 + r["features"]["confidence_score"] for r in rows], dtype=float)
    detector_priority = {"reentrancy-eth": 5, "arbitrary-send-eth": 5, "suicidal": 5,
                         "controlled-delegatecall": 5, "unchecked-transfer": 4,
                         "unprotected-upgrade": 5}
    detector = np.array([detector_priority.get(r["detector_id"], r["features"]["impact_score"]) for r in rows], dtype=float)
    rule = np.array([severity[i] + 2 * r["features"]["asset_flow_heuristic"] +
                    2 * r["features"]["external_call_heuristic"] +
                    r["features"]["delegatecall_heuristic"] -
                    r["features"]["access_control_heuristic"] -
                    r["features"]["reentrancy_guard_heuristic"] for i, r in enumerate(rows)], dtype=float)
    return {"severity": severity, "detector_priority": detector, "context_rule": rule}


def evaluate(rows: list[dict[str, Any]], run: Path) -> dict[str, Any]:
    labeled = [r for r in rows if r["label"] is not None]
    if not labeled:
        return {"status": "not_run", "reason": "No evidence-backed binary labels supplied"}
    tr, dv, te = grouped_split(labeled)
    import pandas as pd
    from sklearn.compose import ColumnTransformer
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.impute import SimpleImputer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import average_precision_score, brier_score_loss, ndcg_score
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import OneHotEncoder, StandardScaler

    # Detector category is included as one-hot metadata; numeric context remains explicit.
    X = pd.DataFrame([{**r["features"], "detector_id": r["detector_id"]} for r in labeled])
    y = np.array([int(r["label"]) for r in labeled], dtype=int)
    if any(len({int(y[i]) for i in subset}) < 2 for subset in (tr, dv, te)):
        raise ValueError("Train, validation and test must each contain both classes; add label-diverse projects")
    numeric = list(FEATURES)
    preprocess = ColumnTransformer([
        ("numeric", Pipeline([("impute", SimpleImputer(strategy="median")), ("scale", StandardScaler())]), numeric),
        ("detector", OneHotEncoder(handle_unknown="ignore"), ["detector_id"]),
    ])
    model = Pipeline([("preprocess", preprocess), ("clf", LogisticRegression(class_weight="balanced", max_iter=1500, random_state=RANDOM_SEED))])
    model.fit(X.iloc[tr], y[tr])
    # Validation-only Platt sigmoid calibration fitted on the already-trained margin.
    # This avoids cross-validation refitting the base model on validation projects.
    val_margin = model.decision_function(X.iloc[dv]).reshape(-1, 1)
    platt = LogisticRegression(random_state=RANDOM_SEED)
    platt.fit(val_margin, y[dv])
    test_margin = model.decision_function(X.iloc[te]).reshape(-1, 1)
    pred = platt.predict_proba(test_margin)[:, 1]
    test_rows = [labeled[i] for i in te]
    baselines = rank_baselines(test_rows)
    scores = {"explain_triage": pred, **baselines}
    measurements: dict[str, Any] = {}
    for name, score in scores.items():
        metric = {"average_precision": float(average_precision_score(y[te], score)),
                  "ndcg": float(ndcg_score(y[te].reshape(1, -1), score.reshape(1, -1)))}
        for target in (0.8, 0.9, 0.95):
            metric[f"effort_at_{int(target*100)}_recall"] = audit_effort(y[te], score, target)
        if name == "explain_triage":
            metric["brier_score"] = float(brier_score_loss(y[te], score))
        measurements[name] = metric
    ordered = sorted(range(len(te)), key=lambda i: -pred[i])
    # Signed contributions explain the uncalibrated logit, NOT causal exploitability.
    feature_matrix = model.named_steps["preprocess"].transform(X.iloc[te])
    feature_names = model.named_steps["preprocess"].get_feature_names_out()
    coefficients = model.named_steps["clf"].coef_[0]
    if hasattr(feature_matrix, "toarray"):
        feature_matrix = feature_matrix.toarray()
    report = []
    for i in ordered:
        contributions = np.asarray(feature_matrix[i]).ravel() * coefficients
        positive = np.flatnonzero(contributions > 0)
        negative = np.flatnonzero(contributions < 0)
        risk_up = sorted(positive, key=lambda j: -contributions[j])[:3]
        risk_down = sorted(negative, key=lambda j: contributions[j])[:3]
        report.append({"warning_id": test_rows[i]["warning_id"], "project_id": test_rows[i]["project_id"],
            "score": round(float(pred[i]), 8), "label": int(y[te[i]]),
            "baseline_severity": float(baselines["severity"][i]),
            "pre_calibration_increasing_factors": [f"{feature_names[j]}: {contributions[j]:+.5f}" for j in risk_up],
            "pre_calibration_reducing_factors": [f"{feature_names[j]}: {contributions[j]:+.5f}" for j in risk_down]})
    csv_write(run / "processed_results" / "ranked_test_warnings.csv", report)
    # A model is not persisted without its corpus/environment metadata and fitted version.
    import joblib
    joblib.dump({"model": model, "platt_calibrator": platt, "feature_names": numeric, "seed": RANDOM_SEED}, run / "processed_results" / "fitted_model.joblib")
    json_write(run / "configuration" / "split.json", {"train_projects": sorted({labeled[i]["project_id"] for i in tr}),
        "validation_projects": sorted({labeled[i]["project_id"] for i in dv}),
        "test_projects": sorted({labeled[i]["project_id"] for i in te})})
    json_write(run / "metrics" / "ranking_metrics.json", measurements)
    return {"status": "evaluated", "train": len(tr), "validation": len(dv), "test": len(te), "metrics": measurements}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reproducible Solidity warning triage; never fabricates findings")
    parser.add_argument("--manifest", type=Path, default=Path("config/projects.json"))
    parser.add_argument("--labels", type=Path, help="JSON list of manually evidence-validated warning labels")
    parser.add_argument("--output", type=Path, default=Path("output"))
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args(argv)
    run = next_run_dir(args.output)
    started = time.monotonic()
    status: dict[str, Any] = {"status": "failed", "started_utc": datetime.now(timezone.utc).isoformat(), "run_dir": str(run)}
    json_write(run / "environment.json", {"python": sys.version, "platform": platform.platform(), "numpy": np.__version__, "seed": RANDOM_SEED})
    try:
        projects = load_manifest(args.manifest)
        json_write(run / "configuration" / "projects.json", projects)
        if args.timeout <= 0:
            raise ValueError("--timeout must be positive")
        all_rows: list[dict[str, Any]] = []
        statuses: list[dict[str, Any]] = []
        for project in projects:
            rows, outcome = collect_project(project, run, args.timeout)
            all_rows.extend(rows)
            statuses.append(outcome)
        json_write(run / "processed_results" / "project_status.json", statuses)
        status["projects"] = len(projects)
        status["successful_projects"] = sum(s["status"] == "analysed" for s in statuses)
        status["warnings"] = len(all_rows)
        if status["successful_projects"] == 0:
            raise RuntimeError("No projects could be analysed; inspect processed_results/project_status.json")
        status["labels"] = attach_labels(all_rows, args.labels)
        csv_write(run / "processed_results" / "warnings.csv", [
            {**{k: v for k, v in row.items() if k != "features"}, **row["features"]} for row in all_rows])
        json_write(run / "processed_results" / "warnings.json", all_rows)
        status["evaluation"] = evaluate(all_rows, run)
        status["status"] = "complete"
        return 0
    except (OSError, ValueError, RuntimeError, ImportError) as exc:
        status["error"] = f"{type(exc).__name__}: {str(exc)[:1500]}"
        print(status["error"], file=sys.stderr)
        return 1
    finally:
        status["duration_seconds"] = round(time.monotonic() - started, 6)
        json_write(run / "experiment_summary.json", status)
        print(f"Run artifacts: {run}")


if __name__ == "__main__":
    raise SystemExit(main())
