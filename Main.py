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
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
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
from triage.semantic import NAMES as SEMANTIC_FEATURES
FEATURES += SEMANTIC_FEATURES
LABELS = {"actionable": 1, "non_actionable": 0, "unknown": None, "uncertain": None}
RANDOM_SEED = 20261002
COMPILER_LOCKS = defaultdict(Lock)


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
        code = candidate.read_bytes()
        start = int(mapping.get("start", 0))
        length = int(mapping.get("length", 0))
        if start < 0 or length < 0:
            return ""
        return code[max(0, start - 300): min(len(code), start + length + 300)].decode("utf-8", errors="replace")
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
        features.update(dict.fromkeys(SEMANTIC_FEATURES, None))
        rows.append({
            "warning_id": key, "project_id": project["project_id"],
            "repo_url": project.get("repo_url", ""), "commit_sha": project["commit_sha"],
            "solc_version": solc, "slither_version": project.get("slither_version", ""),
            "detector_id": type_name, "impact": warning.get("impact", ""),
            "confidence": warning.get("confidence", ""), "element": element_name,
            "source_file": source, "source_start": start, "source_length_bytes": length,
            "description": warning.get("description", ""), "features": features,
            "source_lines": mapping.get("lines", []), "warning_locations": [{"file": (e.get("source_mapping") or {}).get("filename_relative", ""), "lines": (e.get("source_mapping") or {}).get("lines", []), "type": e.get("type", "")} for e in elements if isinstance(e, dict)], "lineage": project.get("lineage", project["project_id"]),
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
            env = dict(os.environ)
            if project.get("compiler_select"):
                env["SOLC_VERSION"] = project["solc_version"]
                with COMPILER_LOCKS[project["solc_version"]]:
                    available = subprocess.check_output(["solc-select", "versions"], text=True)
                    if not re.search(r"(?m)^"+re.escape(project["solc_version"])+r"(?:\s|$)", available):
                        subprocess.run(["solc-select", "install", project["solc_version"]], check=True, timeout=timeout)
            solc_check = subprocess.run(["solc", "--version"], cwd=root, capture_output=True,
                text=True, timeout=15, check=True, env=env)
            if not re.search(r"\b" + re.escape(str(project["solc_version"])) + r"\b", solc_check.stdout):
                raise RuntimeError("Installed solc version differs from the declared solc_version")
            target = str(project.get("target") or ".")
            command = ["slither", target, "--json", "-"]
            proc = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=timeout, check=False, env=env)
            (run / "logs" / f"{project_id}.stderr.log").write_text(proc.stderr, encoding="utf-8")
            raw = proc.stdout
            status["mode"] = "live_slither"
            import importlib.metadata as md
            project = dict(project, slither_version=md.version("slither-analyzer"))
            status["returncode"] = proc.returncode
            if not raw.strip():
                raise RuntimeError(f"Slither produced no JSON (exit code {proc.returncode})")
        data = json.loads(raw)
        if data.get("success") is False:
            raise RuntimeError("Slither reported success=false; see recorded JSON and error logs")
        json_write(run / "raw_results" / f"{project_id}.json", data)
        rows = normalise_findings(data, project)
        if status["mode"] == "live_slither":
            from triage.semantic import attach
            try:
                env = dict(env, PYTHONPATH=str(Path(__file__).resolve().parent))
                semantic = subprocess.run([sys.executable, "-m", "triage.semantic_cli", target], cwd=root, env=env, capture_output=True, text=True, timeout=timeout, check=True)
                facts = json.loads(semantic.stdout)
                json_write(run / "raw_results" / f"{project_id}.semantic.json", facts)
                attach(rows, facts, root)
                status["semantic_status"] = "analysed"
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                status["semantic_status"] = str(exc)[:500]
        from triage.corpus import positive_matches
        positive_matches(rows, project)
        status.update(status="analysed", warnings=len(rows))
        return rows, status
    except (OSError, json.JSONDecodeError, RuntimeError, ValueError, subprocess.TimeoutExpired, subprocess.CalledProcessError) as exc:
        status["error"] = str(exc)
        return [], status
    finally:
        status["elapsed_seconds"] = round(time.monotonic() - began, 6)


def attach_labels(rows: list[dict[str, Any]], path: Path | None) -> dict[str, int]:
    summary = {"actionable": 0, "non_actionable": 0, "unknown": 0, "uncertain": 0, "unlabeled": 0}
    if path is None:
        summary["actionable"] = sum(r["label"] == 1 for r in rows)
        summary["unlabeled"] = sum(r["label"] is None for r in rows)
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
            row["label_confidence"] = record.get("label_confidence", "unspecified")
            row["label_source"] = record.get("label_source", "manual")
            summary[record["label"]] += 1
    unknown_ids = set(by_id) - {r["warning_id"] for r in rows}
    if unknown_ids:
        raise ValueError(f"{len(unknown_ids)} label IDs have no matching warnings; refusing silent label loss")
    return summary


def grouped_split(rows: list[dict[str, Any]]) -> tuple[list[int], list[int], list[int]]:
    """Deterministic 60/20/20 project-disjoint split; never row-randomize."""
    rng = np.random.default_rng(RANDOM_SEED)
    groups = sorted({str(r.get("lineage", r["project_id"])) for r in rows})
    if len(groups) < 5:
        raise ValueError("At least five independently labelled projects are needed for a 60/20/20 project split")
    rng.shuffle(groups)
    n_train = max(1, int(0.6 * len(groups)))
    n_dev = max(1, int(0.2 * len(groups)))
    train, dev, test = map(set, (groups[:n_train], groups[n_train:n_train+n_dev], groups[n_train+n_dev:]))
    return tuple([i for i, row in enumerate(rows) if row.get("lineage", row["project_id"]) in g] for g in (train, dev, test))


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
    if not labeled or len({r["label"] for r in labeled}) < 2:
        return {"status": "not_run", "reason": "Both positive and negative evidence-backed labels are required"}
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
    numeric = [n for n in FEATURES if X.iloc[tr][n].notna().any()]
    preprocess = ColumnTransformer([
        ("numeric", Pipeline([("impute", SimpleImputer(strategy="median", add_indicator=True)), ("scale", StandardScaler())]), numeric),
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
    if platt.coef_[0,0] <= 0:
        raise ValueError("Validation calibration reverses or flattens ordering; no reliable ranker")
    pred = platt.predict_proba(test_margin)[:, 1]
    val_prob = platt.predict_proba(val_margin)[:, 1]
    thresholds = np.quantile(val_prob, [.25,.60,.90]).tolist()
    json_write(run / "configuration" / "priority_thresholds.json", {"low_medium":thresholds[0],"medium_high":thresholds[1],"high_critical":thresholds[2],"policy":"validation quantiles, workload bands not exploit risk guarantees"})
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
            "score": round(float(pred[i]), 8), "tier": ["Low","Medium","High","Critical"][int(np.searchsorted(thresholds,pred[i],side="right"))], "label": int(y[te[i]]),
            "baseline_severity": float(baselines["severity"][i]),
            "pre_calibration_increasing_factors": [f"{feature_names[j]}: {contributions[j]:+.5f}" for j in risk_up],
            "pre_calibration_reducing_factors": [f"{feature_names[j]}: {contributions[j]:+.5f}" for j in risk_down]})
    csv_write(run / "processed_results" / "ranked_test_warnings.csv", report)
    # A model is not persisted without its corpus/environment metadata and fitted version.
    import joblib
    joblib.dump({"model": model, "platt_calibrator": platt, "feature_names": numeric, "seed": RANDOM_SEED, "thresholds": thresholds}, run / "processed_results" / "fitted_model.joblib")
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
    parser.add_argument("--smartbugs", type=int, metavar="LIMIT", help="Acquire pinned positive-only benchmark and analyse up to LIMIT contracts")
    parser.add_argument("--benchmark-repeats", type=int, default=0, help="Repeat real warm-cache three-project timing trials for each worker count")
    parser.add_argument("--review", type=Path, help="Independent explanation review CSV")
    parser.add_argument("--catalog", type=Path, help="Audit a real annotation catalog without compiler execution")
    parser.add_argument("--workers", type=int, default=1, choices=(1,2,4), help="Parallel projects; use only for independent builds")
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args(argv)
    run = next_run_dir(args.output)
    started = time.monotonic()
    status: dict[str, Any] = {"status": "failed", "started_utc": datetime.now(timezone.utc).isoformat(), "run_dir": str(run)}
    import importlib.metadata as md
    versions = {}
    for pkg in ("numpy", "pandas", "scikit-learn", "scipy", "matplotlib", "slither-analyzer", "crytic-compile", "solc-select", "pyarrow", "joblib"):
        try: versions[pkg] = md.version(pkg)
        except md.PackageNotFoundError: versions[pkg] = None
    git = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True)
    json_write(run / "environment.json", {"python": sys.version, "platform": platform.platform(), "cpu_count": os.cpu_count(), "git_revision": git.stdout.strip() or None, "versions": versions, "seed": RANDOM_SEED})
    try:
        from triage.corpus import acquire, audit_annotations
        if args.catalog:
            from triage.reporting import catalog_report
            status["catalog"] = audit_annotations(args.catalog)
            catalog_report(status["catalog"], run)
            status["status"] = "catalog_audited"
            return 0
        if args.smartbugs is not None and args.smartbugs < 1:
            raise ValueError("--smartbugs must be positive")
        default_pilot = args.manifest == Path("config/projects.json") and json.loads(args.manifest.read_text()) == []
        projects = acquire(Path(".cache/smartbugs-curated"), args.smartbugs or 50) if args.smartbugs or default_pilot else load_manifest(args.manifest)
        if args.smartbugs or default_pilot:
            from triage.reporting import catalog_report
            status["catalog"] = audit_annotations(Path(".cache/smartbugs-curated/vulnerabilities.json"))
            catalog_report(status["catalog"], run)
        json_write(run / "configuration" / "projects.json", projects)
        if args.timeout <= 0:
            raise ValueError("--timeout must be positive")
        all_rows: list[dict[str, Any]] = []
        statuses: list[dict[str, Any]] = []
        if args.workers > 1 and not all(p.get("compiler_select") or p.get("slither_json") for p in projects):
            raise ValueError("Parallelism is limited to independent standalone benchmark targets or recorded JSON")
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            for rows, outcome in pool.map(lambda p: collect_project(p, run, args.timeout), projects):
                all_rows.extend(rows)
                statuses.append(outcome)
                json_write(run / "processed_results" / "project_status.json", statuses)
        json_write(run / "processed_results" / "project_status.json", statuses)
        status["projects"] = len(projects)
        status["workers"] = args.workers
        status["successful_projects"] = sum(s["status"] == "analysed" for s in statuses)
        status["warnings"] = len(all_rows)
        if status["successful_projects"] == 0:
            raise RuntimeError("No projects could be analysed; inspect processed_results/project_status.json")
        status["labels"] = attach_labels(all_rows, args.labels)
        csv_write(run / "processed_results" / "warnings.csv", [
            {**{k: v for k, v in row.items() if k != "features"}, **row["features"]} for row in all_rows])
        json_write(run / "processed_results" / "warnings.json", all_rows)
        import pandas as pd
        pd.DataFrame([{**{k:v for k,v in r.items() if k not in ("features","label_provenance","warning_locations","source_lines")}, **r["features"], "label_provenance":json.dumps(r["label_provenance"])} for r in all_rows]).to_parquet(run / "processed_results" / "warnings.parquet", index=False)
        status["evaluation"] = evaluate([r for r in all_rows if r.get("label_confidence") == "high"], run)
        from triage.experiments import run_experiments
        status["experiments"] = run_experiments(all_rows, run, statuses)
        from triage.review import prepare_review, score_review
        prepare_review(all_rows, run)
        if args.review: status["experiments"]["E4"] = score_review(args.review, run)
        if args.benchmark_repeats:
            from triage.benchmark import benchmark
            status["experiments"]["E6_repeated"] = benchmark(projects, run, args.timeout, args.benchmark_repeats)
        status["status"] = "complete" if status["evaluation"]["status"] == "evaluated" else "analysed_without_supervised_evaluation"
        return 0
    except (OSError, ValueError, RuntimeError, ImportError, subprocess.SubprocessError) as exc:
        status["error"] = f"{type(exc).__name__}: {str(exc)[:1500]}"
        print(status["error"], file=sys.stderr)
        return 1
    finally:
        status["duration_seconds"] = round(time.monotonic() - started, 6)
        (run / "execution_report.txt").write_text(json.dumps(status, indent=2, default=str) + "\n")
        json_write(run / "experiment_summary.json", status)
        print(f"Run artifacts: {run}")


if __name__ == "__main__":
    raise SystemExit(main())
