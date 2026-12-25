import json
from pathlib import Path

import numpy as np
import pytest
from Main import audit_effort, attach_labels, grouped_split, next_run_dir, normalise_findings


def project():
    return {"project_id": "p1", "commit_sha": "abc123", "solc_version": "0.8.25"}


def finding():
    return {"results": {"detectors": [{"check": "reentrancy-eth", "impact": "High", "confidence": "Medium", "description": "test", "elements": [{"name": "f", "source_mapping": {"filename_relative": "Vault.sol", "start": 0, "length": 10}}]}]}}


def test_normalization_and_dedup():
    f = finding()
    f["results"]["detectors"].append(dict(f["results"]["detectors"][0]))
    rows = normalise_findings(f, project())
    assert len(rows) == 1
    assert rows[0]["features"]["duplicate_count"] == 2
    assert rows[0]["features"]["compiler_checked_arithmetic_heuristic"] == 1


def test_labels_require_provenance(tmp_path):
    rows = normalise_findings(finding(), project())
    path = tmp_path / "labels.json"
    path.write_text(json.dumps([{"warning_id": rows[0]["warning_id"], "label": "actionable"}]))
    with pytest.raises(ValueError):
        attach_labels(rows, path)
    path.write_text(json.dumps([{"warning_id": rows[0]["warning_id"], "label": "actionable", "provenance": "audit finding X"}]))
    assert attach_labels(rows, path)["actionable"] == 1


def test_group_split_disjoint():
    rows = [{"project_id": f"p{i}"} for i in range(10) for _ in range(2)]
    train, val, test = grouped_split(rows)
    groups = [{rows[i]["project_id"] for i in ids} for ids in (train, val, test)]
    assert not (groups[0] & groups[1] | groups[0] & groups[2] | groups[1] & groups[2])
    assert sum(map(len, (train, val, test))) == 20


def test_effort():
    assert audit_effort(np.array([1, 0, 1, 0]), np.array([.9, .8, .7, .6]), 1) == .75
    assert audit_effort(np.array([0, 0]), np.array([.9, .8]), .8) is None


def test_run_dirs_do_not_overwrite(tmp_path):
    assert next_run_dir(tmp_path).name == "test1"
    assert next_run_dir(tmp_path).name == "test2"
