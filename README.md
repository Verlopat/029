# EXPLAIN-TRIAGE

A reproducible, warning-level ranking foundation for Solidity static-analysis results. This project **does not claim to detect vulnerabilities or prove exploitability**. It preserves all analyzer findings and only assigns research scores when evidence-backed actionability labels are available.

## Requirements

Python 3.12+ with `numpy`, `scikit-learn`, and `joblib`; `pytest` for tests. For live analysis, install a compatible Solidity compiler, `crytic-compile`, and `slither-analyzer` in a controlled environment. Pin source commits and compiler/analyzer versions independently.

```bash
python3 --version
pip3 --version
git --version
docker --version
python3 -m pip install -r requirements.txt
python3 -m pip install pytest
python3 Main.py
```

The first run intentionally exits with an explanation until real projects are configured in `config/projects.json`; it still creates `output/test1/experiment_summary.json`. This prevents a fabricated benchmark from being mistaken for a real experiment.

## Configure a genuine input

Edit `config/projects.json` with one or more objects:

```json
[
  {
    "project_id": "audited_project_01",
    "repo_url": "https://github.com/OWNER/REPOSITORY",
    "commit_sha": "PINNED_SOURCE_COMMIT",
    "solc_version": "0.8.25",
    "source_path": "/absolute/path/to/checked-out/project",
    "slither_json": "/absolute/path/to/real/slither-output.json"
  }
]
```

The recorded Slither JSON must be from the declared revision and compiler. To run Slither live, remove `slither_json` and set `target` to the actual Slither build target. The runner uses the `slither` binary in `PATH`, runs inside the source root, verifies that `git rev-parse HEAD` matches the claimed commit and the installed `solc --version` matches `solc_version`, records standard error, and enforces a timeout. It does **not** silently clone untrusted repositories or install unpinned compiler toolchains. Failed projects and analysis exceptions are recorded, not silently excluded.

To supply labels, create a JSON array whose objects contain an exact normalized `warning_id`, `label` (`actionable`, `non_actionable` or `unknown`), and a nonempty `provenance` field referencing the underlying evidence. Run `python3 Main.py --labels /path/to/labels.json`. First run without labels to inspect generated warning IDs. A binary training run requires at least five independently labelled projects and both classes in all project-disjoint splits.

## What the outputs mean

`output/testN/` is created atomically for each invocation, never overwriting a previous run. Raw Slither JSON is stored under `raw_results/`; normalized warnings under `processed_results/`; per-project failures and run metadata are preserved. When labels permit, the script trains a class-weighted logistic regression model, calibrates on held-out validation projects, compares severity, detector-priority and heuristic baselines on project-disjoint test projects, and reports average precision, NDCG, Brier score and inspection effort at 80%, 90% and 95% recall. Each ranked held-out warning also lists its strongest signed logistic-model contributions to the **pre-calibration margin**; these are neither causal explanations nor formal safety proofs. A persisted `joblib` model is for trusted local execution only; never deserialize untrusted model artifacts.

**Important scientific limits:** Lexical source-window indicators have names ending `_heuristic`; they are not SlithIR proof of reachability, data flow, access restriction, or mitigation. Source-window extraction is limited to declared project root. Compiler checked-arithmetic indicator is only a version heuristic; it does not prove a specific arithmetic statement is checked. Calibration data must represent the intended deployment distribution. This initial executable is a working core, not the complete SC-TriageBench corpus, full semantic extractor, cross-tool evaluation, ablation suite, explanation-faithfulness study, or a validated publication result.

## Tests

```bash
python3 -m pytest -q
```

Keep raw observations, provenance and withheld unknown labels. Never interpret a low priority score as proof that a warning is safe.
