# EXPLAIN-TRIAGE

Warning-level contextual triage for Solidity static-analysis results. The system estimates empirical actionability from evidence-backed labels; it neither proves exploitability nor suppresses low-ranked warnings.

## Quick start (Ubuntu, Python 3.12)

```bash
python3 --version
pip3 --version
git --version
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements-analysis.txt
python3 Main.py
```

The default empty `config/projects.json` selects a deterministic 50-contract, category-interleaved pilot from SmartBugs Curated pinned at `230e649123477eff332742a59a1c7cc6dc286cab`. On first execution the corpus is cloned and required Solidity compiler binaries are installed via solc-select. `--smartbugs 143` selects the entire catalog; `--catalog /path/to/vulnerabilities.json` audits the catalog without compiling. Cached sources are checked against the exact revision and tracked-file cleanliness. Only use trusted source/build inputs. The corpus repository has an Apache-2.0 license; individual original source terms must be checked before redistribution.

The SmartBugs records are positive vulnerability annotations, **not an exhaustive disposition of analyzer warnings**. Exact category/line matches are candidate positive labels; unmatched findings remain unknown. Compiler compatibility failures remain visible. No real negative warning-level labels are supplied by the catalog, so supervised experiments explicitly remain blocked until both classes have validated evidence. The pilot is not SC-TriageBench, and contracts from one upstream lineage must not cross partitions.

## Custom corpus

Set `config/projects.json` to an array of records with `project_id`, `commit_sha`, `solc_version`, `source_path`, optional `target`, `repo_url`, `lineage`, and `license`. For recorded output set `slither_json` to a saved Slither JSON rather than running Slither. Use a unique `lineage` for each independent repository family and the same lineage for all revisions/clones of that family. The runner checks live source revision and compiler version, captures diagnostics, and applies a timeout. It extracts function-level SlithIR/CFG reachability, internal calls, state writes, external calls, value flows and taint indicators when available. Lexical indicators remain separately named `_heuristic`; a modifier name is not proof of access restriction. Missing semantic facts stay missing, not false. Recorded output alone does not provide semantic facts.

Run once to generate warning IDs and an annotation template. Supply `--labels labels.json` where each record contains `warning_id`, `label` (`actionable`, `non_actionable`, `unknown`, `uncertain`), `label_confidence` (`high`, `medium`, `low`), `label_source` and `provenance`. Do not infer negative labels from benchmark silence; independent review and patch/audit evidence are required. High confidence labels are used for the primary analysis. At least five independent lineages and both classes in all three partitions are required. Optional `--review independent.csv` accepts two distinct reviewers' completed explanation ratings (use the exported template).

## Outputs and evaluation

Every `python3 Main.py` invocation creates a new `output/testN/` with raw JSON, semantic facts, normalized CSV/JSON/Parquet, project disposition, environment, timings, configuration, tables, figures and experiment status. E1 compares the logistic ranker against fixed severity, category, rule, random and nonlinear scores with project metrics and paired bootstrap/permutation/Holm statistics. E2 measures available group ablations; E3 reports compiler subgroups and held-detector tests; E7 reports label policies. E4 requires actual independent reviewer evidence; E5 optional cross-tool comparison is not executed; E6 records live single-pass timings but is not a full repeated scaling suite. E2/E3/E7 are explicitly partial where conditions remain absent. The catalog figures describe upstream annotations rather than predictive performance. Model serialization is a trusted-local artifact only; never deserialize an untrusted joblib file.

## Project structure

- `Main.py`: orchestration, normalization, label ingestion, training and explanations.
- `triage/corpus.py`: pinned acquisition, metadata audit and conservative matching.
- `triage/semantic.py`: IR/CFG feature extraction.
- `triage/experiments.py`: ranking metrics, comparisons, uncertainty and ablations.
- `triage/review.py`: review templates and analysis.
- `triage/reporting.py`: catalog charts and tables.
- `tests/`: regression tests with explicitly synthetic fixtures.

## Tests and troubleshooting

```bash
python3 -m pip install pytest
python3 -m pytest -q
```

Check `output/testN/experiment_summary.json` and `processed_results/project_status.json` for attrition and blocked conditions. Legacy compilers and third-party build systems may fail; do not silently substitute compiler versions. Use the organization's trusted CA bundle for corporate network proxies rather than disabling TLS. For a fully labelled experiment, record source/tool versions, exact labels and reviewer evidence, lineage assignments, split and all raw artifacts. Current pilot does not establish ranking superiority, calibration quality, cross-tool validity, or Q1 readiness.

Use `--workers 4` for independent benchmark targets. To run repeated warm-cache tests, use `python3 Main.py --smartbugs 3 --benchmark-repeats 10`; this measures 30 actual three-contract jobs across 1, 2 and 4 workers. Parent-process resource measures are not whole-system measures; operating-system file cache is uncontrolled.
