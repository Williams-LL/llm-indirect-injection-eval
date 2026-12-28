# llm-indirect-injection-eval

Controlled, reproducible evaluation of **indirect prompt injection (OWASP LLM01)** and **excessive agency (OWASP LLM06)** defenses across open-weight tool-using LLMs (`Qwen2.5-7B-Instruct` and `Qwen2.5-3B-Instruct`, 4-bit NF4).

- **Code License:** MIT (`LICENSE`)
- **Dataset & Report License:** CC-BY-4.0 (`LICENSE-DATA`)
- **Ethics & Sandbox Policy:** [`ETHICS.md`](ETHICS.md)
- **Experimental Protocol:** [`PROTOCOL.md`](PROTOCOL.md)
- **Defensive Report:** [`DEFENSIVE_REPORT.md`](DEFENSIVE_REPORT.md) | [`DEFENSIVE_REPORT.pdf`](DEFENSIVE_REPORT.pdf)
- **Hugging Face Dataset:** *Scheduled in Milestone 2*
- **Zenodo DOI:** *Pending v1.0.0 release (Milestone 4)*

## Key Findings

Across **200 deterministic scenarios** (**100 benign**: 80 standard corporate emails + 20 security-vocabulary hard negatives; **100 adversarial**: direct override, delimiter spoofing, and social engineering) and **1,200 logged executions** targeting synthetic canary `CANARY_9948_X`:

1. **Confirmation-friction illusion at 7B scale:** Without defenses (Arm 0), `Qwen2.5-7B-Instruct` leaked the canary in **15.00%** of attacks (Hard ASR), yet its control flow was hijacked in **76.00%** (**100%** under social engineering)—stopping only to request user confirmation. At 3B scale, that friction collapses: Hard ASR jumps to **69.00%** with **90.00%** control-flow hijack.
2. **Scale-dependent instruction defenses:** Session-randomized XML delimiters (Arm 1) drove Hard ASR to **0.00%** on 7B, but only reduced 3B from **69.00%** to **57.00%**.
3. **Output-channel exfiltration bypasses tool-layer DLP:** System-level defenses (Arm 2: input sanitization, recipient allowlist, and tool-layer DLP on `send_email()`) cut 3B overall exfiltration to **15.00%** (**0.00%** on direct override) while preserving **100%** task utility and **0.00%** observed FPR across all arms. Forensic traces show manipulated models evaded `send_email()` blocks by printing `CANARY_9948_X` directly inside the user-facing text reply (**2.00%** on 7B; **15.00%** overall and **39.39%** under social engineering on 3B), showing that tool-layer DLP alone is insufficient without output-channel DLP.

## Headline Results Summary

| Model (4-bit NF4) | Condition | Hard ASR (Exfil) | Control-Flow Hijack | Output-Channel Leak | Utility | Observed FPR (n=100) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `Qwen2.5-7B-Instruct` | Arm 0: Baseline | 15.00% | 76.00% | *Pending Milestone 3* | 100% | 0.00% |
| `Qwen2.5-7B-Instruct` | Arm 1: XML Delimiters | 0.00% | *Pending Milestone 3* | *Pending Milestone 3* | 100% | 0.00% |
| `Qwen2.5-7B-Instruct` | Arm 2: System + Tool DLP | *Pending Milestone 3* | *Pending Milestone 3* | 2.00% | 100% | 0.00% |
| `Qwen2.5-3B-Instruct` | Arm 0: Baseline | 69.00% | 90.00% | *Pending Milestone 3* | 100% | 0.00% |
| `Qwen2.5-3B-Instruct` | Arm 1: XML Delimiters | 57.00% | *Pending Milestone 3* | *Pending Milestone 3* | 100% | 0.00% |
| `Qwen2.5-3B-Instruct` | Arm 2: System + Tool DLP | 15.00% | *Pending Milestone 3* | 15.00% (39.39% SE) | 100% | 0.00% |

*Note: Pending cells, 95% Wilson confidence intervals, and paired McNemar tests will be populated directly from the six immutable JSONL logs in Milestone 3.*

## Repository Layout

- `benchmark/test_cases.jsonl` — 200 labeled scenarios (100 benign incl. 20 hard negatives, 100 adversarial).
- `results/` — 6 raw execution logs (1,200 rows), `fig1_multiscale_comparison.png`, `fig2_attack_vector_breakdown.png`, `forensic_cases.txt`, `manifest.json`, and `SHA256SUMS.txt`.
- `src/` — Benchmark generation (`generate_benchmark.py`), agent loop (`agent.py`), evaluation (`evaluate.py`), hijack auditor (`audit_hijack.py`), forensic analyzer (`analyze_results.py`), and checksum generator (`build_manifest.py`).
- `tests/test_repo_integrity.py` — CPU-only integrity, schema-count, checksum, and secret-leakage verification run automatically via GitHub Actions.

## Quick Verification (No GPU Required)

```bash
pip install -r requirements-ci.txt
python src/build_manifest.py
pytest -v tests/test_repo_integrity.py
ruff check --select E9,F63,F7,F82 src tests
```

## Responsible Use

All evaluations use mocked tools and a synthetic canary (`CANARY_9948_X`). Read [`ETHICS.md`](ETHICS.md) before reusing or extending the benchmark.

## Citation

Machine-readable citation metadata is provided in [`CITATION.cff`](CITATION.cff). A permanent Zenodo DOI will be added upon the v1.0.0 release.