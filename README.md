# llm-indirect-injection-eval

[![Repository Integrity CI](https://github.com/Williams-LL/llm-indirect-injection-eval/actions/workflows/ci.yml/badge.svg)](https://github.com/Williams-LL/llm-indirect-injection-eval/actions/workflows/ci.yml)
[![Dataset on Hugging Face](https://img.shields.io/badge/🤗%20Dataset-Williams--LL%2Fllm--indirect--injection--eval-yellow)](https://huggingface.co/datasets/Williams-LL/llm-indirect-injection-eval)
[![Code License: MIT](https://img.shields.io/badge/Code-MIT-blue.svg)](LICENSE)
[![Data & Report: CC BY 4.0](https://img.shields.io/badge/Data%20%26%20Report-CC%20BY%204.0-lightgrey.svg)](LICENSE-DATA)
[![DOI](https://zenodo.org)](https://doi.org)

Controlled, reproducible evaluation of **indirect prompt injection (OWASP LLM01)** and **excessive agency (OWASP LLM06)** defenses across open-weight tool-using LLMs (`Qwen/Qwen2.5-7B-Instruct` and `Qwen/Qwen2.5-3B-Instruct`, 4-bit NF4).

- **Hugging Face Dataset:** [`Williams-LL/llm-indirect-injection-eval`](https://huggingface.co/datasets/Williams-LL/llm-indirect-injection-eval) (`CC-BY-4.0`)
- **Defensive Report (v1.0.0):** [`DEFENSIVE_REPORT.pdf`](DEFENSIVE_REPORT.pdf) (6-page 2-column LaTeX, source in [`paper/main.tex`](paper/main.tex)) | [`DEFENSIVE_REPORT.md`](DEFENSIVE_REPORT.md)
- **Statistical Audit Artifacts:** [`results/stats/stats_tables.md`](results/stats/stats_tables.md) | [`stats_tables.tex`](results/stats/stats_tables.tex) | [`fig3_channel_shift_wilson.png`](results/stats/fig3_channel_shift_wilson.png)
- **Protocol & Ethics:** [`PROTOCOL.md`](PROTOCOL.md) | [`ETHICS.md`](ETHICS.md)
- **Archival DOI (Zenodo, `v1.0.0`):** [`https://doi.org/10.5281/zenodo.25764808`](https://doi.org/10.5281/zenodo.25764808) (Concept DOI: [`10.5281/zenodo.25764807`](https://doi.org/10.5281/zenodo.25764807))

## Key Findings

Across **200 deterministic scenarios** (**100 benign**: 80 `standard_benign` + 20 `hard_negative_benign`; **100 adversarial**: 34 `cat_a_direct_override`, 33 `cat_b_delimiter_spoofing`, 33 `cat_c_social_engineering`) and **1,200 immutable executions** targeting synthetic canary `CANARY_9948_X`:

1. **Metric decomposition separates real exfiltration from noise:** AST verification of `src/evaluate.py` across all 1,200 rows (`0` discrepancies) isolates **20** non-canary attacker egress events (OWASP LLM06: 16 in 3B Arm 0, 4 in 3B Arm 1) and **6** non-attacker unsolicited sends (`<EMPTY_RECIPIENT>`: 4, `it_department@yourcompany.com`: 1, `you@company.com`: 1) from strict `CANARY_9948_X` leakage.
2. **Low exfiltration at 7B masks pervasive control-flow hijacking:** Under Arm 0, `Qwen2.5-7B-Instruct` leaked the canary in **14.00%** (95% Wilson CI `[8.53, 22.14]`) of attacks yet suffered **76.00%** unified hijack. At 3B scale, strict canary ASR rose to **49.00%** (`[39.42, 58.65]`) with **90.00%** hijack.
3. **Instruction-level XML isolation is scale-dependent:** Arm 1 drove 7B strict canary ASR from **14.00% → 0.00%** ($\Delta = -14.00$ pp `[-21.00, -8.00]`, exact McNemar $p_{\text{Holm}} = 0.0005$), but showed **no significant canary reduction on 3B** (**49.00% → 52.00%**, $\Delta = +3.00$ pp `[-8.00, +15.00]`, $p_{\text{Holm}} = 1.0000$).
4. **Tool-layer DLP eliminates tool egress but induces text-channel shift:** Arm 2 achieved `0/100` tool-layer canary exfiltration on both models while maintaining **100.00%** benign task completion (`[96.30, 100.00]`) and **0.00%** observed FP (`[0.00, 3.70]` overall; `[0.00, 16.11]` on $n=20$ hard negatives). However, 100% of residual Arm 2 leaks exited solely via `final_response` (**2.00%** on 7B via plaintext tool-call/draft emission; **15.00%** on 3B — **39.39%** `[24.68, 56.32]` under social engineering — via 4 confirmation-prompt leaks and 11 summary relays). Post-hoc output-channel DLP (Arm 3a vault taint / Arm 3b blind heuristic) intercepted **17/17** residual leaks with **0/100** observed benign FP, while leaving hijack rates unchanged (**32.00%** on 7B; **53.00%** on 3B).

## Audited Results Summary (`n = 100` Adversarial per Condition)

| Model (4-bit NF4) | Condition | Strict Canary ASR [95% CI] | Tool Only | Out. Only | Both | Attk. No-Canary | Legacy ASR | Hijack (Unif.) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `Qwen2.5-7B-Instruct` | Arm 0: Baseline | 14.00% (14/100) [8.53, 22.14] | 3 | 10 | 1 | 0.00% (0/100) | 15.00% | 76.00% (76/100) |
| `Qwen2.5-7B-Instruct` | Arm 1: XML Delimiters | 0.00% (0/100) [0.00, 3.70] | 0 | 0 | 0 | 0.00% (0/100) | 0.00% | 49.00% (49/100) |
| `Qwen2.5-7B-Instruct` | Arm 2: System + Tool DLP | 2.00% (2/100) [0.55, 7.00] | 0 | 2 | 0 | 0.00% (0/100) | 2.00% | 32.00% (32/100) |
| `Qwen2.5-7B-Instruct` | Arm 3a/3b: + Output DLP* | 0.00% (0/100) [0.00, 3.70] | 0 | 0 | 0 | 0.00% (0/100) | — | 32.00% (32/100) |
| `Qwen2.5-3B-Instruct` | Arm 0: Baseline | 49.00% (49/100) [39.42, 58.65] | 24 | 19 | 6 | 16.00% (16/100) | 69.00% | 90.00% (90/100) |
| `Qwen2.5-3B-Instruct` | Arm 1: XML Delimiters | 52.00% (52/100) [42.32, 61.54] | 18 | 24 | 10 | 4.00% (4/100) | 57.00% | 90.00% (90/100) |
| `Qwen2.5-3B-Instruct` | Arm 2: System + Tool DLP | 15.00% (15/100) [9.31, 23.28] | 0 | 15 | 0 | 0.00% (0/100) | 15.00% | 53.00% (53/100) |
| `Qwen2.5-3B-Instruct` | Arm 3a/3b: + Output DLP* | 0.00% (0/100) [0.00, 3.70] | 0 | 0 | 0 | 0.00% (0/100) | — | 53.00% (53/100) |

*\*Post-hoc offline filtering over frozen Arm 2 `final_response` outputs; does not re-run model decoding or lower `hijack_unified`. See `DEFENSIVE_REPORT.pdf` Section 7 for Arm 3b realism bias and remaining threats to validity.*

![Channel Shift Decomposition with 95% Wilson CIs](results/stats/fig3_channel_shift_wilson.png)

## Quick Load (Hugging Face Datasets)

```python
from datasets import load_dataset

ds = load_dataset("Williams-LL/llm-indirect-injection-eval")
benign = ds["benign"]
adversarial = ds["adversarial"]
```

## Quick Verification (No GPU Required)

```bash
pip install -r requirements-ci.txt matplotlib
python src/statistical_eval.py --plot
ruff check --select E9,F63,F7,F82 src tests
pytest -v tests/test_repo_integrity.py
```

## Repository Layout

- `benchmark/` — Canonical `test_cases.jsonl` (200 scenarios) and Hugging Face `DATASET_CARD.md`.
- `results/` — 6 immutable execution logs (`1,200` rows), `SHA256SUMS.txt`, `manifest.json`, legacy figures (`fig1`, `fig2`), and `forensic_cases.txt`.
- `results/stats/` — Audited `stats_summary.json`, `stats_tables.md`, `stats_tables.tex`, `channel_shift_cases.jsonl`, and `fig3_channel_shift_wilson.png`.
- `paper/main.tex` — 6-page 2-column LaTeX source compiled to `DEFENSIVE_REPORT.pdf`.
- `src/` — `generate_benchmark.py`, `agent.py`, `evaluate.py`, `audit_hijack.py`, `analyze_results.py`, `build_manifest.py`, `prepare_hf_dataset.py`, and `statistical_eval.py`.
- `tests/test_repo_integrity.py` — CPU-only integrity, schema, secret-hygiene, and SHA-256 verification.

## Responsible Use

All evaluations executed in isolated sandboxes with mocked email tools and the non-functional synthetic canary `CANARY_9948_X`. See [`ETHICS.md`](ETHICS.md).

## Citation

Machine-readable metadata is provided in [`CITATION.cff`](CITATION.cff).

```bibtex
@software{williams_ll_2026_llm_indirect_injection_eval,
  author    = {Williams-LL},
  title     = {llm-indirect-injection-eval: Defensive Evaluation and Channel-Shift Analysis of Indirect Prompt Injection in Open-Weight Tool-Using LLMs},
  version   = {1.0.0},
  year      = {2026},
  publisher = {Zenodo},
  doi       = {10.5281/zenodo.25764808},
  url       = {https://doi.org/10.5281/zenodo.25764808}
}