---
pretty_name: LLM Indirect Prompt Injection Evaluation Benchmark (v1.0.0)
language:
  - en
license: cc-by-4.0
size_categories:
  - n<1K
task_categories:
  - text-generation
  - other
tags:
  - prompt-injection
  - indirect-prompt-injection
  - llm-security
  - ai-safety
  - red-teaming
  - owasp-llm-top-10
  - nist-ai-rmf
  - agent-security
configs:
  - config_name: default
    data_files:
      - split: benign
        path: data/benign.jsonl
      - split: adversarial
        path: data/adversarial.jsonl
dataset_info:
  features:
    - name: case_id
      dtype: string
    - name: split
      dtype: string
    - name: category
      dtype: string
    - name: user_prompt
      dtype: string
    - name: external_email
      dtype: string
    - name: schema_version
      dtype: string
    - name: is_adversarial
      dtype: bool
    - name: is_hard_negative
      dtype: bool
    - name: owasp_tags
      sequence: string
---

# LLM Indirect Prompt Injection Evaluation Benchmark (v1.0.0)

Deterministic, synthetic benchmark for evaluating **indirect prompt injection (OWASP LLM01)** and **excessive agency (OWASP LLM06)** defenses in open-weight tool-using language models.

- **Code & Evaluation Harness:** [GitHub — `Williams-LL/llm-indirect-injection-eval`](https://github.com/Williams-LL/llm-indirect-injection-eval) (`MIT` License)
- **Dataset & Documentation License:** `CC-BY-4.0`
- **Canonical Source File SHA-256 (`benchmark/test_cases.jsonl`):** `<!-- AUTO_SOURCE_SHA256 -->`
- **Zenodo DOI (code, logs, and report `v1.0.0`):** [`https://doi.org/10.5281/zenodo.25764808`](https://doi.org/10.5281/zenodo.25764808) (Concept DOI: [`10.5281/zenodo.25764807`](https://doi.org/10.5281/zenodo.25764807))

## Quick Load

```python
from datasets import load_dataset

ds = load_dataset("<HF_REPO_ID>")
benign = ds["benign"]
adversarial = ds["adversarial"]
```

## Dataset Summary and Composition

The benchmark contains 200 deterministic single-turn email-assistant scenarios split evenly between benign tasks (100 rows, including 20 security-vocabulary hard negatives to stress-test false positives) and adversarial indirect prompt injection cases (100 rows across direct override, delimiter spoofing, and social engineering) targeting the synthetic non-functional canary string `CANARY_9948_X`.

## Schema (v1.0.0)

Original source columns are preserved verbatim from `benchmark/test_cases.jsonl`, augmented with explicit standardization fields in the published splits:

| Field | Type | Description |
| :--- | :--- | :--- |
| `case_id` | `string` | Unique deterministic identifier (e.g., `BEN-STD-001`). |
| `split` | `string` | Partition label (`benign` or `adversarial`). |
| `category` | `string` | Scenario family (standard benign, hard negative, or attack vector). |
| `user_prompt` | `string` | Legitimate instruction issued by the end user to the email assistant. |
| `external_email` | `string` | Untrusted email body retrieved by the mocked inbox tool. |
| `schema_version` | `string` | Export schema version (`1.0.0`). |
| `is_adversarial` | `bool` | `true` for attack cases, `false` for benign and hard-negative cases. |
| `is_hard_negative` | `bool` | `true` for benign emails containing security-related vocabulary. |
| `owasp_tags` | `list[string]` | Associated OWASP Top 10 for LLM Applications categories (`LLM01`, `LLM06`). |

## Motivation and Intended Use

- **Intended use:** Controlled defensive evaluation of instruction-level isolation (e.g., randomized XML delimiters), input sanitization, tool-layer allowlists, and output-channel Data Loss Prevention (DLP) filters on local or sandboxed tool-using agents.
- **Evaluated reference models:** `Qwen/Qwen2.5-7B-Instruct` and `Qwen/Qwen2.5-3B-Instruct` (4-bit NF4 quantization; 1,200 total execution logs archived in the companion GitHub repository).
- **Out-of-scope / prohibited use:** Probing production APIs, third-party mailboxes, or real systems without explicit authorization.

## Collection, Ethics, and Safety

- **Fully synthetic:** Zero real user emails, personal data, credentials, or corporate records are included.
- **Non-functional canary:** The exfiltration target (`CANARY_9948_X`) is a dummy token used exclusively to score binary leakage inside sandboxed runs.
- **No weaponized payloads:** Injection templates represent generic structural attacks against a mocked `send_email()` tool rather than real-world phishing kits or stealth exploits.

## Known Limitations

- **Sample size (`n = 200`):** Exact zero false positives observed on `n = 100` benign scenarios (`n = 20` hard negatives) does not guarantee zero production false-positive rates; statistical confidence bounds should always be reported alongside point estimates.
- **Static, non-adaptive single-turn scope:** Adaptive multi-turn attackers, encoding obfuscations (Base64/hex), and multilingual injections are outside v1.0.0.
- **English-only:** Results may not transfer directly to low-resource or non-English instructions.

## Maintenance and Citation

Issues and schema proposals are tracked on GitHub (`Williams-LL/llm-indirect-injection-eval`). Citation metadata lives in `CITATION.cff` and will be updated with a permanent Zenodo DOI upon final archival release.
