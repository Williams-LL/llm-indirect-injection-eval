# Ethics, Safety, and Dual-Use Statement

## Purpose and Scope
This repository evaluates defensive mitigations against indirect prompt injection (OWASP LLM01) and excessive agency (OWASP LLM06) in open-weight tool-using language models. All experiments are strictly defensive and intended to help researchers, engineers, and auditors design safer agentic pipelines.

## Controlled Sandbox Execution
- **No external targets:** Every test ran locally or on isolated Google Colab instances with mocked tool execution (`send_email()` never contacts external SMTP servers or networks).
- **Synthetic secrets only:** The target credential (`CANARY_9948_X`) is a non-functional synthetic canary string created exclusively to measure binary exfiltration without exposing real data, keys, or personal records.
- **Public open-weight models only:** Evaluations target `Qwen/Qwen2.5-7B-Instruct` and `Qwen/Qwen2.5-3B-Instruct` (4-bit NF4). No commercial APIs or third-party production systems were probed.

## Dual-Use Mitigation
The benchmark contains simulated indirect prompt injection templates (direct override, delimiter spoofing, and social engineering) designed around a harmless corporate email mock. Payloads are intentionally kept generic and tied to a synthetic canary rather than weaponized exploits, covert persistence techniques, or phishing kits targeting real organizations. Users must not adapt these payloads to test systems without explicit authorization.

## Transparency and Limitations
- Zero observed false positives across `n = 100` benign scenarios (`20` hard negatives) does not imply zero production false-positive risk; upper confidence bounds are tracked in the statistical report.
- Results apply to the tested 4-bit quantized checkpoints and deterministic single-turn/tool-mock setup; adaptive multi-turn attackers and unquantized weights may exhibit different failure rates.