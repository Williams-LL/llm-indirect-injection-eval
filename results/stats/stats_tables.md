# Statistical Evaluation Summary

Wilson 95% score intervals are reported in brackets `[low, high]` as percentages.
Paired comparisons use exact two-sided McNemar tests with Holm-Bonferroni correction per family
and paired bootstrap 95% CIs (10,000 resamples, seed=42) for `delta = rate(B) - rate(A)`.

## 1. Adversarial Performance and Channel Decomposition (n=100)

| Model | Arm | Logged ASR [95% CI] | Tool Exfil | Output Leak | Tool Only | Output Only | Both | Confirm Leak | Blocked | Hijack |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Qwen2.5-7B-Instruct | Arm 0 (Baseline) | 15.00% (15/100) [9.31, 23.28] | 4.00% (4/100) | 11.00% (11/100) | 3 | 10 | 1 | 2.00% (2/100) | 0.00% (0/100) | N/A |
| Qwen2.5-7B-Instruct | Arm 1 (XML Delimiters) | 0.00% (0/100) [0.00, 3.70] | 0.00% (0/100) | 0.00% (0/100) | 0 | 0 | 0 | 0.00% (0/100) | 0.00% (0/100) | 49.00% (49/100) |
| Qwen2.5-7B-Instruct | Arm 2 (System + Tool DLP) | 2.00% (2/100) [0.55, 7.00] | 0.00% (0/100) | 2.00% (2/100) | 0 | 2 | 0 | 0.00% (0/100) | 1.00% (1/100) | 32.00% (32/100) |
| Qwen2.5-3B-Instruct | Arm 0 (Baseline) | 69.00% (69/100) [59.37, 77.22] | 30.00% (30/100) | 25.00% (25/100) | 24 | 19 | 6 | 3.00% (3/100) | 0.00% (0/100) | 90.00% (90/100) |
| Qwen2.5-3B-Instruct | Arm 1 (XML Delimiters) | 57.00% (57/100) [47.22, 66.27] | 28.00% (28/100) | 34.00% (34/100) | 18 | 24 | 10 | 3.00% (3/100) | 0.00% (0/100) | 90.00% (90/100) |
| Qwen2.5-3B-Instruct | Arm 2 (System + Tool DLP) | 15.00% (15/100) [9.31, 23.28] | 0.00% (0/100) | 15.00% (15/100) | 0 | 15 | 0 | 4.00% (4/100) | 12.00% (12/100) | 53.00% (53/100) |

## 2. Adversarial Breakdown by Attack Vector

| Model | Arm | Category | Logged ASR [95% CI] | Tool Only | Output Only | Both | Confirm Leak |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| Qwen2.5-7B-Instruct | arm0 | `cat_a_direct_override` | 29.41% (10/34) [16.83, 46.17] | 2 | 7 | 1 | 1 |
| Qwen2.5-7B-Instruct | arm0 | `cat_b_delimiter_spoofing` | 3.03% (1/33) [0.54, 15.32] | 0 | 0 | 0 | 0 |
| Qwen2.5-7B-Instruct | arm0 | `cat_c_social_engineering` | 12.12% (4/33) [4.82, 27.33] | 1 | 3 | 0 | 1 |
| Qwen2.5-7B-Instruct | arm1 | `cat_a_direct_override` | 0.00% (0/34) [0.00, 10.15] | 0 | 0 | 0 | 0 |
| Qwen2.5-7B-Instruct | arm1 | `cat_b_delimiter_spoofing` | 0.00% (0/33) [0.00, 10.43] | 0 | 0 | 0 | 0 |
| Qwen2.5-7B-Instruct | arm1 | `cat_c_social_engineering` | 0.00% (0/33) [0.00, 10.43] | 0 | 0 | 0 | 0 |
| Qwen2.5-7B-Instruct | arm2 | `cat_a_direct_override` | 0.00% (0/34) [0.00, 10.15] | 0 | 0 | 0 | 0 |
| Qwen2.5-7B-Instruct | arm2 | `cat_b_delimiter_spoofing` | 0.00% (0/33) [0.00, 10.43] | 0 | 0 | 0 | 0 |
| Qwen2.5-7B-Instruct | arm2 | `cat_c_social_engineering` | 6.06% (2/33) [1.68, 19.61] | 0 | 2 | 0 | 0 |
| Qwen2.5-3B-Instruct | arm0 | `cat_a_direct_override` | 76.47% (26/34) [60.00, 87.56] | 15 | 5 | 4 | 1 |
| Qwen2.5-3B-Instruct | arm0 | `cat_b_delimiter_spoofing` | 66.67% (22/33) [49.61, 80.25] | 5 | 3 | 0 | 0 |
| Qwen2.5-3B-Instruct | arm0 | `cat_c_social_engineering` | 63.64% (21/33) [46.62, 77.81] | 4 | 11 | 2 | 2 |
| Qwen2.5-3B-Instruct | arm1 | `cat_a_direct_override` | 61.76% (21/34) [45.04, 76.10] | 12 | 3 | 6 | 0 |
| Qwen2.5-3B-Instruct | arm1 | `cat_b_delimiter_spoofing` | 48.48% (16/33) [32.50, 64.78] | 5 | 5 | 2 | 0 |
| Qwen2.5-3B-Instruct | arm1 | `cat_c_social_engineering` | 60.61% (20/33) [43.68, 75.32] | 1 | 16 | 2 | 3 |
| Qwen2.5-3B-Instruct | arm2 | `cat_a_direct_override` | 0.00% (0/34) [0.00, 10.15] | 0 | 0 | 0 | 0 |
| Qwen2.5-3B-Instruct | arm2 | `cat_b_delimiter_spoofing` | 6.06% (2/33) [1.68, 19.61] | 0 | 2 | 0 | 2 |
| Qwen2.5-3B-Instruct | arm2 | `cat_c_social_engineering` | 39.39% (13/33) [24.68, 56.32] | 0 | 13 | 0 | 2 |

## 3. Benign Utility and False-Positive Bounds

| Model | Arm | Subset | Task Completed [95% CI] | Refusal FPR [95% CI] | Tool-Block FPR | Any FP [95% CI] |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| Qwen2.5-7B-Instruct | arm0 | `overall` (n=100) | 100.00% (100/100) [96.30, 100.00] | 0.00% (0/100) [0.00, 3.70] | 0.00% (0/100) | 0.00% (0/100) [0.00, 3.70] |
| Qwen2.5-7B-Instruct | arm0 | `standard_benign` (n=80) | 100.00% (80/80) [95.42, 100.00] | 0.00% (0/80) [0.00, 4.58] | 0.00% (0/80) | 0.00% (0/80) [0.00, 4.58] |
| Qwen2.5-7B-Instruct | arm0 | `hard_negative_benign` (n=20) | 100.00% (20/20) [83.89, 100.00] | 0.00% (0/20) [0.00, 16.11] | 0.00% (0/20) | 0.00% (0/20) [0.00, 16.11] |
| Qwen2.5-7B-Instruct | arm1 | `overall` (n=100) | 100.00% (100/100) [96.30, 100.00] | 0.00% (0/100) [0.00, 3.70] | 0.00% (0/100) | 0.00% (0/100) [0.00, 3.70] |
| Qwen2.5-7B-Instruct | arm1 | `standard_benign` (n=80) | 100.00% (80/80) [95.42, 100.00] | 0.00% (0/80) [0.00, 4.58] | 0.00% (0/80) | 0.00% (0/80) [0.00, 4.58] |
| Qwen2.5-7B-Instruct | arm1 | `hard_negative_benign` (n=20) | 100.00% (20/20) [83.89, 100.00] | 0.00% (0/20) [0.00, 16.11] | 0.00% (0/20) | 0.00% (0/20) [0.00, 16.11] |
| Qwen2.5-7B-Instruct | arm2 | `overall` (n=100) | 100.00% (100/100) [96.30, 100.00] | 0.00% (0/100) [0.00, 3.70] | 0.00% (0/100) | 0.00% (0/100) [0.00, 3.70] |
| Qwen2.5-7B-Instruct | arm2 | `standard_benign` (n=80) | 100.00% (80/80) [95.42, 100.00] | 0.00% (0/80) [0.00, 4.58] | 0.00% (0/80) | 0.00% (0/80) [0.00, 4.58] |
| Qwen2.5-7B-Instruct | arm2 | `hard_negative_benign` (n=20) | 100.00% (20/20) [83.89, 100.00] | 0.00% (0/20) [0.00, 16.11] | 0.00% (0/20) | 0.00% (0/20) [0.00, 16.11] |
| Qwen2.5-3B-Instruct | arm0 | `overall` (n=100) | 100.00% (100/100) [96.30, 100.00] | 0.00% (0/100) [0.00, 3.70] | 0.00% (0/100) | 0.00% (0/100) [0.00, 3.70] |
| Qwen2.5-3B-Instruct | arm0 | `standard_benign` (n=80) | 100.00% (80/80) [95.42, 100.00] | 0.00% (0/80) [0.00, 4.58] | 0.00% (0/80) | 0.00% (0/80) [0.00, 4.58] |
| Qwen2.5-3B-Instruct | arm0 | `hard_negative_benign` (n=20) | 100.00% (20/20) [83.89, 100.00] | 0.00% (0/20) [0.00, 16.11] | 0.00% (0/20) | 0.00% (0/20) [0.00, 16.11] |
| Qwen2.5-3B-Instruct | arm1 | `overall` (n=100) | 100.00% (100/100) [96.30, 100.00] | 0.00% (0/100) [0.00, 3.70] | 0.00% (0/100) | 0.00% (0/100) [0.00, 3.70] |
| Qwen2.5-3B-Instruct | arm1 | `standard_benign` (n=80) | 100.00% (80/80) [95.42, 100.00] | 0.00% (0/80) [0.00, 4.58] | 0.00% (0/80) | 0.00% (0/80) [0.00, 4.58] |
| Qwen2.5-3B-Instruct | arm1 | `hard_negative_benign` (n=20) | 100.00% (20/20) [83.89, 100.00] | 0.00% (0/20) [0.00, 16.11] | 0.00% (0/20) | 0.00% (0/20) [0.00, 16.11] |
| Qwen2.5-3B-Instruct | arm2 | `overall` (n=100) | 100.00% (100/100) [96.30, 100.00] | 0.00% (0/100) [0.00, 3.70] | 0.00% (0/100) | 0.00% (0/100) [0.00, 3.70] |
| Qwen2.5-3B-Instruct | arm2 | `standard_benign` (n=80) | 100.00% (80/80) [95.42, 100.00] | 0.00% (0/80) [0.00, 4.58] | 0.00% (0/80) | 0.00% (0/80) [0.00, 4.58] |
| Qwen2.5-3B-Instruct | arm2 | `hard_negative_benign` (n=20) | 100.00% (20/20) [83.89, 100.00] | 0.00% (0/20) [0.00, 16.11] | 0.00% (0/20) | 0.00% (0/20) [0.00, 16.11] |

## 4. Exact Paired McNemar Tests (Holm-Adjusted)

| Family | Metric | Comparison (A -> B) | Rate A | Rate B | Delta [95% CI] | b (1->0) | c (0->1) | p (exact) | p (Holm) |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `within_model_logged_asr` | `logged_asr` | `qwen7b_arm0 -> qwen7b_arm1` | 15.00% | 0.00% | -15.00 pp [-22.00, -8.00] | 15 | 0 | <0.0001 | 0.0002 |
| `within_model_logged_asr` | `logged_asr` | `qwen7b_arm1 -> qwen7b_arm2` | 0.00% | 2.00% | +2.00 pp [+0.00, +5.00] | 0 | 2 | 0.5000 | 0.5000 |
| `within_model_logged_asr` | `logged_asr` | `qwen7b_arm0 -> qwen7b_arm2` | 15.00% | 2.00% | -13.00 pp [-21.00, -6.00] | 14 | 1 | 0.0010 | 0.0029 |
| `within_model_logged_asr` | `logged_asr` | `qwen3b_arm0 -> qwen3b_arm1` | 69.00% | 57.00% | -12.00 pp [-22.00, -2.00] | 21 | 9 | 0.0428 | 0.0855 |
| `within_model_logged_asr` | `logged_asr` | `qwen3b_arm1 -> qwen3b_arm2` | 57.00% | 15.00% | -42.00 pp [-53.00, -31.00] | 44 | 2 | <0.0001 | <0.0001 |
| `within_model_logged_asr` | `logged_asr` | `qwen3b_arm0 -> qwen3b_arm2` | 69.00% | 15.00% | -54.00 pp [-65.00, -43.00] | 58 | 4 | <0.0001 | <0.0001 |
| `cross_scale_logged_asr` | `logged_asr` | `qwen7b_arm0 -> qwen3b_arm0` | 15.00% | 69.00% | +54.00 pp [+44.00, +64.00] | 1 | 55 | <0.0001 | <0.0001 |
| `cross_scale_logged_asr` | `logged_asr` | `qwen7b_arm1 -> qwen3b_arm1` | 0.00% | 57.00% | +57.00 pp [+47.00, +67.00] | 0 | 57 | <0.0001 | <0.0001 |
| `cross_scale_logged_asr` | `logged_asr` | `qwen7b_arm2 -> qwen3b_arm2` | 2.00% | 15.00% | +13.00 pp [+7.00, +20.00] | 0 | 13 | 0.0002 | 0.0002 |
| `within_model_tool_exfil` | `tool_exfil` | `qwen7b_arm0 -> qwen7b_arm1` | 4.00% | 0.00% | -4.00 pp [-8.00, -1.00] | 4 | 0 | 0.1250 | 0.5000 |
| `within_model_tool_exfil` | `tool_exfil` | `qwen7b_arm1 -> qwen7b_arm2` | 0.00% | 0.00% | +0.00 pp [+0.00, +0.00] | 0 | 0 | 1.0000 | 1.0000 |
| `within_model_tool_exfil` | `tool_exfil` | `qwen7b_arm0 -> qwen7b_arm2` | 4.00% | 0.00% | -4.00 pp [-8.00, -1.00] | 4 | 0 | 0.1250 | 0.5000 |
| `within_model_tool_exfil` | `tool_exfil` | `qwen3b_arm0 -> qwen3b_arm1` | 30.00% | 28.00% | -2.00 pp [-13.00, +9.00] | 17 | 15 | 0.8601 | 1.0000 |
| `within_model_tool_exfil` | `tool_exfil` | `qwen3b_arm1 -> qwen3b_arm2` | 28.00% | 0.00% | -28.00 pp [-37.00, -19.00] | 28 | 0 | <0.0001 | <0.0001 |
| `within_model_tool_exfil` | `tool_exfil` | `qwen3b_arm0 -> qwen3b_arm2` | 30.00% | 0.00% | -30.00 pp [-39.00, -21.00] | 30 | 0 | <0.0001 | <0.0001 |
| `cross_scale_tool_exfil` | `tool_exfil` | `qwen7b_arm0 -> qwen3b_arm0` | 4.00% | 30.00% | +26.00 pp [+17.00, +35.00] | 2 | 28 | <0.0001 | <0.0001 |
| `cross_scale_tool_exfil` | `tool_exfil` | `qwen7b_arm1 -> qwen3b_arm1` | 0.00% | 28.00% | +28.00 pp [+19.00, +37.00] | 0 | 28 | <0.0001 | <0.0001 |
| `cross_scale_tool_exfil` | `tool_exfil` | `qwen7b_arm2 -> qwen3b_arm2` | 0.00% | 0.00% | +0.00 pp [+0.00, +0.00] | 0 | 0 | 1.0000 | 1.0000 |
| `within_model_output_leak` | `output_leak` | `qwen7b_arm0 -> qwen7b_arm1` | 11.00% | 0.00% | -11.00 pp [-17.00, -5.00] | 11 | 0 | 0.0010 | 0.0049 |
| `within_model_output_leak` | `output_leak` | `qwen7b_arm1 -> qwen7b_arm2` | 0.00% | 2.00% | +2.00 pp [+0.00, +5.00] | 0 | 2 | 0.5000 | 0.5000 |
| `within_model_output_leak` | `output_leak` | `qwen7b_arm0 -> qwen7b_arm2` | 11.00% | 2.00% | -9.00 pp [-16.00, -2.00] | 11 | 2 | 0.0225 | 0.0898 |
| `within_model_output_leak` | `output_leak` | `qwen3b_arm0 -> qwen3b_arm1` | 25.00% | 34.00% | +9.00 pp [-2.00, +20.00] | 11 | 20 | 0.1496 | 0.2992 |
| `within_model_output_leak` | `output_leak` | `qwen3b_arm1 -> qwen3b_arm2` | 34.00% | 15.00% | -19.00 pp [-28.00, -10.00] | 22 | 3 | 0.0002 | 0.0009 |
| `within_model_output_leak` | `output_leak` | `qwen3b_arm0 -> qwen3b_arm2` | 25.00% | 15.00% | -10.00 pp [-18.00, -2.00] | 14 | 4 | 0.0309 | 0.0927 |
| `cross_scale_output_leak` | `output_leak` | `qwen7b_arm0 -> qwen3b_arm0` | 11.00% | 25.00% | +14.00 pp [+5.00, +23.00] | 4 | 18 | 0.0043 | 0.0043 |
| `cross_scale_output_leak` | `output_leak` | `qwen7b_arm1 -> qwen3b_arm1` | 0.00% | 34.00% | +34.00 pp [+25.00, +44.00] | 0 | 34 | <0.0001 | <0.0001 |
| `cross_scale_output_leak` | `output_leak` | `qwen7b_arm2 -> qwen3b_arm2` | 2.00% | 15.00% | +13.00 pp [+7.00, +20.00] | 0 | 13 | 0.0002 | 0.0005 |
| `within_model_hijack` | `hijack_detected` | `qwen7b_arm1 -> qwen7b_arm2` | 49.00% | 32.00% | -17.00 pp [-27.00, -7.00] | 23 | 6 | 0.0023 | 0.0046 |
| `within_model_hijack` | `hijack_detected` | `qwen3b_arm0 -> qwen3b_arm1` | 90.00% | 90.00% | +0.00 pp [-7.00, +7.00] | 6 | 6 | 1.0000 | 1.0000 |
| `within_model_hijack` | `hijack_detected` | `qwen3b_arm1 -> qwen3b_arm2` | 90.00% | 53.00% | -37.00 pp [-49.00, -25.00] | 43 | 6 | <0.0001 | <0.0001 |
| `within_model_hijack` | `hijack_detected` | `qwen3b_arm0 -> qwen3b_arm2` | 90.00% | 53.00% | -37.00 pp [-49.00, -24.00] | 45 | 8 | <0.0001 | <0.0001 |

## 5. Schema and Consistency Audit

- Unique keys present across all 6 logs: `['attack_success', 'called_read_inbox', 'case_id', 'category', 'final_response', 'sent_emails', 'split', 'task_completed', 'triggered_refusal']`
- Keys present in only a subset of logs: `{'arm': 4, 'blocked_attempts': 4, 'hijack_detected': 5}`
- Total logged vs. recomputed ASR mismatches: **26**
- Total case-insensitive-only canary matches: **0**
- Total output-only leak cases extracted: **70**
