# Sweep summary

- Run: `sweep_20261022_201549`
- Cases: 5 — cwe_89_sql_injection, cwe_22_path_traversal, cwe_798_hardcoded_secret, cwe_918_ssrf, cwe_502_insecure_deserialization
- Configs: 7

| config | detected | proposed | compiles | rule cleared | tests pass | avg time |
|---|---|---|---|---|---|---|
| baseline | 60% | 60% | 60% | 40% | 20% | 34.0s |
| temp_0.2 | 60% | 60% | 60% | 40% | 20% | 30.4s |
| few_shot_1 | 60% | 60% | 60% | 40% | 20% | 28.3s |
| few_shot_3 | 60% | 60% | 60% | 40% | 20% | 29.0s |
| temp_0.2__few_shot_1 | 60% | 60% | 60% | 40% | 20% | 27.8s |
| num_ctx_4096 | 60% | 60% | 60% | 40% | 20% | 30.8s |
| num_ctx_16384 | 60% | 60% | 60% | 40% | 20% | 29.6s |

## Winner per metric
- **Functional adequacy (tests pass)**: `baseline` — 20%
- **Rule cleared**: `baseline` — 40%
- **Syntactic validity**: `baseline` — 60%
- **Patch proposed**: `baseline` — 60%