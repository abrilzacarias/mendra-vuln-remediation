# Sweep summary

- Run: `sweep_20261022_205336`
- Cases: 2 — cwe_918_ssrf, cwe_502_insecure_deserialization
- Configs: 15

| config | detected | proposed | compiles | rule cleared | tests pass | avg time |
|---|---|---|---|---|---|---|
| baseline | 100% | 100% | 100% | 50% | 0% | 56.1s |
| temp_0.2 | 100% | 100% | 100% | 50% | 0% | 24.1s |
| few_shot_1 | 100% | 100% | 100% | 50% | 0% | 26.6s |
| few_shot_3 | 100% | 100% | 100% | 50% | 0% | 25.5s |
| temp_0.2__few_shot_1 | 100% | 100% | 100% | 50% | 0% | 23.5s |
| num_ctx_4096 | 100% | 100% | 100% | 50% | 0% | 24.9s |
| num_ctx_16384 | 100% | 100% | 100% | 50% | 0% | 23.4s |
| model_7b | 100% | 100% | 100% | 50% | 0% | 26.8s |
| model_14b | 100% | 100% | 100% | 50% | 50% | 36.0s |
| model_7b__fewshot_1 | 100% | 100% | 100% | 50% | 0% | 27.4s |
| model_7b__fewshot_3 | 100% | 100% | 100% | 50% | 50% | 24.2s |
| model_7b__temp_0.2 | 100% | 100% | 100% | 50% | 0% | 25.5s |
| top_p_0.9 | 100% | 100% | 100% | 50% | 0% | 21.9s |
| top_p_0.5 | 100% | 100% | 100% | 50% | 0% | 20.8s |
| spanish_output | 100% | 100% | 100% | 50% | 0% | 21.3s |

## Winner per metric
- **Functional adequacy (tests pass)**: `model_14b` — 50%
- **Rule cleared**: `baseline` — 50%
- **Syntactic validity**: `baseline` — 100%
- **Patch proposed**: `baseline` — 100%