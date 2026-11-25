# Ruleset congelado — Semgrep `p/owasp-top-ten`

`owasp-top-ten.yaml` es la copia fija del pack `p/owasp-top-ten` del registry de
Semgrep, que es el ruleset por defecto de Mendra (decisión D8 de
`docs/eval-fn-plan.md`). El registry no versiona los packs, así que la corrida
usa esta copia fija vía `--config` para que `production` mida exactamente este
conjunto de reglas y sea reproducible.

| Campo | Valor |
|---|---|
| Fuente | `https://semgrep.dev/c/p/owasp-top-ten` (endpoint de config resuelta que usa el propio CLI) |
| Fecha de la copia | 2026-11-04 |
| sha256 | `0475c374bb00d4cae90f8a6ea437d04bc6d840332e1ab552abbdfbd8e43d8544` |
| Reglas | 560 |

El manifiesto de la corrida (`backend/eval/manifest.py`) registra el hash de
este directorio, de modo que una tanda que use otro ruleset no puede reanudar la
corrida.

Para refrescar la copia (produce un hash nuevo que hay que anotar acá):

```
curl -sS -L -o backend/eval/corpus/rulesets/owasp-top-ten.yaml https://semgrep.dev/c/p/owasp-top-ten
```
