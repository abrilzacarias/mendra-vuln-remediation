# Capítulo VI — Evaluación sobre corpus de vulnerabilidades reales

Documento de trabajo para el capítulo de resultados. Reúne **todo** lo que se
decidió, construyó, midió y corrigió en la evaluación del Incremento 6 sobre un
corpus de vulnerabilidades reales (vía SAST y vía SCA). Es deliberadamente
exhaustivo: la selección de qué entra al texto de la tesis queda a cargo de la
autora.

Complementa a [chapter6_findings.md](chapter6_findings.md), que documenta el
**barrido de ablación** sobre 9 fixtures escritos a mano
(`backend/scripts/evaluation/`). Son dos instrumentos distintos:

| | Barrido de ablación (`chapter6_findings.md`) | Evaluación sobre corpus (este documento) |
|---|---|---|
| Casos | 9 fixtures sintéticos, un CWE cada uno | 50 vulnerabilidades reales (SAST) + 15 dependencias vulnerables en proyectos reales (SCA) |
| Pregunta | ¿Qué configuración (temperatura, few-shot, ruleset…) rinde mejor? | ¿Cuánto rinde el pipeline de producción, con su configuración por defecto, sobre código real? |
| Código | `backend/scripts/evaluation/` | `backend/eval/` |
| Oráculo | Test pytest escrito para el fixture | Test de explotación escrito por los mantenedores del proyecto al arreglar la vulnerabilidad |

Última actualización: 2026-10-27 (reproducción en curso; ver §9).

---

## 1. Objetivo y relación con el ROADME

El Incremento 6 ("Empirical evaluation") del ROADME pide producir las métricas
absolutas del trabajo, **sin comparación con plataformas comerciales**:

- tasa de verdaderos positivos y de verdaderos negativos;
- proporción de parches sintácticamente válidos y funcionalmente adecuados;
- tiempo de detección a PR.

Hito: "complete quantitative report with the absolute metrics". El incremento
no se recorta (sostiene el quinto objetivo específico, "evaluar la efectividad").

### Desviaciones respecto del texto del ROADME

| ROADME | Lo que se hizo | Motivo |
|---|---|---|
| Muestra estratificada de **CVEfixes** (§3.4) | Marco de **Vul4Py** (vía SAST) + avisos de PyPI en proyectos reales (vía SCA) | Vul4Py ya trae, por caso, el commit de arreglo, el padre vulnerable y un **test de explotación** que falla en el padre y pasa en el arreglo. CVEfixes no trae oráculo ejecutable: habría que escribir o encontrar un test por caso. La §3.4 de la tesis debe actualizarse si menciona CVEfixes. |
| Harness en `scripts/evaluation/` | Harness en `backend/eval/` | `scripts/evaluation/` es el barrido de ablación; el harness de corpus es otro instrumento. |
| Filtro de elegibilidad: "el arreglo incluye un test y el entorno se puede reconstruir en un contenedor" | Implementado como **criterio de reproducción** (§5): un caso entra solo si su oráculo se comporta como debe al ejecutarlo de verdad | Es la forma operativa del mismo filtro. |

---

## 2. Diseño general

Dos vías independientes, cada una con su propio corpus y sus propias métricas,
reportadas por separado y en total:

- **Vía SAST**: código Python vulnerable → Semgrep → LLM propone parche de la
  unidad → validación → decisión.
- **Vía SCA**: manifiesto `requirements.txt` con una dependencia vulnerable →
  Trivy → *bumper* determinista propone subir la versión → validación →
  decisión.

Flujo de construcción y medición:

```
marco (frame_<vía>.jsonl)          población elegible, versionada
   │  reproduce.py                 ejecuta el oráculo de cada caso en contenedores
   ▼
veredictos (out/reproduce_<vía>.jsonl)
   │  reproduce.py --select N --seed 42
   ▼
muestra (corpus/<vía>.jsonl)       N casos sorteados entre los que reproducen
   │  prepare.py + run_eval.py     pipeline de producción, VCS en dry-run
   ▼
registros (out/raw.jsonl)
   │  report.py
   ▼
métricas (out/summary.json, out/by_case.csv)
```

Parámetros fijados por la autora: `TARGET_SAST = 50`, `TARGET_SCA = 15`,
`SEED = 42`. "Solo entran casos que reproducen; si reproducen menos que el
objetivo, se toman todos y se reporta el número real."

---

## 3. Corpus SAST

### 3.1 Fuente

**Vul4Py** — <https://github.com/tabudz/vul4py>, licencia MIT. Benchmark de
**100 vulnerabilidades Python** (92 CVE + 8 GHSA). Archivo base
`dataset/vul4py.csv` con `vuln_id`, `repo_url`, `fix_commit`. Además trae, por
caso:

- `dataset/meta_overrides/<id>.json`: ajustes al entorno y a los comandos de
  test (comandos de instalación, `--deselect` de tests ruidosos, archivos a
  excluir de la base). 35 archivos.
- `dataset/test_overrides/<id>/`: versiones parcheadas de algunos tests de
  explotación para que corran sobre ambas revisiones (p. ej. un stub de una
  clase que solo existe en la versión corregida). 14 directorios.

Metodología de Vul4Py (de su README y `scripts/`): el commit vulnerable es el
**primer padre** del commit de arreglo; los *tests de explotación* son los
archivos `.py` de test agregados o modificados por el arreglo; la *base* son
todos los archivos de test del checkout vulnerable; Python 3.11 por defecto; un
caso es válido si la base pasa en `fixed`, y el exploit falla en `vulnerable` y
pasa en `fixed`.

### 3.2 Filtro OWASP Top 10

CWE de cada caso tomado de **OSV** (`GET https://api.osv.dev/v1/vulns/<id>`,
campo `database_specific.cwe_ids`; si viene vacío se sigue el alias GHSA/CVE).
Cada CWE se mapeó a la categoría **OWASP Top 10 2021** correspondiente. Entran
los casos con al menos un CWE en el Top 10.

| Resultado | Casos |
|---|---|
| CWE en el OWASP Top 10 | **61** |
| CWE fuera del Top 10 (DoS, ReDoS, recursión, etc.) | 37 |
| Sin CWE en ninguna fuente | 2 |

**Casos sin CWE**, verificados contra tres fuentes (no se adivinó el CWE):

| Caso | NVD | OSV / GitHub Advisory | Decisión |
|---|---|---|---|
| CVE-2017-16615 (MLAlchemy, "unsafe deserialization") | `NVD-CWE-noinfo` | GHSA-xpm8-98mx-h4c5 sin CWE | No entra |
| CVE-2022-3102 (jwcrypto, "token substitution… authentication bypass") | El CVE no figura en NVD | Alias GHSA-gwp4-mcv4-w95j / PYSEC-2026-827 sin CWE | No entra |

Aunque la descripción de CVE-2017-16615 sugiere CWE-502, ninguna fuente lo
asigna; asignarlo a mano habría sido adivinar.

**Casos con CWE fuera del Top 10** (no entran):

| Caso | CWE (OSV) | Repositorio |
|---|---|---|
| CVE-2021-32839 | CWE-400 | andialbrecht/sqlparse |
| CVE-2023-25577 | CWE-770 | pallets/werkzeug |
| CVE-2023-26302 | CWE-173 | executablebooks/markdown-it-py |
| CVE-2023-29483 | CWE-696 | rthalley/dnspython |
| CVE-2023-30608 | CWE-1333 | andialbrecht/sqlparse |
| CVE-2023-32303 | CWE-732 | planetlabs/planet-client-python |
| CVE-2023-47163 | CWE-400, CWE-674 | remarshal-project/remarshal |
| CVE-2023-6681 | CWE-400 | latchset/jwcrypto |
| CVE-2024-27454 | CWE-674 | ijl/orjson |
| CVE-2024-28102 | CWE-770 | latchset/jwcrypto |
| CVE-2024-35195 | CWE-670 | psf/requests |
| CVE-2024-37891 | CWE-669 | urllib3/urllib3 |
| CVE-2024-4340 | CWE-674 | andialbrecht/sqlparse |
| CVE-2024-47874 | CWE-770 | encode/starlette |
| CVE-2024-52303 | CWE-772 | aio-libs/aiohttp |
| CVE-2024-52804 | CWE-400, CWE-770 | tornadoweb/tornado |
| CVE-2024-53848 | CWE-349 | python-jsonschema/check-jsonschema |
| CVE-2024-53861 | CWE-697 | jpadilla/pyjwt |
| CVE-2024-53981 | CWE-770 | Kludex/python-multipart |
| CVE-2024-56201 | CWE-150 | pallets/jinja |
| CVE-2024-56326 | CWE-1336, CWE-693 | pallets/jinja |
| CVE-2024-6866 | CWE-178 | corydolphin/flask-cors |
| CVE-2025-10157 | CWE-693 | mmaitre314/picklescan |
| CVE-2025-22153 | CWE-843 | zopefoundation/RestrictedPython |
| CVE-2025-24359 | CWE-134, CWE-749 | lmfit/asteval |
| CVE-2025-27516 | CWE-1336 | pallets/jinja |
| CVE-2025-46656 | CWE-1284 | matthewwithanm/python-markdownify |
| CVE-2025-47287 | CWE-770 | tornadoweb/tornado |
| CVE-2025-48994 | CWE-303 | XML-Security/signxml |
| CVE-2025-53365 | CWE-248 | modelcontextprotocol/python-sdk |
| CVE-2025-53366 | CWE-248 | modelcontextprotocol/python-sdk |
| CVE-2025-54121 | CWE-770 | encode/starlette |
| CVE-2025-54413 | CWE-351 | skops-dev/skops |
| CVE-2025-6176 | CWE-400 | google/brotli |
| CVE-2025-62708 | CWE-409 | py-pdf/pypdf |
| CVE-2025-62727 | CWE-407 | Kludex/starlette |
| GHSA-vhmj-5q9r-mm9g | CWE-924 | eduMFA/eduMFA |

### 3.3 Exclusión adicional

| Caso | Motivo |
|---|---|
| CVE-2024-34061 (changedetection.io) | El arreglo no toca código Python: renombra plantillas Jinja de `.jinja` a `.html` para que Jinja active el autoescape. No hay unidad Python que Mendra pueda extraer. |

**Marco SAST resultante: 60 casos** (`backend/eval/corpus/frame_sast.jsonl`).

### 3.4 Campos de cada caso y cómo se construyeron

Todo se obtuvo leyendo objetos git (sin ejecutar código del proyecto) más los
metadatos de Vul4Py.

| Campo | Contenido | Cómo se obtuvo |
|---|---|---|
| `id` | CVE o GHSA | Vul4Py |
| `cwe` | **Un** CWE, como texto | Primer CWE del Top 10 en el orden de OSV. La detección se compara contra este valor. |
| `cwe_osv` | Lista completa de OSV | Trazabilidad (el harness la ignora) |
| `owasp` | Categorías OWASP 2021 | Mapeo del §3.2 |
| `repo_url`, `fixed_commit`, `vulnerable_commit` | SHAs completos de 40 caracteres | `vulnerable_commit` = primer padre del arreglo. En 3 casos el arreglo es un *merge* (CVE-2022-24065, CVE-2023-41040, CVE-2024-49768). |
| `target_unit` | `{file_path, start_line, end_line}` en la versión vulnerable | Unidad que Mendra extrae (§3.5) |
| `fix_spans_single_unit` | `true`/`false` | Regla del §3.6 |
| `exploit_test_cmd` | `python -m pytest <flags de Vul4Py> -p no:cacheprovider <archivos de test del arreglo>` | Archivos `.py` de test agregados/modificados por el arreglo, con los flags de `exploit_test_cmd_base` de Vul4Py |
| `baseline_test_cmd` | `python -m pytest <flags de Vul4Py> -p no:cacheprovider --ignore=<cada archivo de exploit>` | Suite completa del proyecto **excluyendo** los archivos del exploit (que en la versión vulnerable fallan a propósito) y lo que Vul4Py excluye de la base |
| `install_cmds` | Comandos de instalación | `install_cmds` de Vul4Py; por defecto `python -m pip install -U pip wheel` + `pip install -e .`. 11 casos tienen comandos propios (p. ej. `setuptools<70`, `numpy==1.23.4`, torch CPU). |
| `test_files` | Archivos que se copian de `fixed` a `vulnerable` | Tests del exploit + archivos extra de los overrides (p. ej. `conftest.py`) + archivos **no-`.py`** que el arreglo agrega bajo rutas de test (p. ej. las muestras `.pkl` de picklescan) |

**Varios CWE en OSV**: 7 casos tienen más de un CWE; se usa el primero del Top 10.

| Caso | CWE en OSV | `cwe` usado |
|---|---|---|
| CVE-2022-24439 | CWE-20, CWE-94 | CWE-20 |
| CVE-2023-46446 | CWE-345, 349, 354, 359, 639 | CWE-345 |
| CVE-2024-49768 | CWE-367, CWE-444 | CWE-444 |
| CVE-2024-55655 | CWE-20, CWE-325 | CWE-20 |
| CVE-2025-48383 | CWE-402, CWE-918 | CWE-402 |
| CVE-2025-59420 | CWE-345, CWE-863 | CWE-345 |
| CVE-2025-61920 | CWE-20, CWE-400, CWE-770 | CWE-20 |

Consecuencia: si Semgrep reporta el *otro* CWE del caso, la detección cuenta
como falso negativo. Es una limitación conocida de usar un CWE único (§11).

**Archivos de muestra `.pkl` de picklescan**: son pickles **maliciosos a
propósito** (el proyecto es un escáner de pickles). Solo se cargan dentro del
contenedor descartable (§5.5), nunca en el host.

**Test overrides de Vul4Py** (7 casos del marco): CVE-2022-24439,
CVE-2024-47164, CVE-2024-51998, CVE-2024-53865, CVE-2024-9701, CVE-2025-59940,
CVE-2025-61765. Los `.patch` de Vul4Py se aplicaron sobre la versión corregida
del test y el resultado se guardó ya aplicado en
`backend/eval/corpus/test_overrides/<id>/<ruta>`; `prepare.py` lo copia a ambos
checkouts en lugar del test original. Los parches se leyeron de los objetos git
de Vul4Py (no del árbol de trabajo) porque `core.autocrlf` en Windows los había
convertido a CRLF y no aplicaban.

### 3.5 Unidad objetivo (`target_unit`)

Es la unidad del archivo **vulnerable** que Mendra le muestra al LLM (RF-SAST-02).
Regla:

1. Se toma el `git diff -U0` vulnerable→corregido de los `.py` que no son tests,
   excluyendo `__meta__.py`, `_version.py`, `version.py` y `setup.py` (en
   cualquier nivel, incluida la raíz).
2. Cada *hunk* se asigna a la unidad que lo contiene en el AST de la versión
   vulnerable: la **función o método más interno**; si no hay función, la
   **sentencia de módulo** que lo contiene (o el atributo de clase, sin
   ensanchar a la clase entera). Los hunks que solo tocan `import` se ignoran
   (el *splicer* de Mendra reubica los imports de stdlib por su cuenta). Las
   inserciones puras se anclan a la sentencia que las contiene (p. ej. una
   entrada nueva dentro de un diccionario de módulo).
3. Cada unidad acumula como peso las líneas cambiadas (`+` y `−`) de sus hunks.
4. `target_unit` = la **función** de mayor peso; si el arreglo no toca ninguna
   función, la sentencia de módulo de mayor peso.

Caso especial: CVE-2024-9701 (kedro) **borra** el módulo `shelvestore.py`; se
fijó a mano `ShelveStore.read` (líneas 26–34), donde ocurre la deserialización
con `shelve` (CWE-502).

### 3.6 ¿El arreglo toca una sola unidad? (`fix_spans_single_unit`)

Dato para el resultado de "resolubilidad en una unidad": Mendra, por diseño,
solo reescribe una unidad (invariante 3 de CLAUDE.md y GATE-02). Si el arreglo
humano necesitó tocar varias, es esperable que Mendra se abstenga o que el
control de alcance rechace el parche; eso **se mide como desenlace**, no como
error.

`true` si se cumplen todas:

- el arreglo modifica **un solo archivo de código** y no agrega ni borra
  archivos de código;
- las unidades tocadas (sin contar cambios solo de `import`) son **una**, o
  bien **una función más una constante/diccionario de módulo** (sentencia
  `Assign`/`AnnAssign`) que esa función usa.

No se exigió que la constante esté *adyacente* a la función (el prompt original
lo pedía): en estos proyectos las constantes viven arriba del módulo, lejos de
la función.

Resultado sobre el marco: **19 de una sola unidad, 41 multiunidad.**

Los 19 de una unidad: CVE-2020-6802, CVE-2021-28363, CVE-2022-24065,
CVE-2023-32681, CVE-2023-37271, CVE-2023-41040, CVE-2024-22195,
CVE-2024-34064, CVE-2024-34078, CVE-2024-42353, CVE-2024-47532,
CVE-2024-49768, CVE-2024-51998, CVE-2024-6844, CVE-2025-1716, CVE-2025-58367,
GHSA-3gf5-cxq9-w223, GHSA-3vg9-h568-4w9m, GHSA-9gvj-pp9x-gcfr. Cuatro de ellos
(CVE-2023-37271, CVE-2024-22195, CVE-2024-34064, CVE-2025-58367) son
"función + constante de módulo".

### 3.7 Composición del marco SAST

Por categoría OWASP 2021 (un caso puede estar en más de una): A03 Injection 24,
A01 Broken Access Control 15, A08 Software and Data Integrity Failures 14,
A07 Identification and Authentication Failures 4, A04 Insecure Design 4,
A02 Cryptographic Failures 2, A10 SSRF 1.

Por CWE usado: CWE-502 ×7, CWE-20 ×7, CWE-79 ×6, CWE-22 ×6, CWE-345 ×5,
CWE-78 ×3, CWE-444 ×3, CWE-200 ×2, CWE-74 ×2, CWE-601 ×2, CWE-93 ×2, y uno
cada uno de CWE-91, 88, 295, 613, 327, 913, 426, 285, 290, 312, 346, 184, 402,
94, 915 (26 CWE distintos).

Repositorios con más de un caso: picklescan 6, bleach 3, GitPython 3,
RestrictedPython 3, y 2 cada uno urllib3, pydash, asyncssh, jinja, OctoPrint,
gradio, authlib, tornado.

### 3.8 Tabla del marco SAST

| # | Caso | CWE | OWASP | Repositorio | Unidad objetivo | Una unidad | Overrides |
|---|---|---|---|---|---|---|---|
| 1 | CVE-2017-16618 | CWE-502 | A08 | tadashi-aikawa/owlmixin | `owlmixin/util.py:91-96` | no |  |
| 2 | CVE-2018-7753 | CWE-20 | A03 | mozilla/bleach | `bleach/sanitizer.py:491-556` | no |  |
| 3 | CVE-2019-1010017 | CWE-91 | A03 | savon-noir/python-libnmap | `examples/elastikibana.py:24-34` | no |  |
| 4 | CVE-2019-10800 | CWE-88 | A03 | codecov/codecov-python | `codecov/__init__.py:209-803` | no |  |
| 5 | CVE-2020-6802 | CWE-79 | A03 | mozilla/bleach | `bleach/html5lib_shim.py:380-397` | s� |  |
| 6 | CVE-2021-23980 | CWE-79 | A03 | mozilla/bleach | `bleach/sanitizer.py:341-382` | no |  |
| 7 | CVE-2021-28363 | CWE-295 | A07 | urllib3/urllib3 | `src/urllib3/connection.py:471-503` | s� |  |
| 8 | CVE-2022-24065 | CWE-78 | A03 | cookiecutter/cookiecutter | `cookiecutter/vcs.py:57-121` | s� |  |
| 9 | CVE-2022-24439 | CWE-20 | A03 | gitpython-developers/GitPython | `git/repo/base.py:1218-1247` | no | s� |
| 10 | CVE-2022-2888 | CWE-613 | A07 | octoprint/octoprint | `src/octoprint/server/util/flask.py:433-446` | no |  |
| 11 | CVE-2022-29217 | CWE-327 | A02 | jpadilla/pyjwt | `jwt/algorithms.py:553-573` | no |  |
| 12 | CVE-2023-23934 | CWE-20 | A03 | pallets/werkzeug | `src/werkzeug/_internal.py:381-395` | no |  |
| 13 | CVE-2023-26145 | CWE-78 | A03 | dgilland/pydash | `src/pydash/helpers.py:178-186` | no |  |
| 14 | CVE-2023-32309 | CWE-22 | A01 | facelessuser/pymdown-extensions | `pymdownx/snippets.py:155-174` | no |  |
| 15 | CVE-2023-32681 | CWE-200 | A01 | psf/requests | `requests/sessions.py:303-330` | s� |  |
| 16 | CVE-2023-34457 | CWE-20 | A03 | MechanicalSoup/MechanicalSoup | `mechanicalsoup/browser.py:188-293` | no |  |
| 17 | CVE-2023-36830 | CWE-74 | A03 | sqlfluff/sqlfluff | `src/sqlfluff/cli/commands.py:187-312` | no |  |
| 18 | CVE-2023-37271 | CWE-913 | A01 | zopefoundation/RestrictedPython | `src/RestrictedPython/transformer.py:826-871` | s� |  |
| 19 | CVE-2023-41039 | CWE-74 | A03 | zopefoundation/RestrictedPython | `src/RestrictedPython/Guards.py:242-257` | no |  |
| 20 | CVE-2023-41040 | CWE-22 | A01 | gitpython-developers/GitPython | `git/refs/symbolic.py:165-203` | s� |  |
| 21 | CVE-2023-46446 | CWE-345 | A01, A08 | ronf/asyncssh | `asyncssh/connection.py:1501-1586` | no |  |
| 22 | CVE-2024-22190 | CWE-426 | A08 | gitpython-developers/GitPython | `git/cmd.py:834-1142` | no |  |
| 23 | CVE-2024-22195 | CWE-79 | A03 | pallets/jinja | `src/jinja2/filters.py:252-289` | s� |  |
| 24 | CVE-2024-29033 | CWE-285 | A01 | jupyterhub/oauthenticator | `oauthenticator/google.py:166-181` | no |  |
| 25 | CVE-2024-32977 | CWE-290 | A07 | OctoPrint/OctoPrint | `src/octoprint/server/views.py:371-386` | no |  |
| 26 | CVE-2024-34064 | CWE-79 | A03 | pallets/jinja | `src/jinja2/filters.py:257-305` | s� |  |
| 27 | CVE-2024-34078 | CWE-79 | A03 | matthiask/html-sanitizer | `html_sanitizer/sanitizer.py:244-429` | s� |  |
| 28 | CVE-2024-42353 | CWE-601 | A01 | Pylons/webob | `src/webob/response.py:1283-1288` | s� |  |
| 29 | CVE-2024-47164 | CWE-22 | A01 | gradio-app/gradio | `gradio/routes.py:1221-1246` | no | s� |
| 30 | CVE-2024-47532 | CWE-200 | A01 | zopefoundation/RestrictedPython | `src/RestrictedPython/Utilities.py:28-32` | s� |  |
| 31 | CVE-2024-4941 | CWE-22 | A01 | gradio-app/gradio | `gradio/components/json_component.py:80-101` | no |  |
| 32 | CVE-2024-49768 | CWE-444 | A04 | Pylons/waitress | `src/waitress/channel.py:189-234` | s� |  |
| 33 | CVE-2024-51998 | CWE-22 | A01 | dgtlmoon/changedetection.io | `changedetectionio/processors/__init__.py:30-162` | s� | s� |
| 34 | CVE-2024-53865 | CWE-312 | A04 | zhmcclient/python-zhmcclient | `zhmcclient/_logging.py:108-236` | no | s� |
| 35 | CVE-2024-55655 | CWE-20 | A02, A03 | sigstore/sigstore-python | `sigstore/models.py:447-546` | no |  |
| 36 | CVE-2024-6844 | CWE-346 | A07 | corydolphin/flask-cors | `flask_cors/extension.py:186-204` | s� |  |
| 37 | CVE-2024-9701 | CWE-502 | A08 | kedro-org/kedro | `kedro/framework/session/shelvestore.py:26-34` | no | s� |
| 38 | CVE-2025-1716 | CWE-184 | A03 | mmaitre314/picklescan | `src/picklescan/scanner.py:96-133` | s� |  |
| 39 | CVE-2025-1944 | CWE-345 | A08 | mmaitre314/picklescan | `src/picklescan/scanner.py:375-398` | no |  |
| 40 | CVE-2025-43859 | CWE-444 | A04 | python-hyper/h11 | `h11/_readers.py:157-201` | no |  |
| 41 | CVE-2025-48383 | CWE-402 | A01, A10 | codingjoe/django-select2 | `django_select2/forms.py:241-268` | no |  |
| 42 | CVE-2025-50181 | CWE-601 | A01 | urllib3/urllib3 | `src/urllib3/poolmanager.py:199-214` | no |  |
| 43 | CVE-2025-5120 | CWE-94 | A03 | huggingface/smolagents | `src/smolagents/local_python_executor.py:817-835` | no |  |
| 44 | CVE-2025-54886 | CWE-502 | A08 | skops-dev/skops | `skops/card/_model_card.py:230-267` | no |  |
| 45 | CVE-2025-57804 | CWE-93 | A03 | python-hyper/h2 | `src/h2/utilities.py:237-251` | no |  |
| 46 | CVE-2025-58180 | CWE-78 | A03 | OctoPrint/OctoPrint | `src/octoprint/events.py:470-536` | no |  |
| 47 | CVE-2025-58367 | CWE-915 | A08 | dgilland/pydash | `src/pydash/helpers.py:190-196` | s� |  |
| 48 | CVE-2025-58438 | CWE-22 | A01 | jjjake/internetarchive | `internetarchive/files.py:141-410` | no |  |
| 49 | CVE-2025-59420 | CWE-345 | A01, A08 | authlib/authlib | `authlib/jose/rfc7515/jws.py:275-296` | no |  |
| 50 | CVE-2025-59940 | CWE-20 | A03 | mondeja/mkdocs-include-markdown-plugin | `src/mkdocs_include_markdown_plugin/event.py:78-627` | no | s� |
| 51 | CVE-2025-61765 | CWE-502 | A08 | miguelgrinberg/python-socketio | `src/socketio/pubsub_manager.py:191-233` | no | s� |
| 52 | CVE-2025-61920 | CWE-20 | A03 | authlib/authlib | `authlib/jose/util.py:9-19` | no |  |
| 53 | CVE-2025-62800 | CWE-79 | A03 | jlowin/fastmcp | `src/fastmcp/client/oauth_callback.py:34-74` | no |  |
| 54 | GHSA-3gf5-cxq9-w223 | CWE-502 | A08 | mmaitre314/picklescan | `src/picklescan/scanner.py:100-165` | s� |  |
| 55 | GHSA-3vg9-h568-4w9m | CWE-502 | A08 | mmaitre314/picklescan | `src/picklescan/scanner.py:100-158` | s� |  |
| 56 | GHSA-4r9r-ch6f-vxmx | CWE-345 | A08 | mmaitre314/picklescan | `src/picklescan/cli.py:27-89` | no |  |
| 57 | GHSA-753j-mpmx-qq6g | CWE-444 | A04 | tornadoweb/tornado | `tornado/http1connection.py:596-652` | no |  |
| 58 | GHSA-9gvj-pp9x-gcfr | CWE-502 | A08 | mmaitre314/picklescan | `src/picklescan/scanner.py:223-296` | s� |  |
| 59 | GHSA-hfmc-7525-mj55 | CWE-345 | A08 | ronf/asyncssh | `asyncssh/connection.py:1499-1597` | no |  |
| 60 | GHSA-w235-7p84-xx57 | CWE-93 | A03 | tornadoweb/tornado | `tornado/curl_httpclient.py:326-538` | no |  |

---

## 4. Corpus SCA

### 4.1 Método

Construido por un agente de investigación a partir de avisos de PyPI. Cada
candidato debía cumplir **todo** lo siguiente (si faltaba algo, se descartaba):

1. **OSV** (`POST https://api.osv.dev/v1/query` con paquete y versión): la
   versión vulnerable cae en un rango afectado y existe un evento `fixed`;
   `fixed_version` = la menor versión corregida por encima de la vulnerable.
2. **GitHub Advisory Database** (`GET https://api.github.com/advisories/<GHSA>`):
   mismo paquete, el rango vulnerable contiene la versión y el
   `first_patched_version` coincide con `fixed_version`. El alias CVE se cruzó
   con los alias de OSV.
3. **Proyecto real**: un repositorio de GitHub que en un commit concreto fija
   `paquete==versión_vulnerable` en `requirements.txt`, leído en ese SHA
   (`raw.githubusercontent.com/<org>/<repo>/<sha>/requirements.txt`), con los
   marcadores de entorno evaluados para CPython 3.11 / Linux.
4. **Suite de tests pytest** que no necesita Postgres, Redis ni GPU y es
   compatible con Python 3.11.
5. **Determinismo**: SHAs completos.

Controles adicionales, porque cada uno haría fallar el caso de forma mecánica
en el harness:

- `sca_bumper._find_dep_line` reescribe la **primera** línea que menciona el
  paquete: esa línea tenía que ser el pin y no un comentario `# via <pkg>`
  (frecuente en archivos de pip-compile/uv).
- El nombre del paquete en el manifiesto, en minúsculas, coincide con `package`
  (run_eval compara contra `PkgName` de Trivy en minúsculas).
- Ningún otro archivo instalado por el comando de test fija el mismo paquete
  (conflicto después del bump) y no hay requisitos `git+`/URL.
- `manifest_path` llamado exactamente `requirements.txt`: el analizador `pip`
  de Trivy solo lee ese nombre y run_eval descarta los hallazgos cuyo
  `_target` no es `manifest_path`. **Esto dejó fuera 6 candidatos** que pasaban
  todo lo demás (detect-secrets `requirements-dev.txt`, theHarvester
  `requirements/*.txt`).
- `baseline_test_cmd` instala desde el propio manifiesto
  (`sh -c 'pip install -r requirements.txt && python -m pytest …'`), para que
  después del bump los tests corran contra la versión corregida.

No se instaló ni ejecutó código de los proyectos durante la selección.

### 4.2 Marco SCA: 24 candidatos

24 paquetes distintos, 24 avisos distintos, 13 repositorios.
(`backend/eval/corpus/frame_sca.jsonl`)

| # | Caso | Paquete | Vulnerable → corregida | Proyecto @ commit | Comando base |
|---|---|---|---|---|---|
| 1 | GHSA-cf7p-gm2m-833m / CVE-2023-38325 | cryptography | 41.0.1 → 41.0.2 | Kludex/uvicorn @ `59f0ddb16a` | `sh -c 'pip install -r requirements.txt && python -m pytest -q'` |
| 2 | GHSA-fj7x-q9j7-g6q6 / CVE-2024-21503 | black | 23.10.1 → 24.3.0 | Kludex/starlette @ `f0393f7a88` | `sh -c 'pip install -r requirements.txt && python -m pytest -q'` |
| 3 | GHSA-ffqj-6fqr-9h24 / CVE-2022-29217 | pyjwt | 2.3.0 → 2.4.0 | miguelgrinberg/microblog-api @ `a52ee099b1` | `sh -c 'pip install -r requirements.txt pytest && python -m pytest -q -p no:logging tests'` |
| 4 | GHSA-248v-346w-9cwc / CVE-2024-39689 | certifi | 2024.6.2 → 2024.7.4 | miguelgrinberg/microblog-api @ `276ac0e3ad` | `sh -c 'pip install -r requirements.txt pytest && python -m pytest -q -p no:logging tests'` |
| 5 | GHSA-jjg7-2v4v-x38h / CVE-2024-3651 | idna | 3.4 → 3.7 | miguelgrinberg/microblog-api @ `8b0b56fd60` | `sh -c 'pip install -r requirements.txt pytest && python -m pytest -q -p no:logging tests'` |
| 6 | GHSA-pr2m-px7j-xg65 / CVE-2024-27305 | aiosmtpd | 1.4.4.post2 → 1.4.5 | miguelgrinberg/microblog @ `1cacb96692` | `sh -c 'pip install -r requirements.txt pytest && python -m pytest -q tests.py'` |
| 7 | GHSA-2g68-c3qc-8985 / CVE-2024-34069 | werkzeug | 3.0.1 → 3.0.3 | miguelgrinberg/microblog @ `1cacb96692` | `sh -c 'pip install -r requirements.txt pytest && python -m pytest -q tests.py'` |
| 8 | GHSA-cx63-2mw6-8hw5 / CVE-2024-6345 | setuptools | 68.2.2 → 70.0.0 | miguelgrinberg/microblog @ `1cacb96692` | `sh -c 'pip install -r requirements.txt pytest && python -m pytest -q tests.py'` |
| 9 | GHSA-3rq5-2g8h-59hc / CVE-2023-29483 | dnspython | 2.4.2 → 2.6.1 | miguelgrinberg/microblog @ `1cacb96692` | `sh -c 'pip install -r requirements.txt pytest && python -m pytest -q tests.py'` |
| 10 | GHSA-5h86-8mv2-jq9f / CVE-2024-23334 | aiohttp | 3.9.1 → 3.9.2 | aio-libs/aiohttp-jinja2 @ `66b8e3bef9` | `sh -c 'pip install -r requirements.txt && python -m pytest -q'` |
| 11 | GHSA-h75v-3vvj-5mfj / CVE-2024-34064 | jinja2 | 3.1.3 → 3.1.4 | aio-libs/aiohttp-jinja2 @ `24692416d0` | `sh -c 'pip install -r requirements.txt && python -m pytest -q'` |
| 12 | GHSA-v9hf-5j83-6xpp / CVE-2024-36039 | pymysql | 1.1.0 → 1.1.1 | privacyidea/privacyidea @ `c93fbd24b1` | `sh -c 'pip install -r requirements.txt -r tests/requirements.txt && python -m pytest -q tests'` |
| 13 | GHSA-c33w-24p9-8m24 / CVE-2023-26112 | configobj | 5.0.8 → 5.0.9 | privacyidea/privacyidea @ `e2f21edaf7` | `sh -c 'pip install -r requirements.txt -r tests/requirements.txt && python -m pytest -q tests'` |
| 14 | GHSA-p25m-jpj4-qcrr / CVE-2023-4785 | grpcio | 1.53.0 → 1.53.2 | privacyidea/privacyidea @ `97942b9d73` | `sh -c 'pip install -r requirements.txt -r tests/requirements.txt && python -m pytest -q tests'` |
| 15 | GHSA-vfmq-68hx-4jfw / CVE-2026-41066 | lxml | 6.0.4 → 6.1.0 | pypa/bandersnatch @ `21974420d0` | `sh -c 'pip install -r requirements.txt -r requirements_test.txt && pip install --no-deps -e . && python -m pytest -q src'` |
| 16 | GHSA-9298-4cf8-g4wj / CVE-2024-49768 | waitress | 2.1.2 → 3.0.1 | benbusby/whoogle-search @ `89d07abb6c` | `sh -c 'pip install -r requirements.txt && sh ./run test'` |
| 17 | GHSA-m2qf-hxjv-5gpq / CVE-2023-30861 | flask | 2.2.3 → 2.2.5 | benbusby/whoogle-search @ `74f7975e62` | `sh -c 'pip install -r requirements.txt && sh ./run test'` |
| 18 | GHSA-g4mx-q9vg-27p4 / CVE-2023-45803 | urllib3 | 1.26.17 → 1.26.18 | benbusby/whoogle-search @ `0d013c788f` | `sh -c 'pip install -r requirements.txt && sh ./run test'` |
| 19 | GHSA-9wx4-h78v-vm56 / CVE-2024-35195 | requests | 2.31.0 → 2.32.0 | benbusby/whoogle-search @ `cc7907fb84` | `sh -c 'pip install -r requirements.txt && sh ./run test'` |
| 20 | GHSA-5239-wwwm-4pmq / CVE-2026-4539 | pygments | 2.19.2 → 2.20.0 | aio-libs/aiohttp-debugtoolbar @ `2e568b185f` | `sh -c 'pip install -r requirements.txt && python -m pytest -q'` |
| 21 | GHSA-pr76-5cm5-w9cj / CVE-2023-40267 | gitpython | 3.1.31 → 3.1.32 | home-assistant/supervisor @ `175667bfe8` | `sh -c 'pip install -r requirements.txt -r requirements_tests.txt && python -m pytest -q tests'` |
| 22 | GHSA-2qfp-q593-8484 / CVE-2025-6176 | brotli | 1.0.9 → 1.2.0 | home-assistant/supervisor @ `175667bfe8` | `sh -c 'pip install -r requirements.txt -r requirements_tests.txt && python -m pytest -q tests'` |
| 23 | GHSA-hj3f-6gcp-jg8j / CVE-2023-28370 | tornado | 6.3.1 → 6.3.2 | esphome/esphome @ `2a7d6addde` | `sh -c 'pip install -r requirements.txt -r requirements_optional.txt -r requirements_test.txt && python -m pytest -q tests/unit_tests'` |
| 24 | GHSA-mr82-8j83-vxmv / CVE-2024-3772 | pydantic | 1.10.12 → 1.10.13 | Flexget/Flexget @ `ebc2975466` | `sh -c 'pip install -r requirements.txt -r dev-requirements.txt && python -m pytest -q -n 4'` |

CWE cubiertos: 22, 78, 79, 89, 94, 248, 295, 327, 345 (×2), 352, 367/444, 400,
539, 601, 611, 669, 670, 696, 1333 (×5).

Concentración por repositorio: microblog 4, whoogle-search 4, microblog-api 3,
privacyidea 3, aiohttp-jinja2 2, supervisor 2; uno cada uno uvicorn,
starlette, bandersnatch, aiohttp-debugtoolbar, esphome, Flexget.

### 4.3 Riesgos conocidos de los candidatos SCA

- **whoogle-search (4 casos)**: sus tests consultan resultados de Google en
  vivo; si cambia el HTML o no hay red, fallan los cuatro juntos.
- **requests 2.32.0** fue retirada (*yanked*) de PyPI; un pin exacto la instala
  igual, con advertencia.
- **Avisos recientes**: lxml CVE-2026-41066 (abr-2026) y pygments CVE-2026-4539
  (mar-2026) requieren una base de Trivy al menos así de reciente. La usada es
  del 2026-10-13 (§6).
- **Suites lentas**: privacyidea (3 casos), Flexget (usa `-n 4`), supervisor.
- **Saltos de versión grandes**: black 23→24, waitress 2→3, setuptools 68→70,
  brotli 1.0→1.2, idna 3.4→3.7, dnspython 2.4→2.6 — justamente ponen a prueba
  que el bump mantenga la suite en verde.

### 4.4 Candidatos SCA rechazados

| Candidato | Dónde | Motivo |
|---|---|---|
| requests 2.31.0→2.32.0 | microblog-api @8b0b56fd | Un comentario `# via requests` aparece antes del pin |
| flask-cors 4.0.1→4.0.2 | microblog-api @4ba60cb4 | Ídem |
| flask 2.2.2→2.2.5 | microblog-api @e657d6b9 | Ídem |
| flask 2.1.3→2.2.5 | CTFd @66d49ae1 | Ídem; además las dependencias de dev solo están en pyproject |
| requests 2.31.0→2.32.0 | privacyidea @c93fbd24 | Ídem |
| jaraco-context 6.0.2→6.1.0 | Flexget @a124dbb6 | Export de uv con comentarios; deps de test fuera de requirements |
| urllib3, virtualenv, idna | detect-secrets | Manifiesto no se llama `requirements.txt` |
| dnspython, requests, pydantic | theHarvester | Ídem; además sus tests llaman servicios externos |
| setuptools 78.1.0→78.1.1 | bandersnatch @5c1e509d | Fijado en dos archivos instalados (conflicto tras el bump) |
| zipp 3.17.0→3.19.1 | Flexget @631784b3 | Marcador `python_version < "3.10"`: no se instala en 3.11 |
| multidict 6.7.1→6.9.1 | bandersnatch @825c5d68 | Aviso de oct-2026, posiblemente más nuevo que la base de Trivy (reserva) |
| gunicorn 21.2.0→22.0.0 | microblog @1cacb966 | **Pasa todo**; se dejó afuera solo para no concentrar más casos en un repo y no repetir CWE-444 (reserva) |
| orjson, sentry-sdk | supervisor | Esos commits requieren Python ≥ 3.12 |
| varios | flaskbb | Requisito `git+https://…` |
| varios | searxng, Flask-AppBuilder | Tests con nose2/unittest, no pytest |
| varios | fx-private-relay | `psycopg[c]` necesita libpq y compilador |
| todos | netbox, pythondotorg, djangoproject.com, Django-Styleguide-Example | Tests necesitan Postgres (y Redis) |
| todos | healthchecks | Runner de Django, no pytest |
| todos | flasky | Pins de 2017, no instalan en 3.11 |
| — | aws-sam-cli, freqtrade | No se siguieron: suite enorme / TA-Lib necesita librería C |

---

## 5. Reproducción: qué significa que un caso "reproduce"

Un caso entra a la muestra **solo si su oráculo se comporta como debe al
ejecutarlo de verdad**. Sin esto, la adecuación funcional de un parche de
Mendra no se puede afirmar (§7.3). Implementado en `backend/eval/reproduce.py`.

### 5.1 Criterio SAST

| Condición | Código de salida de pytest exigido |
|---|---|
| El exploit **falla** en `vulnerable` | **1** (los tests corrieron y fallaron). Un 2 (error de recolección/import), 4 (error de uso) o 5 (sin tests) **no** cuenta: el exploit nunca corrió y no prueba nada. |
| El exploit **pasa** en `fixed` | 0 |
| La base **pasa** en `vulnerable` | 0, o 5 (base vacía; §5.3) |

### 5.2 Criterio SCA

| Condición | |
|---|---|
| Trivy reporta el identificador del caso (CVE o GHSA, vía `VulnerabilityID`/`VendorIDs`) sobre `package` en `manifest_path` con la versión vulnerable | sí |
| Trivy **deja** de reportarlo con el manifiesto fijado en `fixed_version` | sí |
| La base pasa antes del bump | 0 (o 5) |
| La base pasa después del bump | 0 (o 5) |

El bump de la reproducción usa el mismo reescritor de líneas que el bumper de
producción (`sca_bumper._rewrite_version`) y se revierte al terminar.

### 5.3 Base vacía

Si el único archivo de tests del proyecto es el del exploit (p. ej.
CVE-2019-10800, codecov), la base excluye ese archivo y queda sin tests (pytest
sale con 5). No hay nada que un parche pueda romper, así que cuenta como verde.
Vul4Py trata igual la ausencia de base (su código 999). La misma regla aplica en
`run_eval` (`BASELINE_OK = (0, 5)`), así que reproducción y medición son
coherentes.

### 5.4 Calibración de ruido del entorno

Muchas suites tienen tests que fallan por el entorno y no por la
vulnerabilidad: APIs removidas en Python 3.11 (`Thread.isAlive`), tests que
necesitan red o servicios, observadores de archivos que no funcionan en
contenedores, etc. Ejemplo: webob (CVE-2024-42353) tenía 6 tests rotos por
`Thread.isAlive` en ambas versiones.

Se adoptó la regla **`auto_skip` de Vul4Py**: un test que falla en el checkout
de **referencia** es ruido y se deselecciona.

- **SAST**: referencia = **`fixed`**. Un test que falla aun con el arreglo
  humano no puede ser una puerta para un parche correcto. Se calcula **solo**
  sobre `fixed`, nunca sobre `vulnerable`, así que no puede esconder una falla
  real de la versión vulnerable. Se aplica a la base y al exploit.
- **SCA**: referencia = el proyecto **antes del bump** (versión vulnerable).
  Lo que ya fallaba antes no tiene que ver con el bump; un test que el bump
  rompa sigue visible.

Detalles:

- Los ids se leen del resumen corto de pytest (`FAILED <id> - …`,
  `ERROR <id>`); el id nunca se trunca ahí. Se fuerza `-rfE` para que ese
  resumen exista aunque el proyecto configure otro `-r` en `addopts` (pasaba
  con uvicorn: `-rxXs`).
- Un id con `::` se excluye con `--deselect`; un archivo que no se puede
  recolectar, con `--ignore`.
- Es **iterativa** (hasta 4 rondas): un archivo que falla al recolectar
  interrumpe la sesión y esconde los demás fallos hasta la ronda siguiente.
- Si el exploit entero falla en `fixed`, la calibración lo excluye todo, el
  exploit en `vulnerable` sale con 5 y el caso se descarta. Es lo correcto: el
  oráculo no funciona en este entorno.
- En comandos `sh -c '… && pytest …'` (SCA) los flags se insertan **dentro**
  del script.
- El **marco** guarda los comandos originales; la **muestra** guarda los
  calibrados; los ids excluidos quedan en `deselected_as_noise` del veredicto.

### 5.5 Entorno de ejecución y aislamiento

- **Imagen**: la del backend de Mendra (`python:3.11-slim` + git, Trivy 0.71.2,
  Gitleaks, esbuild, Semgrep vía pip). Python 3.11 coincide con el valor por
  defecto de Vul4Py.
- **Contenedor descartable por partición** (`docker run --rm`), con:
  - el código de Mendra (`backend/`) montado **solo lectura**;
  - escritura únicamente en los workspaces, en `out/` y en `corpus/`.
- **Un virtualenv por checkout** (`workspaces/<id>/<checkout>.venv`), **fuera**
  del árbol git: `git clean`, Semgrep y Trivy no lo ven, y los proyectos no
  chocan entre sí (§10, "por qué no un entorno único").
- **Instalación de cada venv**:
  1. Base común: `pip install -U pip wheel 'setuptools<81' 'pytest>=7,<9'`.
     `setuptools<81` porque la 81 eliminó `pkg_resources`, que suites viejas
     importan. pytest se mantiene en 7.x–8.x, el rango con el que Vul4Py
     validó: pytest 9 agrega avisos de deprecación que los proyectos con
     `filterwarnings = error` convierten en errores de recolección, y pytest
     < 7 no corre en Python 3.11.
  2. `install_cmds` del caso (los de Vul4Py).
  3. SAST: dependencias declaradas por el proyecto, a mejor esfuerzo (un fallo
     se tolera): extras `[test]`, `[tests]`, `[testing]`, `[dev]` y, si
     existen, `requirements.txt`, `requirements-dev.txt`,
     `requirements_dev.txt`, `dev-requirements.txt`, `requirements-test.txt`,
     `requirements_test.txt`, `test-requirements.txt`,
     `requirements-tests.txt`, `requirements/test.txt`,
     `requirements/tests.txt`, `requirements/dev.txt`, `tests/requirements.txt`,
     `test/requirements.txt`.
  4. Último paso: `pip install 'pytest>=7,<9' pytest-cov pytest-mock pytest-timeout`
     **sin** `-U`: si los requirements del proyecto dejaron un pytest dentro
     del rango, se respeta junto con sus plugins; si dejaron uno fuera, se
     vuelve al rango. Los plugins son los que más piden los `addopts` de los
     proyectos.
  5. Si un paso falla con `cython_sources` (PyYAML 5.x no compila con Cython
     3), se reintenta **solo ese paso** con la restricción `cython<3`.
  6. Un *stamp* con los comandos evita reinstalar si no cambiaron.
- **Configuración de pytest aislada**: los workspaces viven bajo `backend/`,
  cuyo `pyproject.toml` tiene la configuración de pytest **de Mendra**. Un
  proyecto sin configuración propia la heredaba (pytest busca hacia arriba),
  lo que cambiaba el `rootdir` y contaminaba sus tests. Se agregó un
  `pytest.ini` vacío en la raíz de los workspaces que corta esa búsqueda, y
  `PYTEST_ADDOPTS=--rootdir=<checkout> -rfE`.
- **Muestras maliciosas** (`.pkl` de picklescan): solo existen dentro del
  volumen del contenedor.

### 5.6 Parcheo en el lugar

Los proyectos se instalan *editable* (`pip install -e .`) en su venv, así que
una **copia** del árbol seguiría importando el código sin parchar desde el
original. Por eso los tests después del parche se corren **parchando el
checkout en el lugar** y restaurando los bytes originales al salir (aunque el
test explote). Aplica a SAST (archivo de la unidad) y SCA (manifiesto).

### 5.7 Rendimiento

- 8 contenedores en paralelo (6 SAST + 2 SCA) sobre 16 núcleos.
- Workspaces y caché de pip en **volúmenes Docker** (`mendra_eval_ws`,
  `mendra_pipcache`) en vez del bind mount de Windows: crear venvs y correr
  pytest sobre miles de archivos chicos es mucho más rápido en el sistema de
  archivos nativo del contenedor.
- Caché de pip compartida: cada paquete se descarga una sola vez.
- La última ronda de calibración **es** la corrida de referencia
  (`fixed` en SAST, antes del bump en SCA); no se repite.
- Corridas por caso SAST: exploit y base en `fixed` (1 o más, por la
  calibración) + exploit y base en `vulnerable`. SCA: base antes (con
  calibración) + base después, más dos escaneos de Trivy.

---

## 6. Ejecución de Mendra sobre la muestra (`run_eval.py`)

Llama a **las mismas funciones** que el worker de Celery en producción. Solo el
orquestador es del harness.

```
Semgrep / Trivy → RF-GATE-01 (filter_findings) → RF-SAST-02 (extract_target_unit)
→ RF-LLM-01 (propose_patch) | bumper SCA → RF-VAL-01 (validate_patch)
→ RF-GATE-02 (check_regression) → RF-VAL-02 (decide) → VCS en dry-run
```

### 6.1 Configuración de la corrida

| Parámetro | Valor | Nota |
|---|---|---|
| Modelo | `qwen2.5-coder:7b` (**Q4_K_M**, 4.7 GB) en Ollama | Elegido por la autora. El `.env` tenía `qwen2.5-coder:3b`; `config.py` y CLAUDE.md indican 7B (Q8/FP16). Se pasa como `LLM_MODEL` solo para la corrida, sin tocar `.env`. **Declarar en la tesis que se usó Q4_K_M.** |
| Temperatura | 0 | Invariante (Tier 3) |
| `format` | `json` | Invariante |
| `LLM_SEED` | 42 | |
| `num_ctx` | 8192 | Si el prompt no entra, se descarta (no se trunca la unidad) |
| Few-shot | 1 ejemplo | Mismo valor por defecto que el worker sin `Configuration` |
| Semgrep | `p/owasp-top-ten` | `SEMGREP_RULES` de producción |
| Trivy | 0.71.2, base de vulnerabilidades del **2026-10-13** | Se usa con `--skip-db-update` (la del build de la imagen) |
| Umbrales RF-VAL-02 | auto-publicar ≥ 0.85; descartar < 0.5 | Valores por defecto de la tesis, sin configuración por repo |
| VCS | **dry-run** | Los helpers de publicación del worker construyen rama, *splice* y cuerpo del MR, pero el cliente solo registra **cuándo** se habría abierto. No se crea nada. |
| GPU | RTX 3060 12 GB | |

Todo esto se graba en `out/run_meta.json` (incluido el commit de Mendra y si
el árbol estaba sucio).

### 6.2 Qué registra cada caso (`out/raw.jsonl`)

| Campo | SAST | SCA |
|---|---|---|
| `detection_vulnerable` | `TP` si un hallazgo de Semgrep con el CWE del caso se superpone a `target_unit`, si no `FN` | `TP` si Trivy reporta el id sobre el paquete en el manifiesto, si no `FN` |
| `detection_fixed` | `TN` si no hay hallazgo con ese CWE en el archivo de la versión corregida, si no `FP` | `TN` si Trivy no lo reporta con `fixed_version`, si no `FP` |
| `stopped_at` | `detection` / `gate` (RF-GATE-01) / `context` (RF-SAST-02 descarta) / `model` (abstención) / vacío = llegó a RF-VAL-02 | ídem (`model` = el bumper se abstuvo) |
| `syntactic_valid` | `ast.parse` del archivo parchado | el manifiesto parseado con su gramática |
| `exploit_fails_before` / `exploit_passes_after` | exploit rojo antes, verde después; el "después" se le pasa a `decide()` como `tests_pass` | — |
| `baseline_green_before` / `_after` | base antes / después del parche | base antes / después del bump |
| `rule_cleared`, `scope_ok` | RF-GATE-02 (re-ejecución de la regla; diff dentro de la unidad) | ídem con Trivy |
| `functional_adequate` | válido **y** exploit verde después **y** base verde después | válido **y** id limpio **y** base verde después |
| `decision`, `decision_reasons` | salida de `decide()` | ídem |
| `confidence` | la del LLM | la del bumper |
| `abstention_reason` | `residual_risk` de la abstención | ídem |
| `time_to_decision_s`, `time_to_pr_s` | §6.3 | ídem |
| `fix_spans_single_unit` | del corpus | — |
| `error` | caída de infraestructura (workspace sin preparar, motor caído, Ollama caído) | ídem |

`functional_adequate` queda **vacío** (no verificable) si la base no estaba
verde antes del parche o (SAST) el exploit no fallaba antes: un verde después
no diría nada del parche. Con la muestra tomada solo de casos que reproducen,
esto no debería ocurrir salvo inestabilidad.

Una caída de Ollama se registra como `error`, **no** como abstención (en
producción `propose_patch` la convierte en abstención para no publicar nunca;
para medir es infraestructura, no comportamiento del modelo).

### 6.3 Reloj del tiempo a PR

- **Arranca** cuando el motor emite el hallazgo (después de los pasos que solo
  establecen la verdad de referencia: escanear la versión corregida y correr
  los tests antes del parche).
- **Termina** cuando el cliente dry-run "abre" el MR, para decisiones
  `auto_publish` y `human_review`. Para `human_review` se asume aprobación
  inmediata: el tiempo cubre solo la máquina, no la espera del revisor.
- La base después del parche corre **después** del MR simulado, así que no
  entra en el tiempo.
- `time_to_decision_s` = desde el hallazgo hasta la salida de `decide()`.

---

## 7. Métricas (`out/summary.json`, `report.py`)

Por vía y en total. Los casos con `error` se cuentan aparte y quedan fuera de
todas las tasas (una caída no es evidencia sobre el pipeline).

### 7.1 Detección

- **TPR** = TP / (TP + FN) sobre las versiones vulnerables.
- **TNR** = TN / (TN + FP) sobre las versiones corregidas.

### 7.2 Remediación

- **Intento**: el caso fue detectado, pasó RF-GATE-01 y el modelo/bumper
  devolvió `can_fix: true`.
- **Abstención**: `can_fix: false` (una salida mal formada del LLM también
  cuenta como abstención). **Categoría propia**, no un parche fallido
  (invariante 4: "honest abstention is a valid result").
- **Tasa de abstención** = abstenciones / (intentos + abstenciones).
- **Desenlaces** sobre los casos que llegaron al modelo (intentos +
  abstenciones), cada uno con número y proporción:
  - parche válido (`syntactic_valid`),
  - parche adecuado (`functional_adequate`),
  - abstención,
  - fallo de alcance (`scope_ok = false`, rechazo de GATE-02).
- **Compuertas** (`syntactic_validity`, `functional_adequacy`,
  `rule_cleared`, `scope_ok`): `rate` sobre todos los intentos y
  `rate_verified` excluyendo los intentos donde el chequeo no pudo correr.
- **Decisiones**: conteo de `auto_publish` / `human_review` / `discard`.

### 7.3 Resolubilidad en una unidad (solo SAST)

Los casos se separan por `fix_spans_single_unit`; para cada grupo: casos,
detectados y los mismos desenlaces del §7.2. Responde: "de los casos cuyo
arreglo humano cabe en una unidad, ¿cuántos resuelve Mendra?", y "en los
multiunidad, ¿se abstiene o lo frena GATE-02, como se espera por diseño?".

### 7.4 Tiempos

Tiempo a PR y tiempo a decisión: n, mediana, mínimo–máximo, media.
`by_case.csv` permite separar por `decision` (automático vs. revisado).

### 7.5 Corpus

Por vía: casos del marco, cuántos reproducen, cuántos se descartaron y por qué
(lista completa con motivos).

---

## 8. Muestreo

`python -m eval.reproduce --track sast --select 50 --seed 42` (y `sca --select 15`):

1. Lee el marco y los veredictos; exige veredicto para **todos** los casos del
   marco.
2. Elegibles = ids que reproducen, **ordenados**.
3. `random.Random(42).sample(elegibles, min(N, len(elegibles)))`.
4. Escribe la muestra en el **orden del marco** (diffs limpios entre sorteos),
   con los comandos calibrados de cada veredicto.

Sortear entre todos los que reproducen equivale a barajar el marco con la
semilla y tomar los primeros N que reproducen; se eligió validar el marco
entero porque con 60 casos y una tasa de descarte desconocida igual habría que
procesar casi todos. Se descartó "sortear 50 primero y reponer los que no
reproducen" porque complica la descripción del procedimiento sin ahorro real.

---

## 9. Resultados de la reproducción

> Corrida en curso al momento de escribir. Esta sección se completa al
> terminar: tabla por caso con veredicto, códigos de salida, tests excluidos
> como ruido y motivo de descarte.

Descartes observados hasta ahora, con su causa:

| Caso | Vía | Causa |
|---|---|---|
| CVE-2020-6802 (bleach) | SAST | El código de 2020 importa `collections.Mapping`, eliminado en Python 3.10: no corre en 3.11 |
| CVE-2017-16618 (owlmixin) | SAST | El código vulnerable llama `yaml.load(x)` sin `Loader` (justamente la vulnerabilidad); PyYAML 6 lo rechaza, así que la versión vulnerable no funciona en un entorno moderno (8 tests fallan solo en `vulnerable`) |
| CVE-2019-1010017 (libnmap) | SAST | Todos sus tests de exploit fallan también en `fixed` (necesitan servicios externos): oráculo inutilizable |
| CVE-2019-10800 (codecov) | SAST | Base vacía; **se recupera** al aplicar la regla del §5.3 (se re-corre) |
| CVE-2022-29217 (pyjwt) | SAST | El exploit falla también en `fixed` y la base falla en `vulnerable` (en la tercera reproducción; posiblemente la misma causa de pytest del ítem 14 de la bitácora) |
| CVE-2023-41040, CVE-2022-24439 (GitPython) | SAST | La suite de GitPython necesita su propio repositorio clonado en una rama (no en HEAD desacoplado) y con los submódulos `gitdb`/`smmap` inicializados (`TypeError: HEAD is a detached symbolic reference`, `NoSuchPathError …/smmap`) |
| starlette / black (CVE-2024-21503) | SCA | Una dependencia transitiva sin versión fija (`python-multipart`) emite un `PendingDeprecationWarning` que la configuración del proyecto (`filterwarnings = error`) convierte en error al importar el `conftest.py`: no corre ningún test, no hay nada que calibrar |

---

## 10. Bitácora de decisiones e incidencias

En orden cronológico. Útil para la sección de metodología y amenazas a la
validez.

1. **Primer intento con agentes de investigación (SAST 14 casos).** Una
   primera pasada exigía "arreglo localizado en una unidad" como criterio de
   **inclusión** y dio 14 casos de 61 (techo del dataset bajo esa regla), con
   `cwe` como lista. Se replanteó: la regla de una unidad pasó a ser un
   **dato** (`fix_spans_single_unit`) y no un filtro, para medir cómo se
   comporta Mendra también en los multiunidad; y `cwe` pasó a texto único
   (`prepare.py` lo valida así; soportar listas habría sido abstracción
   especulativa).
2. **Primer intento SCA abortado** (lo frenó la autora). El segundo agente
   reaprovechó clones y caché de OSV y entregó 24 candidatos verificados.
3. **Unidad objetivo**: la primera versión del mapeo tomaba la clase entera
   como unidad cuando cambiaba un atributo de clase o se insertaba un método
   (p. ej. CVE-2024-29033 quedaba como una "unidad" de 320 líneas), y no
   anclaba inserciones dentro de diccionarios de módulo. Corregido; la cuenta
   final de casos de una unidad (19) coincide con el análisis independiente
   anterior (14 + 4 "función + constante" + CVE-2024-51998, que antes se
   excluía por su test override).
4. **Overrides de Vul4Py con CRLF**: leídos desde los objetos git.
5. **Primera reproducción contaminada** (descartada entera): la configuración
   de pytest de Mendra se filtraba a los proyectos sin configuración propia;
   cambiaba el `rootdir`, los `--deselect` no coincidían y 4 de los primeros 5
   casos parecían no reproducir. Corregido con el `pytest.ini` vacío y
   `--rootdir` (§5.5).
6. **Calibración de una sola pasada**: no veía fallos escondidos detrás de un
   error de recolección. Pasó a ser iterativa.
7. **Dependencias de test faltantes y `pkg_resources`** (segunda reproducción
   descartada entera): muchos casos salían con código 2 o 4 en ambas
   versiones por `trustme`, `pytest-cov` (pedido por `addopts`) o
   `pkg_resources` (eliminado en setuptools 81). Se agregó la base común y la
   instalación de dependencias de test declaradas (§5.5). Se re-corrieron
   **todos** los casos con el procedimiento nuevo, incluidos los que ya
   reproducían, para que el procedimiento sea uno solo.
8. **Proyectos que ocultan el resumen de fallos** (`addopts = -rxXs`): se
   fuerza `-rfE`.
9. **`--deselect` fuera de `sh -c`** en SCA: los flags le llegaban a `sh` y no
   a pytest. Corregido.
10. **Carrera al crear el archivo de veredictos** sobre el montaje 9p de Docker
    Desktop: dos contenedores creándolo a la vez fallaban; el lanzador lo crea
    antes.
11. **Rendimiento** (pedido de la autora): caché de pip compartida, volúmenes
    Docker, sin corridas duplicadas, 8 contenedores (§5.7). Se evaluó y
    descartó "sortear 50 primero y correr directo" (§8) y "correr todo en un
    único entorno" (choques de versiones entre casos —p. ej. tres versiones de
    bleach, de GitPython, numpy fijado por picklescan—, dos versiones del
    mismo paquete por caso, varios casos son de paquetes que Mendra usa
    —jinja2, werkzeug, requests, urllib3, h11, starlette— y código no
    confiable).
12. **Base vacía** = verde (§5.3), en reproducción y en `run_eval`.
13. **Modelo**: discrepancia `.env` (3B) vs. tesis (7B Q8). La autora eligió
    7B Q4_K_M ya descargado.
14. **Versión de pytest y orden de instalación** (tercera reproducción
    descartada entera, con 29/60 SAST y 11/24 SCA procesados). La tasa de
    reproducción SAST era del 38% y la mayoría de los descartes tenía la
    misma firma en ambas versiones: pytest no arrancaba
    (`pytest has no attribute StashKey`, `AssertionRewritingHook… find_spec`,
    `PytestRemovedIn8Warning`) o fallaba al recolectar por un aviso de
    pytest 9 (`PytestRemovedIn10Warning`). Causas: los requirements de
    desarrollo de algunos proyectos bajaban pytest a una versión vieja que
    chocaba con los plugins nuevos o no corre en 3.11, y pytest 9 rompía los
    proyectos con `filterwarnings = error`. Corrección: pytest 7.x–8.x y
    plugins instalados al final sin forzar versión (§5.5); `requirements.txt`
    entre las dependencias de mejor esfuerzo (picklescan necesitaba
    `aiohttp`); reintento con `cython<3` (OctoPrint). Probado con 3 casos que
    antes se descartaban (requests CVE-2023-32681, urllib3 CVE-2025-50181,
    picklescan CVE-2025-1716): los tres reproducen. Se re-corrieron ambas vías
    completas. Los veredictos descartados se guardaron en
    `out/superseded/`.

---

## 11. Amenazas a la validez

**Internas**

- **Entorno moderno vs. época del código**: todo corre en Python 3.11 con
  dependencias actuales. Casos de 2017–2020 pueden no reproducir por motivos
  ajenos a la vulnerabilidad (CVE-2020-6802, CVE-2017-16618). Esto sesga la
  muestra hacia casos más recientes.
- **Calibración de ruido**: deselecciona tests; si un test ruidoso también
  cubría el comportamiento del parche, se pierde esa señal. Mitigado
  calculándola solo sobre la referencia (`fixed` / antes del bump) y
  registrando cada id excluido.
- **Dependencias de test a mejor esfuerzo**: heurística sobre nombres de
  extras y archivos; un caso puede quedar sin alguna dependencia y
  descartarse.
- **CWE único por caso**: en los 7 casos con varios CWE, si Semgrep reporta
  otro, cuenta como FN.
- **Unidad objetivo por heurística** (función de mayor peso del diff humano).
- **Tiempo a PR** con aprobación humana inmediata y VCS simulado: mide tiempo
  de máquina, no el ciclo real con GitLab.
- **Base de Trivy fija** (2026-10-13): avisos posteriores no se detectarían.

**Externas**

- **Un solo lenguaje** (Python) y un solo ecosistema de dependencias (PyPI).
- **Fuente única para SAST** (Vul4Py) y concentración por repositorio
  (picklescan 6 casos; en SCA microblog y whoogle-search 4 cada uno).
- **Cuantización Q4_K_M** en lugar de Q8/FP16.
- **Ruleset `p/owasp-top-ten`**: la detección mide este ruleset, no Semgrep en
  general.

**De constructo**

- "Funcionalmente adecuado" = el test de explotación de los mantenedores pasa
  y la base sigue verde. Un parche puede pasar ese test sin cerrar variantes
  de la vulnerabilidad que el test no cubre.

---

## 12. Archivos y cómo reproducir

| Archivo | Contenido | En git |
|---|---|---|
| `backend/eval/corpus/frame_sast.jsonl` | Marco SAST (60) | sí |
| `backend/eval/corpus/frame_sca.jsonl` | Marco SCA (24) | sí |
| `backend/eval/corpus/test_overrides/` | Tests de Vul4Py ya parcheados | sí |
| `backend/eval/corpus/sast.jsonl`, `sca.jsonl` | Muestras sorteadas (comandos calibrados) | sí |
| `backend/eval/out/reproduce_<vía>.jsonl` | Veredicto por caso del marco | no (`out/` ignorado) |
| `backend/eval/out/raw.jsonl` | Un registro por caso de la corrida | no |
| `backend/eval/out/run_meta.json` | Configuración de la corrida | no |
| `backend/eval/out/by_case.csv`, `summary.json` | Métricas | no |
| volumen `mendra_eval_ws`: `<id>/logs/*.log` | Salida completa de cada corrida de tests | no |

Al cerrar la evaluación, copiar `out/` a una carpeta versionada (p. ej.
`docs/results/`) para que los números del capítulo queden atados a un commit.

Comandos (desde la raíz del repo; ver `backend/eval/README.md`):

```bash
# reproducción (por partición; --resume permite paralelizar)
docker run --rm --env-file .env -e PIP_CACHE_DIR=/pipcache \
  -v "$PWD/backend:/app:ro" -v mendra_eval_ws:/app/eval/workspaces -v mendra_pipcache:/pipcache \
  -v "$PWD/backend/eval/out:/app/eval/out" -v "$PWD/backend/eval/corpus:/app/eval/corpus" \
  -w /app mendra-vuln-remediation-app python -m eval.reproduce --track sast --resume

# muestreo
… python -m eval.reproduce --track sast --select 50 --seed 42
… python -m eval.reproduce --track sca  --select 15 --seed 42

# corrida y reporte (con Ollama en el host)
… -e LLM_MODEL=qwen2.5-coder:7b … python -m eval.prepare
… -e LLM_MODEL=qwen2.5-coder:7b … python -m eval.run_eval
… python -m eval.report
```

Determinismo: SHAs fijados (se rechazan nombres de rama), semilla de muestreo
42, `temperature 0` y `LLM_SEED 42`.

---

## 13. Pendientes

- [ ] Terminar la reproducción y completar §9 con la tabla por caso.
- [ ] Re-correr los casos descartados solo por base vacía.
- [ ] Analizar el descarte de CVE-2022-29217.
- [ ] Sortear 50 SAST y 15 SCA (o todos los que reproduzcan).
- [ ] Correr `run_eval` + `report` y volcar las métricas en una sección de
      resultados.
- [ ] Versionar `out/` final en `docs/results/`.
- [ ] Actualizar §3.4 de la tesis (CVEfixes → Vul4Py) y declarar Q4_K_M.
