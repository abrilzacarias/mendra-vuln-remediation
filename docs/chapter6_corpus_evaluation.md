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

---

## 14. Extensión a 30 SCA

La muestra SCA tenía 14 casos (los que reproducían de los 24 del marco, §4.2).
Para llegar a 30 se buscaron candidatos nuevos con los mismos criterios del
§4.1, se agregaron **al final** de `frame_sca.jsonl` (las 24 líneas
originales quedan intactas y en su lugar), se reprodujeron solo los nuevos y
se sortearon 16 de los que reproducen. Las 14 líneas de `sca.jsonl` no se
tocaron; las 16 nuevas van al final, con los comandos calibrados.

### 14.1 Método de búsqueda

A diferencia de la primera pasada (§4.1, lectura manual de manifiestos), esta
se hizo con un script de cribado ejecutado en la imagen del backend
(contenedor descartable, sin instalar ni ejecutar código de los proyectos):

1. **Repositorios**: ~70 proyectos Python de GitHub con `requirements.txt`
   de pines exactos (Dependabot, pip-compile o export de poetry) y suite
   pytest: aio-libs, encode, bots de `python/*`, docker-py, auth0, esphome,
   timesketch, probe-scraper, aider, certbot, ejemplos de Azure-Samples y
   pamelafox, etc. Se excluyeron de entrada microblog, microblog-api y
   whoogle-search (ya 4 casos cada uno).
2. **Historia**: clon completo; para cada archivo llamado exactamente
   `requirements.txt` (en la raíz o en un subdirectorio) se recorrió cada
   commit desde 2023-01-01 que lo modifica (`--first-parent`) y se leyeron sus
   pines `paquete==versión`. Para cada par (paquete, versión) se tomó el
   commit **más nuevo** que lo fija: el estado justo antes de que el proyecto
   lo actualizara.
3. **OSV** (`POST /v1/query` por par y `GET /v1/vulns/<id>`): avisos no
   retirados, con alias GHSA; `fixed_version` = el menor evento `fixed`
   mayor que la versión vulnerable en un rango que la contiene.
4. **PyPI JSON**: la versión corregida existe y no está *yanked*; la
   vulnerable tiene wheel para CPython 3.11 / manylinux x86_64 o
   `py3-none-any` (la imagen no tiene compilador C).
5. **Trivy de la imagen** (0.71.2, base 2026-10-13, `--skip-db-update`) sobre
   un `requirements.txt` de una línea: reporta el GHSA/CVE con la versión
   vulnerable y **no** con la corregida. Descarta de antemano avisos
   posteriores a la base y diferencias de rango entre OSV y Trivy.
6. **Línea del bumper**: la primera línea que contiene el nombre del paquete
   debe ser su pin (§4.1). El cribado comprobaba que esa línea *empezara* por
   el nombre, lo que deja pasar prefijos como `setuptools-rust` (ver el
   descarte de certbot en §14.3).
7. **Revisión manual** por proyecto en el commit elegido: comando de tests
   que instala desde el propio manifiesto, ningún otro archivo instalado fija
   el mismo paquete, sin requisitos `git+`, sin submódulos necesarios,
   compatible con Python 3.11.

Diversidad: como máximo 2 casos por proyecto (esphome y aiohttp-debugtoolbar
ya tenían 1; se agregó 1 a cada uno), ningún par (paquete, aviso) repetido
ni con el marco original ni entre los nuevos, y saltos de parche cuando un
paquete tenía varios avisos.

### 14.2 Candidatos (30, líneas 25–54 de `frame_sca.jsonl`)

| # | Caso | Paquete | Vulnerable → corregida | Proyecto @ commit | Veredicto |
|---|---|---|---|---|---|
| 25 | GHSA-34jh-p97f-mpxf / CVE-2024-37891 | urllib3 | 2.2.1 → 2.2.2 | Azure-Samples/openai-chat-app-quickstart @ `56fac93377` (`src/requirements.txt`) | reproduce |
| 26 | GHSA-g7vv-2v7x-gj9p / CVE-2024-34062 | tqdm | 4.66.2 → 4.66.3 | Azure-Samples/openai-chat-app-quickstart @ `58149273f2` (`src/requirements.txt`) | reproduce |
| 27 | GHSA-jfmj-5v4g-7637 / CVE-2024-5569 | zipp | 3.19.0 → 3.19.1 | Azure-Samples/azure-search-openai-demo @ `f16c26b18c` (`app/backend/requirements.txt`) | reproduce (13) |
| 28 | GHSA-27mf-ghqm-j3j8 / CVE-2024-52303 | aiohttp | 3.10.10 → 3.10.11 | aio-libs/aiohttp-debugtoolbar @ `3747265af2` | reproduce (1) |
| 29 | GHSA-6vqw-3v5j-54x4 / CVE-2024-26130 | cryptography | 42.0.3 → 42.0.4 | aio-libs/aiohttp-security @ `ce5de66a1b` | reproduce |
| 30 | GHSA-45c4-8wx5-qw6w / CVE-2023-37276 | aiohttp | 3.8.4 → 3.8.5 | aio-libs/aiohttp-security @ `aa73688eb5` | reproduce |
| 31 | GHSA-jfhm-5ghh-2f97 / CVE-2023-49083 | cryptography | 41.0.5 → 41.0.6 | aio-libs/aiohttp-session @ `52019d263c` | **descarte** |
| 32 | GHSA-mrfv-m5wm-5w6w / CVE-2025-69277 | pynacl | 1.6.1 → 1.6.2 | aio-libs/aiohttp-session @ `4ea1692d7a` | reproduce (24) |
| 33 | GHSA-9548-qrrj-x5pj / CVE-2025-53643 | aiohttp | 3.12.13 → 3.12.14 | aio-libs/aiohttp-sse @ `8ac6c4930b` | reproduce |
| 34 | GHSA-v845-jxx5-vc9f / CVE-2023-43804 | urllib3 | 2.0.4 → 2.0.6 | auth0/auth0-python @ `cd35bba3b5` | reproduce |
| 35 | GHSA-gfw2-4jvh-wgfg / CVE-2023-47627 | aiohttp | 3.8.5 → 3.8.6 | auth0/auth0-python @ `3aa6cdd391` | reproduce |
| 36 | GHSA-45x7-px36-x8w8 / CVE-2023-48795 | paramiko | 2.11.0 → 3.4.0 | docker/docker-py @ `976c84c481` | reproduce |
| 37 | GHSA-9hjg-9r4m-mvj7 / CVE-2024-47081 | requests | 2.31.0 → 2.32.4 | docker/docker-py @ `976c84c481` | **descarte** |
| 38 | GHSA-cpwx-vrp4-4pq7 / CVE-2025-27516 | jinja2 | 3.1.4 → 3.1.6 | encode/httpcore @ `8b8ab18bc7` | reproduce |
| 39 | GHSA-79v4-65xg-pq4g / CVE-2024-12797 | cryptography | 44.0.0 → 44.0.1 | encode/httpx @ `0cb7e5a2e7` | reproduce (2) |
| 40 | GHSA-gc5v-m9x4-r6x2 / CVE-2026-25645 | requests | 2.32.5 → 2.33.0 | esphome/esphome @ `7a40759567` | reproduce (4) |
| 41 | GHSA-5wmx-573v-2qwq / CVE-2025-69534 | markdown | 3.8 → 3.8.1 | google/timesketch @ `fad18817bc` | reproduce |
| 42 | GHSA-hrfv-mqp8-q5rw / CVE-2023-46136 | werkzeug | 2.3.7 → 2.3.8 | mozilla/probe-scraper @ `3e2387b03e` | reproduce |
| 43 | GHSA-gmj6-6f8f-6699 / CVE-2024-56201 | jinja2 | 3.1.3 → 3.1.5 | mozilla/probe-scraper @ `2b261116dd` | reproduce |
| 44 | GHSA-hc5x-x2vx-497g / CVE-2024-6827 | gunicorn | 21.2.0 → 22.0.0 | pamelafox/flask-charts-api-container-app @ `7de351032c` (`src/requirements.txt`) | reproduce |
| 45 | GHSA-428g-f7cq-pgp5 / CVE-2025-68480 | marshmallow | 3.21.3 → 3.26.2 | pamelafox/flask-charts-api-container-app @ `f2eb1b3fdd` (`src/requirements.txt`) | reproduce |
| 46 | GHSA-3f63-hfp8-52jq / CVE-2023-50447 | pillow | 9.5.0 → 10.2.0 | pamelafox/staticmaps-function @ `c9342da11d` | **descarte** |
| 47 | GHSA-g92j-qhmh-64v2 / CVE-2024-40647 | sentry-sdk | 2.7.1 → 2.8.0 | python/bedevere @ `e66ff532e4` | reproduce |
| 48 | GHSA-54p9-h82j-f925 / CVE-2026-104874 | multidict | 6.7.1 → 6.9.1 | python/bedevere @ `d68747c327` | reproduce |
| 49 | GHSA-cq5v-8q36-5273 / CVE-2026-69244 | aiohttp | 3.14.1 → 3.14.3 | python/blurb_it @ `de73e84e7d` | reproduce |
| 50 | GHSA-j8r2-6x86-q33q / CVE-2023-32681 | requests | 2.30.0 → 2.31.0 | Aider-AI/aider @ `05b0597f8b` | reproduce (3) |
| 51 | GHSA-xqr8-7jwr-rhp7 / CVE-2023-37920 | certifi | 2023.5.7 → 2023.7.22 | Aider-AI/aider @ `05b0597f8b` | reproduce (3) |
| 52 | GHSA-8495-4g3g-x7pr / CVE-2024-52304 | aiohttp | 3.9.5 → 3.10.11 | Azure-Samples/openai-chat-app-entra-auth-builtin @ `c2684a6716` (`src/requirements.txt`) | **descarte** |
| 53 | GHSA-5rjg-fvgr-3xxf / CVE-2025-47273 | setuptools | 78.1.0 → 78.1.1 | certbot/certbot @ `16f858547f` (`tools/requirements.txt`) | **descarte** |
| 54 | GHSA-w3h3-4rj7-4ph4 / CVE-2024-1135 | gunicorn | 21.2.0 → 22.0.0 | pamelafox/simple-flask-api-container @ `209ab147c1` (`src/requirements.txt`) | reproduce |

Entre paréntesis, los tests excluidos como ruido por la calibración del §5.4
(referencia = antes del bump). 30 avisos distintos, 18 paquetes, 21
proyectos. Saltos de versión mayor: paramiko 2→3, pillow 9→10, gunicorn
21→22 (×2). Avisos muy recientes, todos presentes en la base de Trivy del
2026-10-13 (lo verificó el paso 5): multidict CVE-2026-104874 (publicado el
2026-10-05), aiohttp CVE-2026-69244 (2026-08) y requests CVE-2026-25645
(2026-03). El primero confirma que la reserva "multidict 6.7.1→6.9.1" del
§4.4 sí está en la base.

Comandos base: cada uno instala desde el manifiesto del caso, o desde un
archivo que lo incluye con `-r` (p. ej. `requirements-dev.txt` →
`-r src/requirements.txt`). En entra-auth-builtin el `requirements-dev.txt`
incluía además `scripts/requirements.txt`, que fija el mismo aiohttp, así que
se instala solo `src/requirements.txt` más las herramientas de test. En
azure-search-openai-demo se tomó el commit `f16c26b18c`, donde
`requirements-dev.txt` ya no incluía `scripts/requirements.txt` (en commits
anteriores ese archivo fijaba también pillow y tqdm), y se ignora
`tests/e2e.py` (Playwright con navegador).

### 14.3 Rechazos

**Antes de entrar al marco** (revisión manual, paso 7):

| Candidato | Motivo |
|---|---|
| Azure-Samples/image-search-aisearch (werkzeug, quart) | No tiene suite de tests |
| mitre/caldera (reportlab, setuptools) | `donut-shellcode` solo existe como sdist (requiere compilador) y los plugins son submódulos git |
| python/miss-islington (redis) | Requisito `git+https://…` (cherry-picker) |
| aio-libs/aiohttp-devtools | Su `requirements.txt` fija `pytest==6.2.5` en todos los commits candidatos |
| python/buildmaster-config | Sin tests (configuración de buildbot) |
| Azure-Samples/Cosmic-Food-RAG-app (orjson) | Apunta a Python 3.12; las dependencias de test están solo en `src/pyproject.toml` |
| aio-libs/aiocache (redis) | La suite necesita Redis y Memcached |
| CTFd/CTFd | Mismos motivos del §4.4 |
| certbot (markdown-it-py 2.1.0, feb-2023) | Pines de 2023 en `tools/requirements.txt` con riesgo de sdists sin compilador; se dejó solo el caso de 2025 |
| Kludex/uvicorn (cryptography) | El caso del marco original ya falló después del bump (§9) y solo ofrecía otro aviso de cryptography |
| Pares repetidos | P. ej. gunicorn CVE-2024-6827 en simple-fastapi-container, urllib3 CVE-2024-37891 en docker-py/probe-scraper/httpcore: un solo proyecto por par |

**En la reproducción** (5 de 30):

| Caso | Causa |
|---|---|
| cryptography CVE-2023-49083 (aiohttp-session @52019d26) | Base roja antes y después del bump: errores de *teardown* de pytest-aiohttp/pluggy (`PluggyTeardownRaisedWarning`, `DeprecationWarning`) convertidos en error por `filterwarnings = error`. Cada ronda de calibración destapaba errores nuevos y se agotaron las 4 rondas (60 tests excluidos, 2 errores pendientes). Ruido del entorno, no del bump. |
| requests CVE-2024-47081 (docker-py @976c84c4) | **El bump rompe la suite**: 5 tests de sockets Unix (`test_*pool_size_unix`, `UnixSocketStreamTest`) fallan con requests 2.32.4 y pasan con 2.31.0. Es la incompatibilidad conocida de docker-py con requests ≥ 2.32 (adaptador `http+docker`). |
| pillow CVE-2023-50447 (staticmaps-function @c9342da1) | **El bump rompe la suite**: Pillow 10 eliminó `ImageDraw.textsize`, que usa py-staticmaps (`AttributeError`). Salto de versión mayor. |
| aiohttp CVE-2024-52304 (openai-chat-app-entra-auth-builtin @c2684a67) | **El bump no instala**: aiohttp 3.10.11 exige un `yarl` más nuevo que el `yarl==1.9.4` fijado en el mismo archivo (`ResolutionImpossible`). Subir una sola línea no alcanza cuando el manifiesto fija también las transitivas. |
| setuptools CVE-2025-47273 (certbot @16f85854) | Falla en `prepare`: la primera línea que contiene `setuptools` es `setuptools-rust==1.11.1` (`-` ordena antes que `=`), así que `_find_dep_line` no devuelve el pin. Es la limitación del bumper descrita en §4.1; el cribado no la detectó (paso 6). |

Tres de los cinco descartes (docker-py, staticmaps, entra-auth) son
**regresiones reales del bump**, no fallas del harness: justamente lo que
RF-VAL-01 debería frenar en producción. Quedan fuera de la muestra por el
criterio del §5.2 (base verde después del bump), lo que sesga la muestra SCA
hacia bumps que no rompen; conviene declararlo en amenazas a la validez
(§11).

Ejecución: 3 contenedores descartables `mendra-corpus-sca-r{0,1,2}` en
paralelo con `python -m eval.reproduce --track sca --cases <30 ids> --resume`
(backend montado solo lectura; volúmenes `mendra_eval_ws` y
`mendra_pipcache`; `out/` y `corpus/` con escritura). Los veredictos se
agregaron a `out/reproduce_sca.jsonl` (54 líneas, una por caso del marco); la
salida de cada contenedor está en `out/repro_sca_ext_{0,1,2}.log`.
**Reproducen 25 de 30**; alcanzó la primera ronda y no hicieron falta rondas
extra de búsqueda.

### 14.4 Sorteo

No se usó `reproduce --select`: reescribe `sca.jsonl` entero y volvería a
sortear los 14 existentes. En su lugar:

1. Elegibles = los 25 ids nuevos que reproducen, **en el orden del marco**
   (líneas 25–54).
2. `random.Random(42).sample(elegibles, 16)`.
3. Los 16 se agregan al final de `sca.jsonl` en orden del marco, con el
   `baseline_test_cmd` calibrado de su veredicto (igual que `--select`).

Sorteados (16): urllib3 CVE-2024-37891 (openai-chat-app-quickstart), tqdm
CVE-2024-34062 (openai-chat-app-quickstart), zipp CVE-2024-5569
(azure-search-openai-demo), aiohttp CVE-2024-52303 (aiohttp-debugtoolbar),
cryptography CVE-2024-26130 (aiohttp-security), aiohttp CVE-2025-53643
(aiohttp-sse), urllib3 CVE-2023-43804 (auth0-python), jinja2 CVE-2025-27516
(httpcore), requests CVE-2026-25645 (esphome), markdown CVE-2025-69534
(timesketch), gunicorn CVE-2024-6827 (flask-charts-api-container-app),
multidict CVE-2026-104874 (bedevere), aiohttp CVE-2026-69244 (blurb_it),
requests CVE-2023-32681 (aider), certifi CVE-2023-37920 (aider) y gunicorn
CVE-2024-1135 (simple-flask-api-container).

Reproducen pero no salieron (9, reserva): aiohttp CVE-2023-37276
(aiohttp-security), pynacl CVE-2025-69277 (aiohttp-session), aiohttp
CVE-2023-47627 (auth0-python), paramiko CVE-2023-48795 (docker-py),
cryptography CVE-2024-12797 (httpx), werkzeug CVE-2023-46136 y jinja2
CVE-2024-56201 (probe-scraper), marshmallow CVE-2025-68480
(flask-charts-api-container-app), sentry-sdk CVE-2024-40647 (bedevere).

Muestra SCA resultante: **30 casos** (14 + 16). Entre los 16 nuevos,
openai-chat-app-quickstart y aider aportan 2 cada uno y el resto 1 (esphome
queda con 2 en total). Salto de versión mayor en los 16: solo gunicorn
21→22 (×2); el resto son bumps de parche o de versión menor (multidict
6.7→6.9, requests 2.32→2.33). Aiohttp aparece 3 veces con avisos distintos.

Nota para `run_eval`: estos 16 casos no están en el `first_cut` de
`out/run_metadata.json`; el runner los agrega como casos nuevos (es
reanudable) y exige que la huella de la configuración congelada (`eval-v1`)
no haya cambiado. Sus workspaces de reproducción están en el volumen
`mendra_eval_ws`; si la corrida usa el bind mount `backend/eval/workspaces`,
`prepare` los clona de nuevo.

---

## 15. Extensión a 50 SAST

La muestra SAST tenía 34 casos: los que reproducían de los 60 del marco
(§3.7–3.8). El marco del Top 10 quedó agotado, así que para llegar a 50 hacían
falta 16 casos más. No se rescató ningún descarte del marco original.

### 15.1 Decisión: población ampliada a CWE fuera del Top 10

La autora decidió ampliar la población con los **37 casos de Vul4Py cuyo CWE
está fuera del OWASP Top 10** (tabla "Casos con CWE fuera del Top 10" del
§3.2). No se usó otra fuente. A partir de esta extensión, la población SAST
pasa a ser "Vul4Py con CWE asignado en OSV", no solo "Vul4Py ∩ Top 10". La
muestra mezcla las dos subpoblaciones y hay que declararlo en el texto (los
CWE nuevos son en su mayoría DoS y agotamiento de recursos: CWE-400, 770,
674, 1333, 409, 407).

Las líneas nuevas se agregaron **al final** de `frame_sast.jsonl` (líneas
61–95). Las 60 originales quedaron byte a byte iguales y en su lugar.
`prepare.load_cases("sast", frame=True)` valida las 95.

### 15.2 Construcción de las líneas (mismo método del §3.4–3.6)

El script de construcción original no estaba en el repositorio, así que se
reimplementó (en un contenedor descartable, leyendo solo objetos git de clones
*blobless*, sin ejecutar código de los proyectos) y se **validó contra las 60
líneas existentes** antes de usarlo con los 37 casos nuevos:

| Campo | Coincide con el marco original |
|---|---|
| `vulnerable_commit`, `fixed_commit`, `cwe_osv` | 60/60 |
| `exploit_test_cmd`, `baseline_test_cmd`, `install_cmds`, `test_files` | 60/60 |
| `fix_spans_single_unit`, `fix_scope` | 60/60 |
| `target_unit` | 56/60 |
| Overrides de tests ya aplicados (`corpus/test_overrides/`) | 7/7 (idénticos salvo CRLF del árbol de trabajo en Windows) |

Las 4 diferencias de `target_unit`: CVE-2024-9701 (fijado a mano, §3.5),
CVE-2025-61765 y CVE-2025-61920 (empate de peso entre funciones; el marco
original no siguió un desempate reconocible) y CVE-2024-53865 (el marco tomó
la función externa `logged_api_call` y no la anidada de mayor peso). Al
reimplementar se explicitaron algunos detalles del §3.5 que el texto no
decía:

- un *hunk* se asigna a la función (o sentencia) que contiene **todo** su
  rango en la versión vulnerable; uno que se sale de la función (p. ej. por
  líneas en blanco) queda sin unidad;
- se ignoran los *hunks* que solo tocan `import`, **comentarios o líneas en
  blanco**;
- una inserción pura que no cae dentro de una sentencia vulnerable se ubica
  por la versión corregida (así se reconoce una constante de módulo nueva:
  "función + constante");
- empate de peso: gana la primera unidad en el orden del diff.

Entre los 35 casos nuevos hay un único empate: CVE-2023-25577 (werkzeug),
donde `MultiPartParser.parse` (formparser.py) empata con dos métodos de
`sansio/multipart.py`. Se tomó el primero.

Campos de las líneas nuevas:

- `cwe` = primer CWE de OSV, en el orden de OSV. Ya no se filtra por Top 10.
  `cwe_osv` guarda la lista completa y `owasp` = `[]`. Cuatro casos tienen
  dos CWE: CVE-2023-47163 (400, 674 → CWE-400), CVE-2024-52804 (400, 770 →
  CWE-400), CVE-2024-56326 (1336, 693 → CWE-1336) y CVE-2025-24359 (134,
  749 → CWE-134). CVE-2023-29483 no trae CWE con su id CVE en OSV; se tomó
  del alias GHSA-3rq5-2g8h-59hc, igual que en el §3.2.
- `vulnerable_commit` = **primer padre** del arreglo en todos los casos.
  Excepción documentada: el `meta_override` de Vul4Py para CVE-2024-53861
  (pyjwt) cambia el commit vulnerable a `1570e708`, pero ese commit no está en
  el repositorio público (`upload-pack: not our ref`). Se usó el primer padre
  (`783f324e`) y el caso **reproduce** igual.
- `fix_scope`: `cross-file` si el arreglo toca más de un archivo de código
  no-test; `intra-function` si `fix_spans_single_unit`; si no,
  `inter-function`.
- Overrides de tests de Vul4Py, ya aplicados en
  `corpus/test_overrides/<id>/` (leídos de los objetos git de Vul4Py): 7
  casos nuevos (CVE-2021-32839, CVE-2023-30608, CVE-2024-53848,
  CVE-2024-53861, CVE-2025-48994, CVE-2025-53365, CVE-2025-62727).
- `cwe_names.json`: se agregaron los nombres oficiales de MITRE (CSV 1000,
  descargado de nuevo) de los 25 CWE nuevos. No se modificó ninguna clave
  existente (51 en total). `run_eval` los usa para el mensaje del hallazgo
  oráculo.

### 15.3 Candidatos y exclusiones

De los 37 candidatos se excluyeron **2**, ambos porque **el arreglo no toca
código Python** (mismo motivo que CVE-2024-34061 en el §3.3):

| Caso | Motivo |
|---|---|
| CVE-2024-27454 (ijl/orjson) | El arreglo modifica la biblioteca C `include/yyjson/yyjson.c`/`.h`, que viene incluida en el proyecto, más un `.patch`. No cambia ningún `.py` que no sea test. |
| CVE-2025-6176 (google/brotli) | El arreglo modifica la extensión C `python/_brotli.c`. Además, OSV responde 404 para el id CVE; su CWE (CWE-400) figura en el §3.2. |

**Marco SAST: 95 casos** (60 + 35). Composición de los 35 nuevos:
`intra-function` 13, `inter-function` 10, `cross-file` 12.

### 15.4 Reproducción de los 35 nuevos

Se usó el mismo criterio (§5.1), la misma calibración (§5.4) y el mismo
entorno (§5.5). Se corrió en 4 contenedores descartables
`mendra-corpus-sast-r{0..3}` con
`python -m eval.reproduce --track sast --cases <35 ids> --resume`, con el
backend montado solo lectura, los volúmenes `mendra_eval_ws` y
`mendra_pipcache`, y `out/` y `corpus/` con escritura. Los veredictos se
agregaron a `out/reproduce_sast.jsonl`; la salida de cada contenedor está en
`out/repro_ext_r{0..3}.log`.

**Reproducen 20 de 35.** Descartes (15):

| Caso | Repositorio | Causa |
|---|---|---|
| CVE-2023-26302 | markdown-it-py | La base sale con 3 (INTERNALERROR): `benchmarking/conftest.py` registra un hook de `pytest-benchmark`, que no está instalado |
| CVE-2024-37891 | urllib3 | El exploit falla en `fixed`: la versión de `flaky` que fijan los requirements de desarrollo importa `_pytest.runner.call_runtest_hook`, que ya no existe en pytest 8 |
| CVE-2024-47874 | starlette | El `conftest.py` importa `multipart`, y la dependencia transitiva `python-multipart` emite un `PendingDeprecationWarning` que `filterwarnings = error` convierte en error (sale con 4 en ambas versiones; es la misma causa que starlette/black en el §9) |
| CVE-2024-53848 | check-jsonschema | `DeprecationWarning` de `click.utils.LazyFile` (Click ≥ 8.2) convertido en error al recolectar (sale con 2) |
| CVE-2024-53981 | python-multipart | Los tests importan `yaml`, que no figura en las dependencias de test declaradas (sale con 2) |
| CVE-2024-56201 | jinja | Los 4 tests del exploit que ejercitan el arreglo fallan también en `fixed`. La calibración los excluye y lo que queda pasa en `vulnerable` (0) |
| CVE-2024-56326 | jinja | Ídem (2 tests excluidos) |
| CVE-2025-27516 | jinja | Ídem (2 tests excluidos) |
| CVE-2025-10157 | picklescan | El exploit importa `tkinter`, y la imagen no tiene `libtk8.6.so` (sale con 2) |
| CVE-2025-48994 | signxml | Vul4Py fija `cryptography<43`, pero el paso de dependencias de test declaradas (§5.5, paso 3) vuelve a instalar cryptography 50, que ya no trae `ec.SECT163K1` (sale con 2) |
| CVE-2025-53365 | mcp python-sdk | El exploit falla en `fixed`: `ImportError: eval_type_backport` de `pydantic._internal` (pydantic incompatible) |
| CVE-2025-53366 | mcp python-sdk | Ídem |
| CVE-2025-54121 | starlette | `DeprecationWarning` de `anyio.abc.BlockingPortal` convertido en error en el `conftest.py` (sale con 4) |
| CVE-2025-62727 | starlette | `starlette.testclient` necesita `httpx`, que no se instaló (sale con 4) |
| CVE-2025-62708 | pypdf | La base en `fixed` superó el límite de 1800 s (no se pudo calibrar) y en `vulnerable` sale con 1 |

Todos los descartes son del entorno o del oráculo, no de la vulnerabilidad,
igual que en el §9. Ninguno se corrigió a mano: hacerlo habría sido agregar
ajustes por caso que el marco original no tuvo. Starlette pierde sus 3 casos
y jinja también sus 3.

Rareza de la calibración: en GHSA-vhmj-5q9r-mm9g (eduMFA) el resumen de
pytest incluyó una línea `ERROR` de un log de la aplicación
(`edumfa.lib.crypto:crypto.py:793 …`), y la calibración la agregó como un
`--ignore=` inofensivo (la ruta no existe). El caso no salió en el sorteo,
así que no llega a la muestra.

### 15.5 Sorteo

No se usó `reproduce --select`, porque reescribe `sast.jsonl` entero y
volvería a sortear los 34 existentes. En su lugar:

1. Elegibles = los 20 ids nuevos que reproducen, **en el orden del marco**
   (líneas 61–95; en este tramo ese orden coincide con el alfabético que usa
   `draw_sample`).
2. `random.Random(42).sample(elegibles, 16)`, con **semilla 42**.
3. Los 16 se agregan al final de `sast.jsonl` en el orden del marco, con
   `exploit_test_cmd` y `baseline_test_cmd` calibrados de su veredicto (igual
   que `--select`). Las 34 líneas existentes quedaron byte a byte iguales y en
   su lugar.

Sorteados (16):

| Caso | CWE | Repositorio | Unidad objetivo | `fix_scope` |
|---|---|---|---|---|
| CVE-2021-32839 | CWE-400 | andialbrecht/sqlparse | `sqlparse/filters/others.py:22-29` | intra-function |
| CVE-2023-25577 | CWE-770 | pallets/werkzeug | `src/werkzeug/formparser.py:397-455` | cross-file |
| CVE-2023-29483 | CWE-696 | rthalley/dnspython | `dns/query.py:562-651` | cross-file |
| CVE-2023-30608 | CWE-1333 | andialbrecht/sqlparse | `sqlparse/keywords.py:16-93` | intra-function |
| CVE-2023-6681 | CWE-400 | latchset/jwcrypto | `jwcrypto/jwa.py:590-616` | intra-function |
| CVE-2024-28102 | CWE-770 | latchset/jwcrypto | `jwcrypto/jwe.py:371-429` | intra-function |
| CVE-2024-35195 | CWE-670 | psf/requests | `src/requests/adapters.py:436-540` | inter-function |
| CVE-2024-4340 | CWE-674 | andialbrecht/sqlparse | `sqlparse/sql.py:207-216` | intra-function |
| CVE-2024-52303 | CWE-772 | aio-libs/aiohttp | `aiohttp/web_app.py:522-559` | inter-function |
| CVE-2024-52804 | CWE-400 | tornadoweb/tornado | `tornado/httputil.py:1065-1112` | inter-function |
| CVE-2024-53861 | CWE-697 | jpadilla/pyjwt | `jwt/api_jwt.py:415-427` | intra-function |
| CVE-2024-6866 | CWE-178 | corydolphin/flask-cors | `flask_cors/core.py:111-159` | cross-file |
| CVE-2025-24359 | CWE-134 | lmfit/asteval | `asteval/asteval.py:565-591` | cross-file |
| CVE-2025-46656 | CWE-1284 | matthewwithanm/python-markdownify | `markdownify/__init__.py:314-327` | intra-function |
| CVE-2025-47287 | CWE-770 | tornadoweb/tornado | `tornado/httputil.py:870-916` | cross-file |
| CVE-2025-54413 | CWE-351 | skops-dev/skops | `skops/io/_general.py:525-537` | cross-file |

Reproducen pero no salieron en el sorteo (4, reserva): CVE-2023-32303
(planet-client-python), CVE-2023-47163 (remarshal), CVE-2025-22153
(RestrictedPython) y GHSA-vhmj-5q9r-mm9g (eduMFA).

**`fix_scope` de los 16 nuevos**: `intra-function` 7, `cross-file` 6,
`inter-function` 3 (7 con `fix_spans_single_unit = true`). **Muestra SAST
resultante: 50 casos** (34 + 16): `cross-file` 24, `intra-function` 17,
`inter-function` 9. Los nuevos aportan una proporción de casos de una sola
unidad mayor que la de los 34 originales (7/16 frente a 10/34).

Concentración: sqlparse suma 3 casos nuevos y jwcrypto 2. Tornado queda con 2
en la muestra. pyjwt vuelve a la muestra con CVE-2024-53861 (CVE-2022-29217
se había descartado, §9).

### 15.6 Consecuencias para la corrida

- **RAG sin cobertura de los CWE nuevos**: `app/remediation/cwe_context.json`
  (congelado en `eval-v1`) no tiene entrada para **ninguno** de los 25 CWE
  nuevos. En los 16 casos nuevos el prompt llega sin contexto CWE recuperado.
  Es una diferencia real de condiciones entre las dos subpoblaciones y hay que
  separarla en los resultados (o al menos declararla en §11). No se tocó la
  configuración congelada.
- Los 16 casos no están en el `first_cut` de `out/run_metadata.json`.
  `run_eval` los agrega como casos nuevos (es reanudable) y exige que la
  huella de la configuración congelada no haya cambiado. Sus workspaces de
  reproducción están en el volumen `mendra_eval_ws`; si la corrida usa el
  bind mount `backend/eval/workspaces`, `prepare` los clona de nuevo.
