# Construcción del marco SCA (`frame_sca.jsonl`)

Este documento rescata cómo se construyó el marco de 54 avisos de la vía SCA
(`backend/eval/corpus/frame_sca.jsonl`): los criterios de inclusión, los dos
pases de búsqueda, los riesgos conocidos y los candidatos rechazados.

**Alcance.** Acá está la *construcción del marco*. El censo que lo reduce a los
casos reproducibles (embudo 54 → 45 → 30) y el sorteo de la muestra final están
en [`eval-v2-sca.md`](eval-v2-sca.md), §3. Donde este documento y aquel difieran
sobre qué casos "reproducen", manda el censo de `eval-v2-sca.md` §3.3: usa
entornos fijados por fecha, mientras que los veredictos de construcción de abajo
se tomaron con Python 3.11 fijo (cribado de eval-v1).

Las secciones conservan la numeración del antiguo `docs/chapter6` del que se
rescatan (§4, §5.2, §14), para poder cotejarlas con el historial. El texto de la
vía SAST de ese capítulo no se rescata: dependía por completo del benchmark que
se descartó, y la vía SAST se rehace a nivel de función con otro corpus.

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
  (el harness compara contra `PkgName` de Trivy en minúsculas).
- Ningún otro archivo instalado por el comando de test fija el mismo paquete
  (conflicto después del bump) y no hay requisitos `git+`/URL.
- `manifest_path` llamado exactamente `requirements.txt`: el analizador `pip`
  de Trivy solo lee ese nombre y el harness descarta los hallazgos cuyo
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
  (mar-2026) requieren una base de Trivy al menos así de reciente. La del cribado
  es del 2026-10-13; la corrida `eval-v2-sca` usó la base del 2026-10-29
  (ver [`eval-v2-sca.md`](eval-v2-sca.md) §2).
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

### 5.2 Criterio SCA

| Condición | |
|---|---|
| Trivy reporta el identificador del caso (CVE o GHSA, vía `VulnerabilityID`/`VendorIDs`) sobre `package` en `manifest_path` con la versión vulnerable | sí |
| Trivy **deja** de reportarlo con el manifiesto fijado en `fixed_version` | sí |
| La base pasa antes del bump | 0 (o 5) |
| La base pasa después del bump | 0 (o 5) |

El bump de la reproducción usa el mismo reescritor de líneas que el bumper de
producción (`sca_bumper._rewrite_version`) y se revierte al terminar.


---

## 14. Extensión del marco a 54 avisos

Esta sección documenta cómo el marco pasó de 24 a 54 avisos. La primera pasada
(§4) había dejado 14 casos reproducibles de los 24. Para ampliar la población se
buscaron candidatos nuevos con los mismos criterios del §4.1 y se agregaron **al
final** de `frame_sca.jsonl` (las 24 líneas originales quedan intactas y en su
lugar), dejando el marco en 54 avisos.

El §14.4 describe el **sorteo de eval-v1** (14 + 16), que quedó obsoleto: la
corrida `eval-v2-sca` sortea sus 30 casos con un único
`Random(42).sample(sorted(ids), 30)` sobre los casos que superan el censo (ver
[`eval-v2-sca.md`](eval-v2-sca.md) §3.3). Se conserva acá solo como registro.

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

La columna **Veredicto** es del cribado de construcción (eval-v1, Python 3.11
fijo). El censo definitivo de qué casos reproducen, con entornos fijados por
fecha, es el de [`eval-v2-sca.md`](eval-v2-sca.md) §3.3, y puede diferir de esta
columna.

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

Entre paréntesis, los tests excluidos como ruido por la calibración
(referencia = antes del bump; ver [`eval-v2-sca.md`](eval-v2-sca.md) §3.3).
30 avisos distintos, 18 paquetes, 21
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
| Kludex/uvicorn (cryptography) | El caso del marco original ya falló después del bump (en eval-v1) y solo ofrecía otro aviso de cryptography |
| Pares repetidos | P. ej. gunicorn CVE-2024-6827 en simple-fastapi-container, urllib3 CVE-2024-37891 en docker-py/probe-scraper/httpcore: un solo proyecto por par |

**En la reproducción** (5 de 30):

| Caso | Causa |
|---|---|
| cryptography CVE-2023-49083 (aiohttp-session @52019d26) | Base roja antes y después del bump: errores de *teardown* de pytest-aiohttp/pluggy (`PluggyTeardownRaisedWarning`, `DeprecationWarning`) convertidos en error por `filterwarnings = error`. Cada ronda de calibración destapaba errores nuevos y se agotaron las 4 rondas (60 tests excluidos, 2 errores pendientes). Ruido del entorno, no del bump. |
| requests CVE-2024-47081 (docker-py @976c84c4) | **El bump rompe la suite**: 5 tests de sockets Unix (`test_*pool_size_unix`, `UnixSocketStreamTest`) fallan con requests 2.32.4 y pasan con 2.31.0. Es la incompatibilidad conocida de docker-py con requests ≥ 2.32 (adaptador `http+docker`). |
| pillow CVE-2023-50447 (staticmaps-function @c9342da1) | **El bump rompe la suite**: Pillow 10 eliminó `ImageDraw.textsize`, que usa py-staticmaps (`AttributeError`). Salto de versión mayor. |
| aiohttp CVE-2024-52304 (openai-chat-app-entra-auth-builtin @c2684a67) | **El bump no instala**: aiohttp 3.10.11 exige un `yarl` más nuevo que el `yarl==1.9.4` fijado en el mismo archivo (`ResolutionImpossible`). Subir una sola línea no alcanza cuando el manifiesto fija también las transitivas. |
| setuptools CVE-2025-47273 (certbot @16f85854) | Falla en `prepare`: la primera línea que contiene `setuptools` es `setuptools-rust==1.11.1` (`-` ordena antes que `=`), así que `_find_dep_line` no devuelve el pin. Es la limitación del bumper descrita en §4.1; el cribado no la detectó (paso 6). |

Tres de los cinco descartes del cribado (docker-py, staticmaps, entra-auth) son
**regresiones reales del bump**, no fallas del harness: justamente lo que
RF-VAL-01 debería frenar en producción. En eval-v1 quedaban fuera de la muestra
por exigir base verde después del bump, lo que la sesgaba hacia bumps que no
rompen. La corrida `eval-v2-sca` cambió este criterio (decisión D4): un bump que
rompe la suite se queda en el corpus como un desenlace medible, no se descarta
(ver [`eval-v2-sca.md`](eval-v2-sca.md) §3.3 y el caso-por-caso de §6.5).

Ejecución (eval-v1): 3 contenedores descartables en paralelo, backend montado
solo lectura, sin instalar ni ejecutar código de los proyectos fuera del
contenedor. **Reproducían 25 de 30** con Python 3.11 fijo. El censo de
`eval-v2-sca` rehace esta reproducción con entornos fijados por fecha.

### 14.4 Sorteo (eval-v1, histórico)

> Obsoleto. `eval-v2-sca` sortea sus 30 casos de otra forma (ver el intro del
> §14 y [`eval-v2-sca.md`](eval-v2-sca.md) §3.3). Se conserva como registro de
> cómo se armó la muestra de eval-v1.

En eval-v1 la muestra se construyó en dos partes (14 + 16) para no re-sortear
los 14 casos que ya reproducían del marco original:

1. Elegibles = los 25 ids nuevos que reproducen, **en el orden del marco**
   (líneas 25–54).
2. `random.Random(42).sample(elegibles, 16)`.
3. Los 16 se agregan al final de la muestra en orden del marco, con el
   `baseline_test_cmd` calibrado de su veredicto.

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

Muestra SCA de eval-v1: **30 casos** (14 + 16). Entre los 16 nuevos,
openai-chat-app-quickstart y aider aportan 2 cada uno y el resto 1 (esphome
queda con 2 en total). Salto de versión mayor en los 16: solo gunicorn
21→22 (×2); el resto son bumps de parche o de versión menor (multidict
6.7→6.9, requests 2.32→2.33). Aiohttp aparece 3 veces con avisos distintos.

