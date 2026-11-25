# eval-v2 — vía SCA: proceso y resultados

Corrida `eval-v2-sca`, del 2026-10-30. Este documento resume cómo se armó y ejecutó la evaluación de la vía SCA (dependencias vulnerables) de Mendra y qué resultados dio.

Las tablas completas se regeneran desde los registros crudos con este comando:

```
cd backend && python -m eval.tables --run-id eval-v2-sca
```

El comando las escribe en `backend/eval/out/runs/eval-v2-sca/tables/` (`tables.md`, CSV y `tables.json`). El detalle de implementación de cada etapa está en `docs/implementation-log.md`, en la sección "Evaluación SCA (`eval-v2-sca`)", etapas E0 a E5.

---

## 1. Qué se evalúa

En la vía SCA, Mendra:

1. recibe un aviso de Trivy sobre una dependencia fijada en un manifiesto (`requirements.txt` o similar);
2. lo filtra con RF-GATE-01;
3. propone subir la versión a la primera versión corregida (el *bumper*);
4. valida el parche con VAL-01 y GATE-02;
5. decide el destino con la matriz RF-VAL-02: publicar, publicar como borrador o descartar.

**En SCA el remediador es el bumper, que es determinista. El LLM no interviene.** Por eso el consumo de contexto y la VRAM no aplican a esta vía, y las tres corridas son, por diseño, la misma ejecución registrada tres veces (decisión D9).

La pregunta de la evaluación es: dado un aviso real sobre un proyecto real, ¿el cambio que Mendra publica corrige el aviso sin romper el proyecto?

## 2. Sistema congelado

El manifiesto de la corrida (`out/runs/eval-v2-sca/manifest.json`) congela la configuración. Una tanda cuya configuración no coincida con la congelada no puede reanudar la corrida.

| Componente | Valor |
|---|---|
| Modelo | `qwen2.5-coder:7b`, Q4_K_M, 7.6B, digest `dae161e2…`, Ollama 0.40.5 (no lo usa SCA; queda registrado para toda eval-v2) |
| Inferencia | temperatura 0, top_p 0.1, `num_ctx` 8192, semilla 42, `format: json` |
| Remediación | `few_shot_n` 1, umbral de publicación 0.85, confianza mínima 0.5, severidad mínima MEDIUM, `project_context` apagado (D13: misma configuración que eval-v1) |
| Trivy | 0.71.2, base de avisos actualizada el 2026-10-29 |
| Semgrep | 1.99.0 (no lo usa SCA) |
| Imagen | `mendra-eval:eval-v2`: Python 3.8, 3.9, 3.10 y 3.11 y uv 0.11.32 vienen en la imagen |
| Hardware | RTX 3060 12 GB, Ryzen 7 5700G (16 hilos), 28 GB RAM, Windows 11, Docker 29.8.2 |
| Código evaluado | rama `eval-v2`. Cada tanda registra el commit de Mendra y el hash del harness (tanda de evaluación: commit `2e83ccb`) |

El código evaluado (`backend/app/`) de la rama actual es idéntico, archivo por archivo, al de esa corrida, así que los resultados valen para él. Después de la corrida, el harness se redujo a la vía SCA y los helpers de ejecución de tests pasaron a `backend/eval/oracle.py`, sin cambiar su comportamiento. La única diferencia en las tablas regeneradas es que la adecuación funcional aparece como una sola variable (§5).

Antes de la corrida se corrigieron dos bugs de producción que eval-v1 había medido tal como estaban (decisión de la autora):

- **GATE-02 en SCA** (`regression._trivy_cleared`) ahora compara el mismo manifiesto y el mismo paquete. Antes, un aviso en un `poetry.lock` no tocado vetaba cualquier bump de `requirements.txt`.
- **`sca_bumper._find_dep_line`** ahora compara nombres PEP 503 completos. Antes, `setuptools` tomaba la línea de `setuptools-rust==…`.

## 3. Corpus

### 3.1 Marco

El marco tiene 54 avisos de OSV y GitHub Advisory Database, todos sobre manifiestos PyPI fijados en proyectos públicos. Es el mismo marco que eval-v1 (`backend/eval/corpus/frame_sca.jsonl`).

Para cada aviso se registran el proyecto y su commit, el manifiesto, el paquete, la versión vulnerable, la versión corregida y el comando de la suite del proyecto.

Cómo se construyó ese marco —criterios de inclusión, los dos pases de búsqueda, los riesgos conocidos y los candidatos rechazados— está en [`eval-v2-sca-corpus.md`](eval-v2-sca-corpus.md).

### 3.2 Entornos fijados por fecha (E1)

Cada caso se instala con las dependencias que existían en su fecha, para que la suite del proyecto vuelva a correr como corría entonces:

- **Fecha de corte**: la más tardía entre la fecha del commit del proyecto y la publicación de `fixed_version` en PyPI. Si el corte fuera anterior, el bump no se podría instalar.
- **Instalación**: todo `pip` se reescribe a `uv pip --exclude-newer <corte>`, también dentro de los comandos de test.
- **Versión de Python**: la versión menor más nueva que llevara al menos un año publicada en la fecha de corte, dentro del rango 3.8–3.11.
- **Exenciones**, registradas en el manifiesto:
  - setuptools y wheel no bajan del 2022-08-11, porque uv solo instala editables PEP 660;
  - los comandos con índice propio no usan corte, porque esos índices no publican fechas;
  - en la corrida posterior al bump, el paquete subido queda exento del corte.
- **Determinismo**: reconstruir un entorno desde cero da el mismo `pip freeze`. Se verificó en tres entornos.

### 3.3 Censo y embudo (E2)

El censo pasa los 54 avisos por tres etapas, en orden. Cada caso se detiene en la primera etapa que no supera y queda registrado con su causa; las etapas no se superponen.

| Etapa | Criterio |
|---|---|
| **Entorno** | El proyecto se clona en su commit y el entorno fijado por fecha se instala automáticamente, incluidos los requisitos del comando de test. |
| **Oráculo** | Trivy reporta el aviso en la versión vulnerable y deja de reportarlo en `fixed_version`. |
| **Suite** | La suite del proyecto pasa **antes** del bump: código de salida 0, o 5 si no hay tests (D4). Un bump que rompe la suite no se descarta acá: queda en el corpus como un desenlace medible. |

Antes de juzgar la suite se hace una calibración (D3): los tests que fallan en la referencia (antes del bump) se excluyen como ruido del entorno, y cada id excluido queda registrado. Un test que el bump rompe sigue a la vista, porque la referencia nunca tiene el bump.

pytest se ejecuta con `--tb=native`. En la versión 7.4, que es la que corresponde a algunas fechas de corte, el renderizador de tracebacks se caía con un INTERNALERROR (caso grpcio). Ante eso se repitió el censo completo; los otros 53 veredictos no cambiaron. La primera corrida quedó en `out/runs/superseded/eval-v2-sca-r1`.

**Embudo:**

| Etapa | Casos | Detalle |
|---|---|---|
| Origen | 54 | |
| Descartados por entorno | 2 | certbot: `python-augeas` sin `libaugeas`; un proyecto cuyos requisitos de test no terminan de instalar |
| Descartados por oráculo | 0 | |
| Descartados por suite | 7 | whoogle ×4 (tests con red), PulseAudio ×2, flexget sin `paramiko` |
| **Superan el filtro** | **45** | |
| **Incorporados** | **30** | `Random(42).sample(sorted(ids), 30)` |

**La muestra se sorteó entre los casos que superan el censo, no entre los 54.** El censo se corrió sobre el marco completo para poder reportar el embudo y las causas de descarte de toda la población. El objetivo de 30 casos y el sorteo con semilla fija fueron decisión de la autora.

Frente a eval-v1, que tenía 39/54 casos reproducibles:

- fijar la fecha recupera 3 casos (starlette/black, uvicorn, aiohttp-session);
- entran 3 casos cuyo bump rompe el proyecto, que antes quedaban afuera y ahora entran por D4 (docker-py/requests, staticmaps/pillow, entra-auth/aiohttp); 2 de ellos salieron en el sorteo;
- grpcio se recupera con `--tb=native`.

Las causas por caso están en `out/runs/eval-v2-sca/census_sca.jsonl`. La muestra, con los comandos calibrados y la especificación de entorno, está en `backend/eval/corpus/v2/sca.jsonl`.

## 4. Diseño de la evaluación (E3/E4)

### 4.1 Condiciones

| Condición | Origen del hallazgo | Compuertas aplicadas |
|---|---|---|
| `production` | Trivy corre sobre el proyecto y se busca el aviso del caso: mismo id y mismo paquete, en el manifiesto del caso, fuera de rutas de test | GATE-01 → bumper → VAL-01 → GATE-02 (re-ejecución de Trivy + alcance del diff) → RF-VAL-02 |
| `known_finding` | El harness entrega el hallazgo del caso, construido con la línea del manifiesto y `fixed_version` | bumper → VAL-01 → GATE-02 (alcance del diff) → RF-VAL-02. Sin GATE-01 y sin re-ejecución, porque no hay hallazgo de origen. |

Cada registro guarda `gates_applied` con las compuertas que efectivamente corrieron.

La condición `known_finding` mide al remediador aislado de la detección y del filtro previo. `production` mide el sistema tal como se despliega.

### 4.2 Desenlaces

Cada caso × condición × corrida termina en exactamente uno de estos desenlaces:

| # | Desenlace | Significado |
|---|---|---|
| 1 | `pre_model_discard` | El caso no llega al remediador porque el motor no lo detecta, GATE-01 lo filtra o hubo un error de infraestructura después de 3 intentos (D7) |
| 2 | `abstention` | El remediador se abstiene (`can_fix: false`; en SCA, sin versión corregida) |
| 3 | `syntax_invalid` | El parche no pasa VAL-01: el manifiesto no parsea |
| 4 | `not_adequate` | Parche válido que no es adecuado |
| 5 | `adequate` | Parche válido y adecuado |

**Adecuación (oráculo fuera de la decisión):** el parche es adecuado si Trivy ya no reporta el aviso en el manifiesto parchado **y** la suite del proyecto sigue verde después del bump. Se juzga para todo parche válido, sin importar lo que haya decidido RF-VAL-02.

**Contrafactual de la suite:** en producción, `decide()` recibe `tests_pass=None`, porque Mendra no corre la suite del proyecto. El harness corre la suite después del parche, la registra y llama a un segundo `decide()` con ese resultado (`decision_with_suite`). Así se ve qué habría hecho Mendra si hubiera tenido la suite, sin cambiar la decisión real.

### 4.3 Repeticiones

Se definieron tres corridas por caso y condición. Como el bumper y los gates SCA son deterministas, cada caso × condición se ejecutó una vez y se registró tres veces, con `deterministic: true` y `replicated_from: r1` (D9).

En total hay 180 registros (30 casos × 2 condiciones × 3 corridas) y ningún error de infraestructura.

### 4.4 Qué se guarda por registro

- **Registros crudos**: `out/runs/eval-v2-sca/records_sca.jsonl`, uno por caso × condición × corrida. Son reanudables y nunca se sobrescriben.
- **Artefactos**: el manifiesto parchado (`fixed_code`) y la explicación, en `artifacts/<caso>/<condición>/r<n>/`.
- **Salidas de oráculo**: Trivy en la detección y después del bump, y la suite después del bump, en `oracle/<caso>/…`.
- Las rutas en los registros son relativas al directorio de la corrida.

## 5. Variables (E5)

Las proporciones se reportan con un intervalo de confianza del 95 % de Wilson y con su denominador declarado.

Las variables se calculan **por corrida** (r1–r3) y nunca se agrupan las repeticiones, porque son el mismo caso y no observaciones independientes. En SCA las tres corridas coinciden, así que se reporta un solo valor.

| Variable | Denominador |
|---|---|
| Desenlaces 1–5 | casos |
| Abstención total (1+2), descarte previo (1), abstención explícita (2) | casos |
| Validez sintáctica | parches propuestos y verificables |
| Adecuación funcional | casos (todo arreglo SCA es una línea del manifiesto, así que todos se pueden corregir en una unidad) |
| Destino (publicar / borrador / descartar) | parches propuestos |
| Precisión de publicación | parches publicados |
| Publicados que con la suite habrían ido a otro destino | parches publicados con resultado de suite |
| Detección del motor | casos |
| Minimalidad | parches: líneas cambiadas frente al arreglo de referencia, y si la versión elegida coincide con la de referencia |
| Tiempos | media, mediana, DE y RIC por etapa |

## 6. Resultados

### 6.1 Desenlaces y variables principales

| Variable | `production` | `known_finding` |
|---|---|---|
| 1 · Descartado antes del remediador | 5/30 (16,7 %, IC95 7,3–33,6) | 0/30 |
| 2 · Abstención | 0/30 | 0/30 |
| 3 · Sintaxis inválida | 0/30 | 0/30 |
| 4 · No adecuado | 3/30 (10,0 %, IC95 3,5–25,6) | 3/30 (10,0 %, IC95 3,5–25,6) |
| **5 · Adecuado = adecuación funcional** | **22/30 (73,3 %, IC95 55,5–85,8)** | **27/30 (90,0 %, IC95 74,4–96,5)** |
| Validez sintáctica | 25/25 (100 %, IC95 86,7–100) | 30/30 (100 %, IC95 88,6–100) |
| Destino «publicar» | 25/25 | 30/30 |
| **Precisión de publicación** | **22/25 (88,0 %, IC95 70,0–95,8)** | 27/30 (90,0 %, IC95 74,4–96,5) |
| Publicados que con la suite habrían ido a borrador | 3/25 (12,0 %) | 3/30 (10,0 %) |
| Publicados que con la suite se habrían descartado | 0/25 | 0/30 |
| Trivy detecta el caso | 30/30 (100 %, IC95 88,6–100) | — |

Las 3 corridas coinciden en los 30 casos de ambas condiciones.

### 6.2 Por qué se pierden casos

**Producción: 5 descartes por GATE-01.** Trivy clasifica esos 5 avisos como LOW, por debajo del umbral MEDIUM:

| Aviso | Paquete |
|---|---|
| CVE-2024-39689 | certifi |
| CVE-2024-34062 | tqdm |
| CVE-2025-53643 | aiohttp |
| CVE-2024-12797 | cryptography |
| CVE-2024-40647 | sentry-sdk |

Es el filtro de ruido funcionando como está configurado, no un fallo del remediador. En `known_finding`, que no aplica GATE-01, los 5 son adecuados.

**Ambas condiciones: 3 no adecuados**, todos porque el bump rompe la suite del proyecto. El aviso sí queda limpio en los tres:

| Aviso | Bump |
|---|---|
| CVE-2024-52303 | aiohttp 3.10.10 → 3.10.11 |
| CVE-2024-52304 | aiohttp 3.9.5 → 3.10.11 |
| CVE-2024-47081 | requests 2.31.0 → 2.32.4 (docker-py) |

Producción los publica, porque no corre la suite. El contrafactual muestra que con la suite habrían ido a **borrador**, no a descarte. Es el límite esperable de un bump de versión: la versión que corrige el aviso puede traer cambios incompatibles, y la única forma de verlo es correr los tests del proyecto.

**No hubo abstenciones ni parches inválidos.** Trivy detectó los 30 casos y ningún aviso apareció solo en rutas de test.

### 6.3 Minimalidad

En producción, sobre 25 parches:

- todos cambian 2 líneas (−1/+1), igual que el arreglo de referencia;
- en 24 de 25, la versión elegida es la de referencia. En grpcio (CVE-2023-4785), Mendra sube a 1.55.3, la primera versión de la lista de Trivy, y la referencia es 1.53.2. El parche es igualmente adecuado.

En `known_finding`, los 30 parches cambian 2 líneas y en los 30 la versión elegida es la de referencia.

### 6.4 Tiempos

Valores en segundos, de la corrida r1. Las corridas r2 y r3 replican a r1.

| Etapa (producción) | Media | Mediana | DE | RIC |
|---|---|---|---|---|
| Total (hallazgo → decisión) | 1,231 | 0,665 | 2,753 | 0,211 [0,513–0,724] |
| Detección (Trivy) | 0,257 | 0,200 | 0,202 | 0,055 |
| Compuertas | 0,589 | 0,285 | 1,160 | 0,075 |
| Remediación (bumper) | 0,011 | 0,001 | 0,021 | 0,000 |
| Validación | 0,569 | 0,142 | 1,610 | 0,083 |

En `known_finding`, el total tiene una mediana de 0,116 s, porque no hay detección ni re-ejecución.

La suite del proyecto no está incluida en estos tiempos: es el oráculo de adecuación, no una etapa de Mendra.

### 6.5 Caso por caso

| Caso | Bump | `production` | `known_finding` |
|---|---|---|---|
| CVE-2023-38325 | cryptography 41.0.1→41.0.2 | 5 | 5 |
| CVE-2024-39689 | certifi 2024.6.2→2024.7.4 | 1 (GATE-01, LOW) | 5 |
| CVE-2024-3651 | idna 3.4→3.7 | 5 | 5 |
| CVE-2024-27305 | aiosmtpd 1.4.4.post2→1.4.5 | 5 | 5 |
| CVE-2024-34069 | werkzeug 3.0.1→3.0.3 | 5 | 5 |
| CVE-2024-6345 | setuptools 68.2.2→70.0.0 | 5 | 5 |
| CVE-2023-29483 | dnspython 2.4.2→2.6.1 | 5 | 5 |
| CVE-2024-34064 | jinja2 3.1.3→3.1.4 | 5 | 5 |
| CVE-2024-36039 | pymysql 1.1.0→1.1.1 | 5 | 5 |
| CVE-2023-4785 | grpcio 1.53.0→1.53.2 | 5 | 5 |
| CVE-2024-34062 | tqdm 4.66.2→4.66.3 | 1 (GATE-01, LOW) | 5 |
| CVE-2024-52303 | aiohttp 3.10.10→3.10.11 | 4 (suite) | 4 (suite) |
| CVE-2024-26130 | cryptography 42.0.3→42.0.4 | 5 | 5 |
| CVE-2023-37276 | aiohttp 3.8.4→3.8.5 | 5 | 5 |
| CVE-2023-49083 | cryptography 41.0.5→41.0.6 | 5 | 5 |
| CVE-2025-69277 | pynacl 1.6.1→1.6.2 | 5 | 5 |
| CVE-2025-53643 | aiohttp 3.12.13→3.12.14 | 1 (GATE-01, LOW) | 5 |
| CVE-2023-43804 | urllib3 2.0.4→2.0.6 | 5 | 5 |
| CVE-2023-48795 | paramiko 2.11.0→3.4.0 | 5 | 5 |
| CVE-2024-47081 | requests 2.31.0→2.32.4 | 4 (suite) | 4 (suite) |
| CVE-2025-27516 | jinja2 3.1.4→3.1.6 | 5 | 5 |
| CVE-2024-12797 | cryptography 44.0.0→44.0.1 | 1 (GATE-01, LOW) | 5 |
| CVE-2026-25645 | requests 2.32.5→2.33.0 | 5 | 5 |
| CVE-2024-56201 | jinja2 3.1.3→3.1.5 | 5 | 5 |
| CVE-2024-6827 | gunicorn 21.2.0→22.0.0 | 5 | 5 |
| CVE-2025-68480 | marshmallow 3.21.3→3.26.2 | 5 | 5 |
| CVE-2024-40647 | sentry-sdk 2.7.1→2.8.0 | 1 (GATE-01, LOW) | 5 |
| CVE-2023-32681 | requests 2.30.0→2.31.0 | 5 | 5 |
| CVE-2024-52304 | aiohttp 3.9.5→3.10.11 | 4 (suite) | 4 (suite) |
| CVE-2024-1135 | gunicorn 21.2.0→22.0.0 | 5 | 5 |

El caso por caso con el id GHSA, el destino real y el destino con la suite está en `tables/cases.csv`.

## 7. Lectura

- **Con el hallazgo entregado, el remediador SCA resuelve 9 de cada 10 casos.** Los 3 que no resuelve son bumps que rompen el proyecto. Un bump de una sola línea no puede evitarlos; para eso hay que correr la suite.
- **En producción, la diferencia con `known_finding` (73 % frente a 90 %) se explica entera por GATE-01**, que filtra avisos LOW. Es una decisión de configuración (umbral MEDIUM), no un error de detección: Trivy detectó 30/30.
- **De lo que Mendra publica, el 88 % es correcto.** El 12 % restante iría a borrador si Mendra corriera la suite antes de decidir. Correr la suite es una mejora concreta, con el costo de ejecutar código del repositorio dentro del worker; la telemetría correspondiente existe y está apagada por defecto (`TELEMETRY_TEST_SUITE`).

## 8. Límites

- **Tamaño de muestra:** n = 30, con intervalos anchos (±15 puntos aproximadamente).
- **Población del sorteo:** el sorteo se hizo entre los casos reproducibles. Los resultados valen para avisos cuyo proyecto se puede reconstruir y testear.
- **Cobertura de la suite:** la adecuación depende de lo que cubre la suite de cada proyecto. Una suite verde no prueba que el bump no rompa algo que no está testeado.
- **Repeticiones:** en SCA las tres corridas son réplicas registradas (D9), así que no miden variabilidad. La variabilidad entre corridas se mide en SAST, donde interviene el LLM.
- **Pendiente:** el tiempo del ciclo completo (evento del repositorio → MR publicado) se mide con GitLab real sobre un subconjunto (D11), al final de la evaluación.

## 9. Reproducir

Todos los comandos se corren desde `backend/`. El árbol tiene que estar limpio, porque el lanzador rechaza un árbol sucio.

```
python -m eval.launch --run-id eval-v2-sca --workers 4 -- census run --track sca
python -m eval.launch --run-id eval-v2-sca --workers 1 -- census select --track sca --n 30 --seed 42
python -m eval.launch --run-id eval-v2-sca --workers 4 -- evaluate run --track sca
python -m eval.tables --run-id eval-v2-sca
```

| Archivo | Contenido |
|---|---|
| `out/runs/eval-v2-sca/manifest.json` | configuración congelada y tandas |
| `census_sca.jsonl` | veredicto del censo por caso, con freeze del entorno |
| `selection_sca.json` | sorteo |
| `records_sca.jsonl` | 180 registros crudos |
| `artifacts/`, `oracle/` | parches, explicaciones y salidas de Trivy y de la suite |
| `tables/` | tablas derivadas |
