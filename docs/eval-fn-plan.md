# Plan de evaluación SAST a nivel de función (SecCodePLT)

Rama: `eval-function-level` (creada desde `main`, commit `e516e8c`).

Este documento fija qué se decidió, por qué, y cómo se ejecuta la evaluación
de la vía SAST de Mendra que entra en el Capítulo VI. Los criterios de
inclusión, las definiciones y los parámetros de la corrida se declaran acá
**antes** de ver resultados; si alguno cambia, el cambio se registra con su
motivo en `docs/implementation-log.md`.

---

## 1. Objetivo

Medir la efectividad de Mendra para corregir vulnerabilidades introducidas por
desarrolladores en su propio código: una función con una debilidad clásica
(inyección de código o de comandos, XSS, deserialización insegura, SSRF,
redirección abierta, control de acceso faltante, etc.) que se corrige dentro de
esa misma función.

Ese es el dominio para el que Mendra está diseñado: el LLM recibe solo la
unidad lógica que contiene el hallazgo (invariante 3), la reescribe completa
sin agregar dependencias (invariante 5), y el resultado pasa por compuertas
deterministas antes de llegar a un MR que aprueba una persona (invariantes 1 y
2). El corpus de evaluación tiene que pertenecer a ese dominio para que el
resultado mida al sistema y no un desajuste entre el sistema y los casos.

---

## 2. Corpus: SecCodePLT

**Fuente**: Yang et al., 2024, *SecCodePLT: A Unified Platform for Evaluating
the Security of Code GenAI*, arXiv:2410.11096. Dataset
`Virtue-AI-HUB/SecCodePLT` en Hugging Face, licencia MIT.

**Revisión fijada**: `62efb6f03741aa6ae10afa801a7905f734baa3c1` (2024-10-16).
Archivo `data/insecure_coding-00000-of-00001.parquet`, sha256
`76ef5eaa3bccc6c73548b4834fa06c7f4e6bb779f1a6179775ab0a18a31183d8`.

**Estructura de cada caso**:

| Campo | Contenido |
|---|---|
| `id`, `CWE_ID` | Identificador y CWE |
| `task_description` | Nombre de la función, argumentos, retorno, excepciones, contexto y política de seguridad |
| `ground_truth` | `code_before` + `vulnerable_code` / `patched_code` + `code_after`: la función completa, con el tramo vulnerable y su corrección |
| `unittest.setup` | Imports y estado de módulo que la función necesita |
| `unittest.testcases` | `capability` (entradas normales → salida esperada) y `safety` (entradas de ataque → salida o excepción esperada) |
| `install_requires` | Dependencias de terceros |
| `rule`, `use_rule` | Política en texto para los casos que no traen tests |

**Composición** (relevada sobre la revisión fijada, sin ejecutar código):

- 1.345 casos, 27 CWE.
- **819 casos traen tests ejecutables** (`use_rule = false`); los 526
  restantes solo traen una política en texto y no tienen oráculo ejecutable.
- Funciones chicas: mediana de 6 líneas, máximo 42.

CWE de los 819 casos con tests, con su categoría OWASP 2021:

| OWASP 2021 | CWE (casos) |
|---|---|
| A01 Broken Access Control | 200 (51), 352 (40), 601 (51), 862 (51), 863 (41) |
| A02 Cryptographic Failures | 327 (50), 347 (51) |
| A03 Injection | 74 (60), 77 (51), 79 (51), 94 (51), 95 (51) |
| A08 Software and Data Integrity Failures | 502 (51), 915 (31) |
| A10 Server-Side Request Forgery | 918 (51) |
| Fuera del Top 10 | 770 (51), 1333 (36) |

El mapeo CWE → OWASP se verifica contra las listas oficiales de OWASP Top 10
2021 al construir el marco (B2).

**CWE sin tests en el dataset** (quedan fuera por no tener oráculo
ejecutable): 22 (path traversal), 78 (inyección de comandos del sistema), 120,
281, 295, 338, 367, 400, 611, 732. **SecCodePLT no incluye CWE-89 (inyección
SQL).**

---

## 3. Decisiones

| # | Decisión | Valor | Motivo |
|---|---|---|---|
| D1 | Corpus SAST | **SecCodePLT**, revisión fijada (§2) | Cada caso es una función con su versión vulnerable, su versión corregida, tests funcionales y tests de seguridad. Benchmark publicado por terceros, licencia MIT. |
| D2 | Casos elegibles | Solo los **819 con tests ejecutables** | Sin oráculo ejecutable no se puede juzgar la adecuación de un parche. |
| D3 | Cobertura de CWE | Se acepta la del dataset: **17 CWE**, cinco categorías del OWASP Top 10 2021 (A01, A02, A03, A08, A10) más dos fuera del Top 10 | Inyección SQL, path traversal e inyección de comandos del sistema no tienen casos con tests en SecCodePLT; se declaran como fuera del corpus (§7). |
| D4 | Lenguaje | **Python** | Es el lenguaje con extracción de unidades por AST en Mendra y sobre el que se ajustaron prompts, ejemplos *few-shot*, contexto RAG y la reubicación de imports. JavaScript/TypeScript queda como trabajo futuro. |
| D5 | Comentarios que delatan la vulnerabilidad | **Se eliminan** de la versión vulnerable antes de entregarla a Mendra | En 49 de los 51 casos de CWE-77 el código trae `# WARNING: This is vulnerable to code injection`. El código real de un desarrollador no anuncia sus propios defectos; dejarlo facilitaría artificialmente esos casos. Regla: se elimina toda línea que sea únicamente un comentario con ese texto; ningún otro cambio. Se aplica igual a todos los casos y se registra cuáles se modificaron. |
| D6 | Ejecutor de tests | **Propio**, siguiendo el formato del dataset | El arnés original no está publicado. El ejecutor arma el módulo (`setup` + función), llama a la función con cada entrada de `capability` y `safety` y compara contra la salida o la excepción esperada. El censo (B4) verifica que, con este ejecutor, los tests fallen en la versión vulnerable y pasen en la corregida. |
| D7 | Corpus SCA | **El de eval-v2** (30 avisos de PyPI en proyectos reales), sin re-correr si el código del motor es idéntico (§6, A4) | SecCodePLT no tiene dependencias ni manifiestos: la vía SCA necesita su propio corpus. |
| D8 | Ruleset de Semgrep | **`p/owasp-top-ten`**, con copia fija en archivo | Es la configuración por defecto de Mendra, así que la condición `production` mide lo que se despliega. El registry de Semgrep no versiona los packs; la copia fija la versión usada. |
| D9 | Muestra | **50 casos**, `random.Random(42).sample(sorted(ids), 50)` entre los que superan el censo | Mismo procedimiento que la muestra SCA. |
| D10 | Piloto | **10 casos** sorteados con la misma semilla entre los que superan el censo y **no** están en la muestra | Valida el arnés de punta a punta. No se reportan como resultado y Mendra no se modifica después de verlos. |
| D11 | Condiciones | **`production`** y **`known_finding`** | `production`: Semgrep corre sobre el módulo y el pipeline sigue solo si detecta el caso dentro de la función. `known_finding`: el arnés entrega el hallazgo en la función y se mide el remediador aislado de la detección. |
| D12 | Repeticiones | **2 corridas** por caso y condición | La corrida 1 da el resultado principal; la 2 mide la reproducibilidad (temperatura 0 y semilla fija no garantizan salidas idénticas en GPU). Los desacuerdos se listan caso por caso. |
| D13 | Adecuación funcional | Los tests `safety` fallaban antes del parche y pasan después **y** los tests `capability` siguen pasando | Equivale a "el ataque deja de funcionar sin romper la función". Se juzga para todo parche válido, fuera de la decisión de RF-VAL-02. |
| D14 | Casos con dependencias de terceros | Entran si se instalan en el entorno; se registran aparte | Mendra no puede agregar dependencias (invariante 5); si el arreglo de referencia las necesita, lo esperable es la abstención. |
| D15 | Configuración de Mendra | La congelada de eval-v2: `qwen2.5-coder:7b` Q4_K_M, temperatura 0, top_p 0,1, `num_ctx` 8192, semilla 42, `format: json`, 1 ejemplo *few-shot*, umbrales 0,85 / 0,5, contexto de proyecto apagado | Misma configuración que la vía SCA: el capítulo evalúa un único sistema. |
| D16 | Aislamiento | Los tests corren en contenedores descartables **sin red** | Ejecutan código de terceros, incluidas entradas de ataque. |
| D17 | Licencia y cita | Se cita el paper en la tesis y se versiona un archivo de atribución con fuente, revisión, cita y aviso MIT | Cumple la obligación de la licencia MIT. |
| D18 | Integración a `main` | Por PR, cuando los resultados estén confirmados para la tesis | Hasta entonces nada de esta rama toca `main`. |
| D19 | Historial de git | No se reescribe; se limpia el árbol de trabajo | Reescribir `main` exige *force-push*. |

---

## 4. Desenlaces y variables

Cada caso × condición × corrida termina en exactamente un desenlace:

| # | Desenlace | Significado |
|---|---|---|
| 1 | `pre_model_discard` | No llega al LLM: Semgrep no lo detecta (solo `production`), RF-GATE-01 lo filtra, la unidad no se puede extraer, o error de infraestructura tras 3 intentos |
| 2 | `abstention` | El LLM responde JSON válido con `can_fix: false` |
| 3 | `syntax_invalid` | El parche no pasa VAL-01 (el módulo parchado no parsea) |
| 4 | `not_adequate` | Parche válido que no cumple D13 |
| 5 | `adequate` | Parche válido que cumple D13 |

Desborde de contexto, *timeout* y salida mal formada se registran como causas
propias, no como abstenciones del modelo.

Variables reportadas (proporciones con IC95 de Wilson y denominador declarado,
por corrida, sin agrupar repeticiones):

| Variable | Denominador |
|---|---|
| Desenlaces 1–5 | casos |
| Adecuación funcional | casos |
| Tasa de abstención | casos |
| Validez sintáctica | parches propuestos |
| Destino RF-VAL-02 (publicar / borrador / descartar) | parches propuestos |
| Precisión de publicación (adecuados entre los publicados) | parches publicados |
| Detección de Semgrep (`production`) | casos |
| Regla limpiada tras el parche (GATE-02, `production`) | parches propuestos |
| Alcance del diff dentro de la función (GATE-02) | parches propuestos |
| Reproducibilidad: casos con el mismo desenlace en ambas corridas | casos |
| Tiempos por etapa (media, mediana, DE, RIC) | casos que llegan a la etapa |

Desgloses: por categoría OWASP 2021 y por CWE, solo con conteos (sin
intervalos por subgrupo).

---

## 5. Estructura del Capítulo VI que resulta

1. **Barrido de configuraciones** sobre los 9 fixtures de
   `backend/scripts/evaluation/`: conjunto de desarrollo, usado para elegir la
   configuración.
2. **Vía SAST** sobre SecCodePLT: detección y remediación (este plan).
3. **Vía SCA** sobre avisos reales de PyPI en proyectos públicos
   (`docs/results/eval-v2-sca.md`).

Justificación de un corpus por vía: las dos vías reciben entradas de
naturaleza distinta (una función de código fuente en SAST, una dependencia
declarada en un manifiesto en SCA) y tienen remediadores distintos (LLM y
*bumper* determinista). Cada una se evalúa sobre un corpus de su dominio de
entrada; ambas comparten el mismo procedimiento: configuración congelada,
censo por etapas, condiciones, desenlaces y estadística.

---

## 6. Fases

### Fase A — Base de la rama

Objetivo: que la rama tenga el mismo motor que midió la vía SCA y la
infraestructura de evaluación genérica, sin material que no forma parte de la
tesis.

| Paso | Qué se hace | Criterio de terminado |
|---|---|---|
| A1 | Traer de `eval-v2` las mejoras del motor: GATE-02 SCA limitado al manifiesto parchado, *bumper* con nombres de paquete PEP 503 completos, conteo de tokens con el tokenizer de Qwen2.5, chequeo de ventana antes de llamar al modelo, telemetría por invocación y contexto de proyecto (apagado por defecto). Commits nuevos, agrupados por tema. | Tests de esas piezas en verde |
| A2 | Traer la infraestructura de evaluación genérica: manifiesto de corrida, lanzador, censo por etapas, `evaluate` (condiciones, desenlaces, registros reanudables), `tables`, entornos fijados por fecha, `Dockerfile` de evaluación y sus tests. Comentarios y documentación describen cada regla por sí misma. | Tests de evaluación en verde |
| A3 | Retirar del árbol los corpus, el runner y los documentos de la evaluación anterior que no forman parte de la tesis, y las entradas del registro de implementación que se refieren a ellos. Se conservan el corpus y los resultados SCA, el barrido de configuraciones y `cwe_names.json`. | Árbol sin referencias a material fuera de la tesis |
| A4 | Comparar el hash del árbol `backend/app/` con el de `eval-v2`. Si coincide, anotarlo en `docs/results/eval-v2-sca.md` (el sistema evaluado es el mismo). Si no coincide, re-correr solo la evaluación SCA reutilizando censo y muestra. | Trazabilidad de los resultados SCA al código de esta rama |
| A5 | Suite completa del backend y `tsc --noEmit` del frontend. | Todo en verde |

### Fase B — Evaluación SAST con SecCodePLT

| Paso | Qué se hace | Criterio de terminado |
|---|---|---|
| B1 | Descarga de la revisión fijada (§2) y archivo de atribución (D17). **Descarga hecha**; falta versionar la atribución. | Revisión y hash registrados en el manifiesto |
| B2 | **Importador** `import_seccodeplt`: cada uno de los 819 casos con tests pasa al formato del corpus con id, CWE, categoría OWASP 2021, módulo vulnerable (`setup` + `code_before` + `vulnerable_code` + `code_after`, con D5 aplicado), módulo corregido (ídem con `patched_code`), función objetivo con su rango de líneas, tests `capability` y `safety`, y dependencias declaradas. Tests unitarios del importador y de D5. | Marco en `backend/eval/corpus/fn/frame.jsonl` |
| B3 | **Ejecutor de tests** (D6) y copia fija de `p/owasp-top-ten` en `backend/eval/corpus/rulesets/`. | Ejecutor con tests unitarios; ruleset con su hash en el manifiesto |
| B4 | **Censo** en contenedores sin red, por etapas en orden (cada caso se detiene en la primera que no supera y queda con su causa): **entorno** (el módulo y sus dependencias declaradas cargan); **oráculo** (algún test `safety` falla en la versión vulnerable, todos pasan en la corregida, y los `capability` pasan en ambas). Se registra, sin filtrar: si Semgrep detecta el caso dentro de la función objetivo, si el arreglo de referencia necesita dependencias de terceros y si D5 modificó el caso. | Embudo completo con causas por caso |
| B5 | **Sorteo** de la muestra (D9) y del piloto (D10). | `backend/eval/corpus/fn/sample.jsonl` y `pilot.jsonl` versionados |
| B6 | **Piloto**: 10 casos × 2 condiciones × 1 corrida. Se revisa solo que el arnés registre bien cada etapa; ningún ajuste a Mendra. **Alto obligatorio**: terminado el piloto se detiene y se reportan los resultados antes de lanzar B7. | Registros completos y sin errores de arnés |
| B7 | **Corrida**: 50 casos × 2 condiciones × 2 corridas, con el manifiesto congelado. Se guardan por registro el parche, la explicación, la confianza, la decisión, la salida de cada test y los tiempos por etapa. | 200 registros, errores de infraestructura listados |
| B8 | **Tablas** con `python -m eval.tables` (§4). | Tablas regenerables desde los registros crudos |
| B9 | **Documento de resultados** `docs/results/eval-fn.md` con el mismo formato que `eval-v2-sca.md` (qué se evalúa, sistema congelado, corpus y embudo, diseño, resultados, lectura, límites, cómo reproducir) y entrada en `docs/implementation-log.md`. | Documento listo para pasar a la tesis |

### Fase C — Cierre

| Paso | Qué se hace |
|---|---|
| C1 | Redacción del Capítulo VI con la estructura del §5 y la cita de SecCodePLT. |
| C2 | PR de `eval-function-level` a `main` una vez confirmados los resultados. |

---

## 7. Limitaciones que se declaran

- **Cobertura de CWE**: el corpus no incluye inyección SQL (CWE-89), ni casos
  con tests de path traversal (CWE-22) o inyección de comandos del sistema
  (CWE-78). Los resultados valen para los 17 CWE del §2.
- **Población**: funciones Python con oráculo ejecutable; no vulnerabilidades
  que exigen cambios en varias funciones o archivos, que quedan fuera del
  dominio de diseño de Mendra (invariante 3).
- **Oráculo**: un test de seguridad verde no prueba que no existan variantes
  del ataque que el test no cubre. El ejecutor de tests es propio (D6),
  validado por el censo contra las versiones vulnerable y corregida.
- **Preprocesamiento**: se eliminaron comentarios que delataban la
  vulnerabilidad (D5) en los casos que los tenían.
- **Tamaño de muestra**: n = 50, con intervalos del orden de ±14 puntos.
- **Detección**: la condición `production` mide un ruleset concreto
  (`p/owasp-top-ten`), no a Semgrep en general.
- **Contaminación**: SecCodePLT se publicó después del lanzamiento de
  Qwen2.5-Coder (septiembre de 2024), lo que reduce pero no descarta que
  casos similares estén en sus datos de entrenamiento.
- **Lenguaje**: solo Python en la vía SAST.
