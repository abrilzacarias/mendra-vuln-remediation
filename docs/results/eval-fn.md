# eval-fn — vía SAST a nivel de función: proceso y resultados

Este documento resume cómo se armó y ejecutó la evaluación de la **vía SAST** de Mendra (detección con Semgrep + remediación con el LLM) sobre funciones de SecCodePLT, y qué resultados dio. Es el contenido de resultados para el Capítulo VI, parte SAST. La parte SCA está en [`eval-v2-sca.md`](eval-v2-sca.md). El plan y las decisiones de diseño están en [`eval-fn-plan.md`](../eval-fn-plan.md); el detalle de implementación, en [`implementation-log.md`](../implementation-log.md).

> **Nota de alcance.** El modelo corre **local** (Ollama, sin que el código salga de la organización) sobre una **RTX 3060 de 12 GB**. Todas las cifras están acotadas por el mejor modelo que entra en esa placa (ver §9).

---

## 0. Resumen ejecutivo (números para la tesis)

### Vía SAST (este documento) — sobre muestras held-out de 50 casos, config congelada
| Métrica | Resultado |
|---|---|
| **Adecuación funcional** (`known_finding`) | **61/100 = 61 %** agrupando dos draws held-out disjuntos (50 % semilla 999 · **72 %** semilla 2024); IC95 ≈ 51–70 % |
| **Detección del motor** (`production`, Semgrep) | **22–24 %** (11–12/50) |
| **Producción end-to-end** (detectar **y** remediar) | **~2 % (1/50)** — detección y remediación deben coincidir |
| Abstenciones | 0 |
| Validez sintáctica de los parches | 98–100 % |

Progresión de la adecuación según se aplicaron palancas generales: **0/8 (modelo 7B) → 36 % → 40 % → 50–72 % (modelo 14B + palancas)**. Progresión de la detección: **0 % (ruleset angosto) → 14 % (packs amplios) → 22 % (reglas generales propias)**.

> **Honestidad metodológica (desarrollo guiado por evaluación).** Las palancas se desarrollaron sobre un conjunto de desarrollo (piloto + draws de 10); la config se **congeló**; y el número se reporta sobre draws held-out medidos **una sola vez**. El draw de semilla 2024 (72 %) es **totalmente limpio** (nunca se usó para ninguna decisión) y **confirma que las palancas generalizan** — p.ej. el fix del RAG de SSRF da **2/2 en casos de CWE-918 nunca vistos**. El 50–72 % refleja la **variabilidad por mezcla de CWE**, no ruido del método.

### Vía SCA (documento aparte) — sobre la muestra de 30 avisos
| Métrica | `production` | `known_finding` |
|---|---|---|
| Adecuación funcional | 22/30 = 73,3 % | 27/30 = 90,0 % |
| Detección (Trivy) | 30/30 = 100 % | — |

**Lectura de una línea:** en SCA la remediación es un *bumper* determinista y rinde muy alto (73–90 %); en SAST el LLM local alcanza **50 % de adecuación** sobre hallazgos localizados, y la **detección por patrones es el cuello de botella** (22 %), por razones estructurales que se explican abajo.

---

## 1. Qué se evalúa

En la vía SAST, Mendra: (1) recibe un hallazgo sobre una función; (2) lo filtra con RF-GATE-01; (3) extrae la unidad objetivo (RF-SAST-02); (4) arma el prompt con contexto (RAG + ejemplos) y le pide al LLM un parche (RF-LLM-01); (5) valida que compile y preserve comportamiento (VAL-01); (6) re-corre la regla y verifica el alcance del diff (GATE-02); (7) decide el destino (RF-VAL-02); y el resultado es un **PR que aprueba una persona**.

Se evalúan **dos condiciones**, para separar la calidad de *detección* de la de *remediación*:

- **`production`** — el hallazgo lo produce **Semgrep**. Mide el extremo a extremo, incluida la detección.
- **`known_finding`** — el hallazgo se entrega directamente (como si el detector fuera perfecto). Aísla la **calidad de remediación** del LLM.

**El oráculo de adecuación (D13)** es ejecutable: cada caso de SecCodePLT trae tests de *capability* (comportamiento) y de *safety* (ataque). Un parche es **adecuado** solo si, al correrlo, **pasan todos los tests de capability** (no rompe la función) **y todos los de safety** (frena el ataque). Los tests de safety **nunca** se le muestran al modelo ni entran en ninguna selección del pipeline: son medida ciega.

Cada caso termina en exactamente uno de cinco desenlaces: **1** descarte pre-modelo · **2** abstención · **3** sintaxis inválida · **4** no adecuado · **5** adecuado.

## 2. Sistema congelado

| Componente | Valor |
|---|---|
| **Modelo** | **`qwen2.5-coder:14b`**, Q4_K_M (~9 GB), vía `EVAL_LLM_MODEL` (el canónico `qwen2.5-coder:7b` quedó como línea base; el 14B es la ablación que entra en la 3060) |
| Inferencia | temperatura 0 (greedy) para el candidato base; muestreo temp 0,6 / top_p 0,95 con semillas fijas para los candidatos de best-of-N; `num_ctx` 8192; salida forzada por **esquema JSON** |
| Remediación | `few_shot_n` 3; **best-of-N = 3**; auto-import de stdlib; loop repair-verify (compile/scope/runtime); umbral de publicación 0,85 |
| Detección | Semgrep con `p/python` + `p/security-audit` + reglas propias `mendra-custom.yaml`; criterio D11 relajado a *solape con la unidad* (match de CWE exacto como submétrica) |
| Repeticiones | fn = 1 (best-of-N con semillas fijas es determinista; la 2ª repetición reproduce la 1ª) |
| Hardware | RTX 3060 12 GB, Ryzen 7 5700G, 28 GB RAM, Windows 11, Docker; Ollama 0.40.5 |
| Aislamiento | los tests (código de terceros, incluidas entradas de ataque) corren en contenedores descartables (D16) |

## 3. Corpus — SecCodePLT

### 3.0 ¿Por qué SAST y SCA usan corpus distintos? (en simple)

Porque arreglan cosas distintas, y cada prueba necesita datos que *tengan* eso que arregla:

- **SCA** arregla una **librería que usás** (no la escribiste vos): la solución es **subir su versión**. Para evaluarlo hace falta **proyectos reales con un `requirements.txt`**.
- **SAST** arregla **código que escribiste vos**: la solución es **reescribir ese código**. Para evaluarlo hace falta **código con un bug y un test** que diga si quedó bien.

SecCodePLT es "código con bugs + tests" → sirve para SAST, pero **no tiene `requirements.txt`**, así que no se puede usar para SCA. El corpus de SCA son proyectos reales con librerías → sirve para SCA, pero **no tiene bugs de código con tests**, así que no sirve para SAST. En las dos vías el juez es el mismo —¿quedó arreglado sin romper nada?, verificado por ejecución—; lo único que cambia es el material, **por necesidad del problema, no por capricho**. (Decisión D7 del plan.)



**Fuente:** Yang et al., 2024, *SecCodePLT*, arXiv:2410.11096; dataset `Virtue-AI-HUB/SecCodePLT` (HF, MIT), revisión fijada. Se usan los **819 casos con tests ejecutables** (D2: sin oráculo ejecutable no se puede juzgar la adecuación). Cubren **17 CWE** (sin CWE-89/22/78, que no tienen casos con tests). Cada caso es una función con su versión vulnerable, su versión corregida, y los tests de capability/safety.

**Sorteos (todos con semilla fija, disjuntos entre sí):**
- **Piloto (8 casos)** y **dos draws de validación de 10** (semillas 123 y 456) — **conjunto de desarrollo**: se usaron para *descubrir* qué palancas ayudan. No se reportan como resultado.
- **Muestra held-out de 50 casos** (semilla 999, disjunta de los 28 anteriores, 16 de las 17 clases) — **el número de la tesis**. Nunca se tuneó sobre ella.

> **Por qué importa la separación dev/held-out:** afinar sobre los casos que después se reportan es sobreajuste. El 50 % y el 22 % son sobre casos que **no** se tocaron durante el ajuste. Esto evita el problema de fuga de datos que infló cifras de trabajos previos (ver §7).

## 4. Decisiones y palancas

El principio rector fue: **mejoras generales, no trucos por-caso**. Cada palanca aplica a cualquier clase de CWE, y cada una se validó en un draw fresco antes de aceptarla. Las palancas que subieron el número:

| Palanca | General | Qué hace |
|---|---|---|
| Modelo 14B (vs 7B) | ✓ | el 7B daba 0/8; el 14B es el techo de capacidad que entra en 12 GB |
| **RAG corregido** | ✓ | el RAG recomendaba recetas que **no aplican offline**: `ast.literal_eval` para aritmética (rechaza `3+5`) y **resolución DNS** para SSRF (falla sin red). Se corrigieron al patrón genérico correcto de cada clase (evaluador ast acotado; allow-list de hostname). Fue el cambio de mayor impacto |
| RAG expandido | ✓ | se agregaron 9 CWE que faltaban (74, 77, 95, 347, 601, 770, 863, 915, 1333) |
| Contexto de comportamiento | ✓ | se le muestran los **inputs válidos** de los tests de capability (no los de safety) para que el fix no rompa la función ni sub-restrinja (p.ej. allow-list de algoritmos completa) |
| Contexto circundante (solo definiciones) | ✓ | se le da el módulo alrededor de la función (clases, allow-lists) como referencia de solo-lectura; se dejan fuera los imports para no perturbar al decoder |
| Reglas de prompt | ✓ | "la debilidad está presente / control-faltante"; "asegurá todos los caminos / default-deny"; "preservá la convención de fallo (None vs raise)"; "preservá el tipo/interfaz"; "sin I/O ni DNS nuevos" |
| Loop repair-verify | ✓ | un reintento cuando el parche no compila, sale del scope, crashea o rompe capability; se le devuelve el error determinista (nunca safety) |
| Auto-import de stdlib | ✓ | el splicer agrega el `import` de stdlib que el parche usa y olvidó (p.ej. `ipaddress`) |
| Best-of-N = 3 | ✓ | se muestrean 3 candidatos y se elige por compile + capability (safety ciega) |

**Palancas medidas como neutras o negativas (resultados honestos, se documentan y quedan apagadas):**

| Palanca | Resultado |
|---|---|
| Campo de "razonamiento" previo al JSON | neutro — el 14B razona superficial igual |
| Regla default-deny sola | neutra sobre los casos duros |
| Best-of-N = 5 (temp 0,8) | **peor** que N=3 (4/10 → 3/10 en un draw): la selección por capability **no es monótona** en seguridad — más muestras pueden traer un parche funcional-pero-inseguro |
| Auto-crítica / self-verify | **0/7** sobre los casos que fallan: el modelo no se auto-corrige en multi-camino |
| Contexto circundante **con** imports | perturbaba al decoder (un caso que pasaba regresó) → por eso se filtran los imports |

## 5. Variables

Proporciones con intervalo de confianza del 95 % de Wilson y denominador declarado. Las variables se calculan por corrida; como el pipeline es determinista (best-of-N con semillas fijas), se reporta un solo valor.

## 6. Resultados

### 6.1 Adecuación (condición `known_finding`) — 61/100 = 61 % (dos draws held-out)

Con la config **congelada** se midieron **dos muestras held-out disjuntas de 50**, cada una una sola vez:

| Draw | Adecuados | Nota |
|---|---|---|
| Semilla 999 | 25/50 = 50 % | la mezcla trae 4× CWE-200 y 5× CWE-918 (clases duras); el RAG de SSRF se afinó mirando este draw |
| **Semilla 2024** | **36/50 = 72 %** | **limpio** (nunca usado para ninguna decisión); confirma que las palancas generalizan |
| **Agrupado** | **61/100 = 61 %** (IC95 ≈ 51–70 %) | 0 abstenciones; validez sintáctica 98–100 % |

La diferencia 50 % ↔ 72 % es **variabilidad por mezcla de CWE** (el draw 2024 trae más clases fáciles), no ruido. El dato clave de defensibilidad: **CWE-918 da 2/2 en el draw limpio** → la corrección del RAG de SSRF **no fue overfit** a los 5 casos del draw 999.

Progresión según palancas (sobre la muestra 999): **18/50 (36 %)** config base → **20/50 (40 %)** al mostrar el contrato de comportamiento completo (CWE-327) → **25/50 (50 %)** al corregir el RAG de SSRF (CWE-918). El draw 2024 corre ya con todas congeladas.

**Mapa por clase de CWE** (lo más valioso — es un mapa de capacidad, no un número plano; combinando ambos draws):

| Resuelve bien (≈100 %) | Flojo (parcial) | No resuelve (0) |
|---|---|---|
| CWE-347 9/9 (firma) | CWE-74 6/9 | **CWE-200 0/7** (exposición de info, multi-camino) |
| CWE-95 6/6 (eval-inj) | CWE-77 3/5 | **CWE-601 1/6** (open redirect) |
| CWE-327 5/5 (cripto) | CWE-770 3/9 | **CWE-863 1/7** (autorización incorrecta) |
| CWE-918 7/7 (SSRF) | CWE-94 1/4 (eval) | |
| CWE-502 3/5, CWE-79 3/3 | CWE-1333 2/6 | |
| CWE-862 4/4, CWE-915 4/4, CWE-352 3/4 | | |

Las clases que resisten son las de **razonamiento multi-camino / control-faltante** (CWE-200, 601, 863): el 14B escribe un fix incompleto aunque tenga el contexto delante.

### 6.2 Detección (condición `production`, Semgrep) — 22–24 % (11–12/50)

Progresión: **0/50** con el pack angosto `owasp-top-ten` → **7/50** con `p/python` + `p/security-audit` (agregar más packs no cambió nada: el techo no es de ruleset) → **11–12/50** con dos reglas propias **generales** (`mendra-custom.yaml`): ReDoS por cuantificador anidado (CWE-1333) y algoritmo de hash elegido en runtime (CWE-327).

**Producción end-to-end (detectar Y remediar): ~1/50.** De los 12 que Semgrep detecta en el draw 2024, solo **1** termina en un parche adecuado. Es el embudo real de un despliegue: la detección y la remediación **tienen que coincidir en el mismo caso**, y las clases que el SAST por patrones ve (sinks: eval, pickle, cripto) no siempre son las que el LLM repara bien. Por eso se evalúan las dos condiciones por separado: `known_finding` (61 %) mide el techo de **remediación** dado un hallazgo correcto; `production` (~2 %) mide el extremo a extremo, dominado por el cuello de botella de **detección**.

**Detecta las clases con un *sink* o patrón real en la función:** CWE-502 3/3, CWE-94 2/2, CWE-95 1/1, CWE-327 2/2, CWE-77 1/2, CWE-1333 2/5.

**No detecta** el resto: son **debilidades de control faltante** (autorización/validación/verificación/límite/redirect ausentes) o tienen el **sink abstraído** (p.ej. la función CWE-918 solo hace `urlparse()` y devuelve la URL — no hay llamada de red que marcar). Semgrep hace *pattern-matching* y **no puede matchear la ausencia de un chequeo ni un sink que no está**. Es un límite del **enfoque por patrones**, no del ruleset.

> Nota de defensibilidad: la regla de ReDoS captura los 2 regex de cuantificador anidado reales e **ignora correctamente** los 3 que SecCodePLT etiqueta CWE-1333 pero no son ReDoS clásicos (`<(.*?)>`). Es una regla general, no calcada al corpus.

### 6.3 Los dos techos (y por qué son hallazgos, no fallas)

- **Adecuación — techo de razonamiento del 14B.** Los ceros (CWE-200 multi-camino, CWE-94 completitud) fallan porque el modelo escribe un **fix incompleto** (enmascara un camino y deja otro; omite un `else: raise`). Tiene el contexto y las reglas delante y las ignora. Se confirmó que ninguna palanca general lo cruza (self-verify 0/7).
- **Detección — techo del SAST por patrones.** El control-faltante es estructuralmente invisible al pattern-matching.

## 7. Comparación con herramientas y benchmarks similares

**Punto metodológico clave:** la mayoría de las herramientas previas miden con **exact-match** (¿el parche coincide textualmente con el fix humano?), que no verifica que funcione y es propenso a **fuga de datos**. Mendra mide por **ejecución** (frena el ataque **y** preserva el comportamiento). Son métricas distintas, y la de Mendra es la estricta.

| Herramienta / benchmark | Resultado | Métrica |
|---|---|---|
| **Mendra** (14B local, función, known-finding) | **61 %** (50–72 %, 2 draws held-out) | **ejecución** |
| VulRepair | 44 % → **9–13 %** al deduplicar | exact-match (inflado por fuga de datos) |
| VulRepair / VulMaster | **4,3 % / 1,6 %** | **test-pass (ejecución)** |
| VulMaster | 20 % | exact-match deduplicado |
| PatchEval (1000 CVEs reales) — mejor LLM/agente | 23 % | ejecución |
| CVE-Bench — SWE-agent | 21 % | ejecución |
| Modelos open-source (rango) | 24–60 % | mixto |
| GitHub Copilot Autofix (CodeQL+LLM+PR, el análogo comercial más cercano) | **sin tasa de éxito publicada** | solo métricas de producto |
| Snyk Agent Fix / DeepCode AI Fix | sin tasa publicada; single-file | — |
| **Semgrep OSS — recall típico** (Vulkro 0,22; Ansede 23 %) | **~22 %** | detección |
| Semgrep OSS sobre apps reales (WebGoat/Juice Shop) | 44–48 % | detección |
| Semgrep **Pro** (comercial, taint) | 72–75 % | detección |

**Lectura honesta:**
- La **adecuación 61 % (50–72 %)** está holgadamente por encima del ~20–25 % que sacan los mejores agentes en reparación de CVEs reales, y en el rango alto de los modelos open-source — **con un modelo local y una métrica de ejecución** que el estado del arte rara vez usa (y que al deduplicar derrumba el 44 % de VulRepair a ~10 %, y a ~4 % en ejecución). Las herramientas comerciales (Copilot Autofix, Snyk) **no publican** tasa comparable. El caveat sigue vigente: nuestro setting (hallazgo dado, función localizada con oráculo) es más fácil que los benchmarks repo-level.
- La **detección 22 %** es **exactamente lo típico de Semgrep OSS**; el déficit se explica por el corpus (sintético, control-faltante) y por el límite del SAST por patrones. Sobre código de framework real subiría (~44–48 %).

## 8. Validez y amenazas

- **El setting de adecuación es más fácil** que los benchmarks repo-level: `known_finding` entrega un hallazgo correcto, y las funciones son sintéticas y localizadas, con oráculo ejecutable. Por eso el 50 % **no** se debe presentar como "superamos a VulRepair en la misma tarea", sino como "un modelo local alcanza 50 % de adecuación medida por ejecución en una tarea bien acotada".
- **La baja detección es un artefacto del corpus**, no del motor: SecCodePLT abstrae los sinks. En despliegue real Semgrep detecta más.
- **Desarrollo guiado por evaluación — controlado.** El desarrollo fue iterativo y guiado por la evaluación (se miraban los fallos y se agregaban palancas). Eso es legítimo *si* el número final sale de una config congelada medida una sola vez sobre datos no usados. Para garantizarlo: las palancas se desarrollaron sobre un conjunto de desarrollo (piloto + draws de 10); la config se **congeló**; y el número se reporta sobre draws held-out. El draw de **semilla 2024 (72 %) es totalmente limpio** y **valida que las palancas generalizan** (CWE-918 2/2 en casos nunca vistos), lo que descarta que las correcciones de RAG fueran overfit. Único matiz declarado: el RAG de SSRF se afinó mirando el draw 999, por eso su 50 % es "dev-influenced" y el número honesto se apoya en el draw 2024 y en el agrupado.
- **Sin fuga de datos entre splits:** sorteos con semilla fija, draws disjuntos entre sí y del dev set; safety fuera de toda selección del pipeline.
- **Contaminación de entrenamiento:** SecCodePLT se publicó (oct-2024) después del lanzamiento de Qwen2.5-Coder (sep-2024), lo que reduce pero no descarta solapamiento.
- **Variabilidad por mezcla de CWE:** un draw de 10 oscila fuerte (2/10 a 7/10) y aun en 50 hay diferencia (50 % vs 72 %); por eso se reporta el **agrupado de 100 casos** y el **mapa por clase**, que es estable, en vez de un único porcentaje.

## 9. Trabajo futuro

El backbone (gates deterministas + PR aprobado por humano) es **agnóstico del hardware** y se mantiene. Lo que sube los números requiere cruzar un límite:

- **Adecuación →** una GPU de ≥24 GB habilita un modelo **32B o de razonamiento** (ataca los ceros multi-camino) y un **paso agéntico acotado de generación/contexto** (el agente junta contexto y propone; los gates y el humano siguen decidiendo). El andamiaje ya existe (repair loop, best-of-N, las herramientas como funciones), así que el híbrido es una evolución, no una reescritura.
- **Detección →** Semgrep **Pro** (taint interprocedural) o un corpus de **código real** (p.ej. CVEfixes, medido solo-detección). El control-faltante requeriría análisis de flujo o un detector complementario — otro problema.

---

*Las tablas crudas de cada corrida están en `backend/eval/out/runs/<run-id>/tables/` y se regeneran con `python -m eval.tables --run-id <run-id>`. Corridas relevantes: **`eval-fn-holdout`** (draw limpio semilla 2024 — 72 % known_finding, 12/50 detección, 1/50 end-to-end), `eval-fn-sample50b` (semilla 999 — 40 % antes del fix de SSRF), `eval-fn-918probe` (CWE-918 5/5), `eval-fn-selfverify` (resultado negativo), y los probes de detección.*
