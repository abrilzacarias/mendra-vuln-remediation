# Registro de implementación — endurecimiento del pipeline

Este archivo registra las decisiones tomadas durante la fase de endurecimiento
posterior al code review (branch `fix/pipeline-hardening`). Alimenta el capítulo V
de la tesis como registro fáctico de qué cambió, qué alternativas se descartaron
y qué costo se asumió.

Formato por entrada:
- **Problema detectado**
- **Alternativas consideradas**
- **Decisión**
- **Costo asumido**
- **Impacto en métricas**

---

## Phase 0 — baseline

### Ítem 0.1 — `}` espurio al inicio de `.gitlab-ci.yml`

- **Problema detectado**: la primera línea del `.gitlab-ci.yml` era `}stages:`
  en lugar de `stages:`. El `}` suelto rompe el parser YAML y hace que GitLab
  CI rechace el pipeline sin siquiera ejecutar `lint`.
- **Alternativas consideradas**: ninguna; es un typo evidente, no una decisión
  de diseño.
- **Decisión**: eliminar el `}` y verificar con `yaml.safe_load` que el documento
  parsea y expone `stages: ['lint', 'test', 'build']`.
- **Costo asumido**: cero (una línea).
- **Impacto en métricas**: ninguno sobre métricas de producto; sí sobre
  reproducibilidad (RNF-04): el pipeline CI vuelve a correr y los próximos
  cambios se validan automáticamente.

### Baseline de la suite al arrancar la branch

Al momento de crear `fix/pipeline-hardening` (sobre `main` en `15a39a6` más el
commit del harness de evaluación recién añadido):

**Backend — pytest**: **149 passed, 8 skipped, 1 warning** (en `backend/tests/`).

**Backend — ruff check**: **96 errores**, 74 autofixables. Distribución:

| cantidad | regla | descripción |
|---|---|---|
| 27 | I001  | imports sin ordenar |
| 18 | UP007 | anotaciones `Union[A, B]` en vez de `A | B` |
| 15 | UP017 | `datetime.timezone.utc` en vez de `datetime.UTC` |
|  8 | E701  | múltiples sentencias en una línea con `:` |
|  6 | E402  | imports no al principio del archivo |
|  6 | F401  | imports sin usar |
|  6 | UP035 | import desde módulos deprecados |
|  2 | N806  | variables no-minúscula en función |
|  2 | E702  | múltiples sentencias con `;` |
|  2 | F601  | clave repetida en literal dict |
|  1 | N818  | nombre de excepción sin sufijo `Error` |
|  1 | W291  | espacio en blanco al final |
|  1 | F541  | f-string sin placeholders |
|  1 | UP037 | anotación entre comillas innecesaria |

**Backend — ruff format --check**: 50 archivos requieren reformat.

**Frontend — vitest**: **6/6 passing**.

**Observación**: los errores de ruff son preexistentes a este branch (vienen de
desarrollo acumulado). No se corrigen en Phase 0 porque la consigna es tener un
baseline reproducible antes de empezar los fixes; se agrupan en una limpieza
dedicada al cerrar Phase 1 si lo ameritamos.

---

## Phase 1 — item 1 parte A: GATE-02 nunca limpiaba secrets

### Problema detectado

`regression.py:70-74` copia el repo con `shutil.copytree(repo_root, scratch_dir)` —
por defecto esto arrastra el directorio `.git/` entero. Después escribe el
contenido parchado al archivo (en el working tree copiado), pero la historia
copiada queda intacta. El re-scan en `_gitleaks_cleared` llama
`gitleaks_engine.run_gitleaks(patched_tree)` que, con los flags por defecto,
ejecuta `gitleaks detect` sin `--no-git` — y por diseño ese comando escanea
los commits, no sólo el filesystem actual. Resultado: aunque el working tree
ya no tenga el secreto, gitleaks lo vuelve a reportar desde el commit anterior,
`rule_cleared` queda en `False` y GATE-02 descarta el parche.

Reproducción manual confirmada: en un repo con dos commits (uno con
`sk_live_...`, otro reemplazándolo por `os.environ.get(...)`),
`gitleaks detect --source .` encuentra 1 secret (commit `ae6bc0e`);
`gitleaks detect --source . --no-git` encuentra 0.

### Por qué importa

Afecta directamente RF-GATE-02 y a dos de las métricas de la tesis:
- "parches sintácticamente válidos" se mantiene correcto, pero
- "parches funcionalmente adecuados" cae a 0% para todo CWE-798 porque GATE-02
  los rechaza por un bug de instrumentación, no por mérito del parche.
- "detección → PR" se infla: el pipeline hace todo el trabajo (scan + LLM +
  validación) y luego descarta en el último paso, consumiendo tiempo que no
  habría consumido si el gate hubiera decidido correctamente.

En Chapter V esto se documenta como una fuente de sesgo descubierta en el code
review: antes del fix, cualquier reporte sobre efectividad en secretos estaría
subestimado por diseño del gate, no por capacidad del modelo.

### Alternativas consideradas

1. **Pasar `--no-git` al scan de regression** (elegido). Mínimamente invasivo,
   un parámetro opcional en `run_gitleaks`, un cambio en `_gitleaks_cleared`.
2. **Usar `gitleaks dir`** (sub-comando introducido en v8.19, presente en el
   8.21.2 que tenemos). Más explícito en intención pero menos portable: romperíamos
   despliegues con versiones <8.19.
3. **Dejar de copiar `.git/`** con `shutil.copytree(..., ignore=…)`. Resuelve
   el síntoma para gitleaks, pero deja un gate que falla por motivos equivocados
   si en el futuro otra herramienta mira el historial. Es además una optimización
   que se pide explícitamente en el ítem 18 (performance), no acá.

### Decisión

Parámetro `scan_tree_only: bool = False` en `app/engines/gitleaks.py::run_gitleaks`
que agrega `--no-git` al comando. `app/remediation/regression.py::_gitleaks_cleared`
lo activa en True. El scan inicial del pipeline mantiene el default (incluye
historia) hasta la parte B de este mismo ítem, que separa findings "current"
de "history-only".

### Costo asumido

Nulo en performance: `--no-git` evita leer la historia, suele ser ligeramente
más rápido. Ampliación de la superficie del helper (+1 parámetro, documentado).
No requiere migración ni cambio de contrato de API.

### Impacto en métricas

- Antes: 100% de parches de CWE-798 iban a `discard` por GATE-02 fallando.
- Después (parte A): parches cuyo working tree queda sin el literal clearean
  el gate correctamente. Los findings "sólo-en-historia" sin working tree
  siguen clasificados mal — se arregla en la parte B.

### Cómo lo verifiqué

Nuevo test en `tests/test_regression.py::test_gate02_rule_cleared_for_secret_only_in_history`:
arma un repo con un secret commiteado + working tree ya parchado, invoca
`check_regression`, espera `rule_cleared=True`. Antes del fix: FAIL (lo que
confirma el bug). Después del fix: PASS. Full suite del worker:
`158 passed, 1 warning` (vs 149 passed en el host — los 9 extra son tests
`skipif gitleaks`/`trivy` que ahora corren en el contenedor).

---

## Phase 1 — item 1 parte B: separar current vs history-only al escanear

### Problema detectado

Hasta la parte A, el pipeline no distinguía entre dos clases de hallazgos de
Gitleaks que requieren tratamiento muy distinto:
1. Secretos presentes en el working tree **actual** (código vivo): tienen
   remediación posible — reemplazar el literal por lectura de env var —
   y por lo tanto se pueden mandar al LLM.
2. Secretos que **sólo quedaron en commits viejos** (el working tree ya está
   limpio porque alguien los sacó manualmente): no son parchables, el código
   actual no contiene el literal; la única remediación válida es rotar la
   credencial en el proveedor y, opcionalmente, reescribir la historia
   (`git-filter-repo`).

Al mandar los history-only al LLM, el modelo intenta "arreglar" código que
ya no tiene nada que arreglar y genera parches que no clearean la regla
(nada que cambiar) o que inventan cambios irrelevantes.

### Por qué importa

Impacta la métrica de "parches funcionalmente adecuados" porque los
history-only entran al denominador del LLM sin que haya forma de que generen
un parche válido. También gasta tiempo de inferencia y confunde el reporte
("20 secretos detectados" sugiere 20 problemas a parchar cuando quizás 15
sólo necesitan rotación).

Esto cubre el requisito operativo "la salida del pipeline debe reflejar la
acción concreta que el equipo debe tomar" (es parte del contrato con el
usuario defendido en el capítulo IV): un secreto expuesto en historia es
una acción de operaciones de seguridad (rotar + revocar), no una tarea de
codificación.

### Alternativas consideradas

1. **Dos pases de Gitleaks + merge por fingerprint estable** (elegido). Un
   pase con historia y uno con `--no-git`; los findings presentes en ambos
   son "current" (parchables), los que sólo aparecen con historia son
   "history-only" (rotación). Costo: una segunda invocación de Gitleaks por
   scan — del orden de 10-50 ms por repo chico, despreciable.
2. **Inspeccionar el campo `Commit` del raw y comparar con HEAD**. Más barato
   (un solo pase) pero frágil: Gitleaks reporta el commit donde se introdujo
   el secreto, no si sigue vivo en HEAD. Si el secret se introdujo en commit
   X y se removió en commit Y, el reporte dice X y comparar con HEAD no
   responde la pregunta.
3. **Hacer el filtro en el frontend / dashboard**. Peor por dos razones: el
   LLM igual se consume para los history-only (desperdicio), y el modelo del
   dominio quedaría débil (la distinción `history_only` es inherente al
   hallazgo, no una vista cosmética).

### Decisión

- Nueva función `classify_history_only(repo_path)` en `app/engines/gitleaks.py`
  que corre los dos pases y tagea cada raw dict con `history_only: bool` antes
  de devolverlos.
- Fingerprint estable `(File normalizado a ruta relativa, RuleID, Match)`.
  Se descartó el `Fingerprint` nativo de Gitleaks porque incluye el commit
  en el pase con historia y lo omite con `--no-git`, por lo que no matchea
  entre pases.
- Normalización de rutas: el pase con historia reporta rutas relativas,
  `--no-git` reporta rutas absolutas; se resuelven ambas contra `repo_path`.
- Nueva columna booleana `findings.history_only` (migración `63e2fbb6508c`,
  con `server_default="false"` para no romper filas existentes).
- `app/worker/tasks.py::_remediate_findings`: si `finding.history_only`,
  no se llama al LLM; se registra un `Patch` discarded con
  `change_summary="Rotate leaked credential (history-only)"` y un
  `residual_risk` explicando que la credencial debe rotarse. Nuevo event
  `patch_rotation_needed` en el EventLog para que el dashboard pueda
  distinguirlo de otros discards.

### Costo asumido

- Doble invocación de Gitleaks por scan. Overhead medido en el fixture del
  test: pasa de ~15 ms a ~30 ms para un repo con un solo archivo. Para repos
  más grandes el costo escala pero sigue siendo despreciable frente al LLM
  (que es segundos, no decenas de ms).
- Una columna adicional (bool) en `findings` y una migración.
- Complejidad: una función + un helper de normalización + un nuevo path de
  guardado para "rotation needed" en el orchestrator.

### Impacto en métricas

- "parches sintácticamente válidos": denominador baja porque los history-only
  ya no entran. El numerador no cambia, por lo que el porcentaje sube
  (reflejo más honesto: ya no castigamos al LLM por findings imposibles).
- "parches funcionalmente adecuados": igual que arriba.
- "detección → PR": no cambia por finding, pero el total de PRs esperados
  baja (los history-only no generan PR).
- Dashboard: hay un nuevo tipo de outcome (rotation needed) que a futuro
  debería mostrarse como una columna distinta de "discarded". Pendiente para
  un ítem de Phase 1b o posterior; por ahora se ve en el EventLog.

### Cómo lo verifiqué

Tres tests nuevos:
- `test_classifier_marks_history_only_when_working_tree_is_clean`:
  repo con dos commits (introduce + remueve el secreto); todos los findings
  resultan `history_only=True`.
- `test_classifier_marks_current_when_leak_is_still_in_working_tree`:
  repo con un commit, el secreto sigue en el working tree; `history_only=False`.
- `test_history_only_findings_skip_llm_and_record_rotation`:
  en el orchestrator, un finding `history_only=True` no invoca `propose_patch`
  y genera un Patch discarded con `residual_risk` que contiene la palabra
  "rotate".

Suite del worker: **161 passed, 1 warning** (vs 158 antes de la parte B).

---

## Phase 1 — item 3: cycle-time arranca en recepción del webhook

### Problema detectado

El KPI "detección → PR (mediana)" en `backend/app/api/metrics.py:76` se
calculaba como `patch.published_at - finding.created_at`. `finding.created_at`
es el momento en que la fila Finding se persiste en Postgres, lo cual ocurre
DENTRO de la Celery task — después del `git clone` (10–30 s) y de los
escaneos (Semgrep + Trivy + Gitleaks: segundos a minutos). Toda esa latencia
"desaparecía" de la métrica y Chapter VI reportaría un número optimista
inconsistente con la definición operacional (§3.4 de la tesis: desde que el
webhook recibe el push hasta que el PR se publica).

Lo mismo ocurría en `app/api/dashboard.py::_median_detection_to_pr`.

### Por qué importa

Impacta directamente dos de los cinco indicadores absolutos de la tesis
(mediana de detección → PR, y la variante por tipo en el breakdown por
engine). Al no incluir clone + scans en el numerador del tiempo, Mendra
aparecería ~1–3 minutos más rápido de lo que realmente es desde la
perspectiva del equipo que hizo push.

### Alternativas consideradas

1. **Pasar `received_at` como argumento del webhook a la Celery task**
   (elegido). Minimal, atómico por ítem, sin romper flujos manuales. El
   webhook captura `datetime.now(UTC)` justo antes del `.delay()`, lo pasa
   como string ISO, la task lo persiste al crear el ScanRun.
2. **Mover la creación del ScanRun al webhook**. Más correcto semánticamente
   pero introduce un cambio de ciclo de vida más grande. Lo pide
   explícitamente el ítem 6; lo defiero. Cuando llegue el ítem 6, no habrá
   que tocar la columna — ya existe.
3. **Usar `started_at` como anchor**. Barato pero sigue excluyendo la latencia
   de encolamiento. Se mantiene como fallback para datos viejos, no fuente
   primaria.

### Decisión

- Nueva columna `scan_runs.received_at: datetime | None` (nullable). Migración
  `b554d3d60ba8_add_scan_runs_received_at`.
- Webhook captura `received_at` en ambos handlers (push y merge_request) y
  lo pasa como ISO string a la task.
- `scan_repository_task` acepta `received_at: str | None = None`; `_create_scan_run`
  lo parsea y lo guarda.
- Nuevo helper `_cycle_time_anchor(finding)` en `app/api/metrics.py` con
  preferencia: `scan_run.received_at` → `scan_run.started_at` →
  `finding.created_at`. Reutilizado en el KPI principal, en el breakdown y
  en `dashboard.py::_median_detection_to_pr`.

### Costo asumido

- Una columna nullable + migración.
- Un parámetro adicional en la task (default None, no rompe llamadas
  existentes).
- 4 tests nuevos. Sin cambios en el frontend; el label visible sigue siendo
  "Detección → PR" por honestidad metodológica — el rename se agrupa en el
  ítem 5.

### Impacto en métricas

- Scans nuevos: la mediana sube para reflejar el tiempo real desde el
  webhook (ya no se descuentan clone + scans).
- Scans legados: fallback a `started_at`; diferencia respecto al cálculo
  anterior sólo de la latencia Celery (típicamente < 1 s).
- La serie histórica no "salta": los valores viejos siguen comparables, los
  nuevos empiezan a reflejar la cifra correcta.

### Cómo lo verifiqué

4 tests nuevos: dos en `test_webhooks.py` (push y MR capturan `received_at`
entre `before`/`after` y lo pasan a la task) y dos en `test_dashboard_api.py`
(el KPI usa `received_at` cuando está, hace fallback a `started_at` cuando
es None). Suite del worker: **165 passed, 1 warning** (vs 161 antes).

### Pendientes relacionados (no en este commit)

- Rename del label "Detección → PR" → "Recepción → PR" (ítem 5).
- Mover creación del ScanRun al webhook (ítem 6).
- Exponer per-stage durations del EventLog (clone, scan, llm, gates, publish).
  Diferido; el helper es trivial pero la decisión de dónde exponerlo
  (campo nuevo en DashboardSummary vs endpoint propio) merece su propia
  revisión.

---

## Phase 1 — item 5: métrica "TP" renombrada + denominadores honestos

### Problema detectado

En `app/api/metrics.py:107-137` el KPI `true_positive_rate` se calculaba como
`gate02_rule_cleared / len(patches)`. Dos problemas conceptuales en una línea:

1. **El numerador no es TP**. `gate02_rule_cleared` cuenta parches donde la
   regla del engine deja de disparar después del fix. No es "verdadero
   positivo" en el sentido clásico (de todos los findings que marcamos,
   cuántos eran vulnerabilidades reales). El verdadero TP necesita veredicto
   humano, que corresponde a Inc 6 (CVEfixes). Lo que estábamos midiendo era
   un proxy: "¿la regla originaria queda satisfecha post-parche?".
2. **El denominador infla la base**. `len(patches)` incluye abstenciones
   (`can_fix=False` del LLM, history-only skippeados por el ítem 1 parte B,
   context overflow futuro del ítem 9). Esas abstenciones no son fracasos
   del pipeline — son el pipeline funcionando correctamente al no proponer
   un parche imposible. Contarlas en el denominador baja todos los
   porcentajes de forma injusta.

Lo mismo ocurría en `syntactic_valid`, `functional_adequate` y en los campos
equivalentes del `MetricsBreakdownRow`. `true_negative_rate` devolvía
`value=0.0` hardcoded — leer "0% de verdaderos negativos" en el dashboard
es engañoso cuando la métrica literalmente no se puede calcular con los
datos disponibles.

### Por qué importa

Si Chapter VI reporta "91.4% de verdaderos positivos" bajo la definición
clásica de precisión, cualquier revisor va a leer eso como "de todas las
vulnerabilidades marcadas, el 91.4% eran reales". El número que teníamos
mide algo distinto. Publicar la métrica con el nombre viejo es un error
metodológico que invalida la comparación con benchmarks publicados.

El fix es honestidad: renombrar lo que estamos midiendo, documentarlo, y
diferenciar lo que podemos calcular ahora de lo que requiere Inc 6.

### Alternativas consideradas

1. **Rename + fix denominador + reporte de counts** (elegido). Separa
   responsabilidades: lo que podemos medir ahora se renombra honestamente;
   lo que no se marca con `value=null` y una nota explicativa.
2. **Mantener el key `true_positive_rate` para compatibilidad de API** pero
   cambiar solo el label visible. Descartado: la deuda queda en el schema
   y cualquier consumidor nuevo lee la key equivocada.
3. **Añadir TP real ahora con reglas heurísticas** (por ejemplo, "si el
   rule_id está en Semgrep OWASP, es TP"). Descartado porque introduce un
   proxy ad hoc justamente lo que queríamos evitar.

### Decisión

- Rename del KPI y del field del breakdown:
  - `true_positive_rate` → `rule_cleared_proxy_rate`
  - `MetricsBreakdownRow.tp_pct` → `rule_cleared_proxy_pct`
- Nuevos campos opcionales en `KpiValue`: `numerator`, `denominator`, `note`.
  `value` ahora admite `None` para marcar "no calculable" sin tener que
  recurrir a `0.0`.
- Denominador: todas las tasas excluyen `can_fix=False` (patches donde no
  hubo propuesta). El denominador se expone como `denominator` en la
  respuesta para que el dashboard pueda mostrar "94.8% (37/39)".
- `true_negative_rate`: `value=None` + nota "requiere Inc 6" en vez de
  reportar 0% engañoso.
- Rename del label "Detección → PR" → "Recepción → PR" (deferido del
  ítem 3). El key `median_detection_to_pr` se mantiene estable; solo cambia
  el texto visible en EN y ES, y el caption pasa a "Desde la recepción del
  webhook hasta la publicación del PR".
- Frontend i18n: nuevas keys en `en.ts` y `es.ts` (rename de todos los
  `caption_*`). `KpiCard` lee `k.note` si viene (toma precedencia sobre el
  caption de i18n) y muestra `numerator / denominator` debajo del valor
  cuando ambos están presentes.
- `MetricsPage` usa `row.rule_cleared_proxy_pct` y maneja `tn_pct = null`.
  `formatPct` ahora acepta `null` → "—".

### Costo asumido

- 1 cambio en el schema (`KpiValue` gana 3 fields opcionales,
  `MetricsBreakdownRow` renombra 1 field y gana `sample_size`).
- ~40 líneas en `metrics.py` (helpers + rename + nuevos fields).
- 2 archivos de i18n: 6 keys renombradas, captions reescritos.
- 2 archivos de frontend (`types.ts`, `MetricsPage.tsx`): rename del field
  del breakdown y soporte para `value: null` en el KpiCard.
- 1 test actualizado + 2 tests nuevos.

### Impacto en métricas

Antes del fix, con 2 parches propuestos y 3 abstenciones:
- `true_positive_rate` ≈ 40% (2/5), aunque **todas** las propuestas pasaron
  el gate.

Después del fix, mismo escenario:
- `rule_cleared_proxy_rate` = 100% (2/2) con denominador 2 y nota explicando
  qué significa.
- Las abstenciones aparecen en `sample_size` pero no en los numeradores
  ni en los denominadores de las tasas.

Los números van a parecer "mejores" post-fix, pero esa diferencia es
exactamente la que estábamos escondiendo. Chapter VI debe reportar las dos
cifras durante la transición si queremos mantener la serie histórica
comparable.

### Cómo lo verifiqué

- `test_metrics_returns_five_kpis` actualizado para esperar las nuevas keys,
  más `numerator`/`denominator` y `tn_pct=null`.
- `test_metrics_denominator_excludes_abstentions` (nuevo): insertando una
  abstención adicional, los denominadores no cambian y los porcentajes
  tampoco.
- `test_metrics_breakdown_uses_renamed_proxy_field` (nuevo): verifica que
  `tp_pct` desapareció y `rule_cleared_proxy_pct` está presente.
- Frontend: 6/6 vitest + typecheck limpio.

Suite del worker: **167 passed** (vs 165 antes).

---

## Phase 1 — ítem 6: carrera entre webhook `push` y `merge_request`

### Problema detectado

Cuando un desarrollador abre un MR y a la vez empuja un commit a la rama,
GitLab dispara dos webhooks casi simultáneos (`push` + `merge_request`) con
el **mismo** `commit_sha`. Nuestro handler usaba una check-then-act lógica:

```python
if _already_scanned(db, repo.id, commit_sha):
    return ""
scan_repository_task.delay(...)   # ← crea ScanRun DESPUÉS, en la task
```

El `ScanRun` se insertaba recién cuando el worker tomaba la task. Entre
`check` y `insert` pasan segundos (los que Celery tarde en levantar la
task), suficientes para que el segundo webhook también vea "no hay scan"
y encole su propia task. Resultado: el mismo commit se escaneaba dos veces,
y si las dos tasks corrían en paralelo, dos ramas `mendra/fix-...` se
abrían con parches posiblemente contradictorios.

Esto además inflaba artificialmente la métrica `median_detection_to_pr`
porque la segunda ejecución duplicada competía por recursos (clone + LLM)
con la primera.

### Alternativas consideradas

1. **Lock distribuido en Redis** (`SET NX` sobre `scan:{repo}:{sha}`).
   Correcto pero introduce una dependencia nueva en la ruta crítica y hace
   dos sistemas de verdad (Redis dice "ya en vuelo" pero la DB no).
2. **Serializar los webhooks con un `asyncio.Lock` en el proceso FastAPI.**
   Rompe en cuanto hay más de un worker uvicorn (y en producción habrá).
3. **Mover el INSERT de `ScanRun` al handler y usar la unique-constraint
   de la DB como árbitro.** La DB ya es nuestra fuente de verdad; añadir
   `UniqueConstraint("repository_id", "commit_sha")` convierte la carrera
   en un `IntegrityError` determinístico y atómico.

### Decisión

Alternativa 3. El webhook crea un `ScanRun` con un nuevo estado `queued`
*dentro* del request HTTP, en la misma sesión de SQLAlchemy que FastAPI
inyecta via `Depends(get_db)`. Si otro webhook se le adelanta, el INSERT
falla con `IntegrityError`, el handler hace `db.rollback()`, loguea
`webhook.race_resolved` y devuelve 202 silenciosamente — comportamiento
idempotente desde el punto de vista del cliente.

Cuando Celery toma la task, no crea un `ScanRun` nuevo: promueve el
existente (`queued → running`) y sobreescribe `started_at` con el momento
real de pickup. El timestamp del webhook queda guardado en `received_at`,
que es ahora el ancla verdadera de la métrica de ciclo (ya establecido en
ítem 5).

Si `scan_repository_task.delay()` falla (broker caído), el handler borra
el `ScanRun` recién creado y responde 503. Así el próximo webhook con el
mismo SHA puede reintentar en vez de chocar para siempre contra la
unique-constraint.

### Costo asumido

- 1 migración Alembic (`6dcaacba006b_scan_runs_queued_state_unique_constraint`):
  añade el valor `queued` al enum `ScanRunStatus` y la unique-constraint
  `(repository_id, commit_sha)`. Reversible en principio pero
  **destructiva** si en producción ya existieran filas duplicadas: hay que
  deduplicar manualmente antes de aplicar en un entorno con historial.
- Dos nuevas funciones en `app/worker/tasks.py` (`create_queued_scan_run`,
  `delete_scan_run`) que reciben la sesión como parámetro — eso les
  permite participar en el commit atómico del request del webhook y hace
  que los tests que overridean `get_db` funcionen sin mockearlas aparte.
- Un helper `_enqueue_scan` en `webhooks.py` que concentra el patrón
  "INSERT con rollback explícito"; evita duplicar la lógica entre
  `_handle_push` y `_handle_merge_request`.
- El estado `queued` es visible en el dashboard: `recent_runs` listará
  scans que todavía no empezaron. El panel ya lo tolera (muestra "running"
  genérico para cualquier estado no-terminal); si quisiéramos distinguir
  "esperando worker" vs "procesando" habría que agregar un string más al
  i18n. Decidí no hacerlo todavía — es información para el equipo de
  operaciones, no para el usuario de la tesis.

### Impacto en métricas

- `median_detection_to_pr` queda limpio: ya no hay doble conteo cuando
  dos webhooks disparan el mismo commit; la carrera se resuelve antes
  de que empiece el reloj del segundo scan.
- `rule_cleared_proxy_rate` también se vuelve más honesto: ya no se
  pueden abrir dos parches sobre el mismo hallazgo del mismo commit,
  entonces no hay inflación artificial del denominador.
- Agrega una nueva observable: el delta `received_at → started_at` mide
  la latencia Celery (tiempo que el commit espera en la cola antes de que
  haya worker libre). No lo exponemos todavía en el dashboard pero queda
  disponible para Chapter VI si vemos que las colas se saturan.

### Cómo lo verifiqué

- `test_webhook_creates_queued_scan_run_before_dispatch`: tras un push,
  existe un `ScanRun` con `status=queued`, `received_at` seteado y su `id`
  llega a `scan_repository_task.delay` como kwarg `scan_run_id`.
- `test_webhook_race_second_call_returns_without_duplicate_task`: dos
  webhooks consecutivos para el mismo SHA → `mock_task.delay.call_count ==
  1`. Cualquiera de los dos caminos (dedupe por `_already_scanned` o
  rollback por `IntegrityError`) cumple el invariante.
- `test_webhook_rolls_back_scan_run_when_celery_fails`: si el broker
  tira, el handler devuelve 503 y la fila es borrada.
- Los 13 tests previos de `test_webhooks.py` siguen pasando (confirman
  que la refactor no rompió los paths felices ni los de rechazo).

Suite backend: **159 passed, 11 skipped** (vs 156 passed antes).
Ruff: 123 errores (baseline previo 122, +1 por el patrón `datetime.now
(timezone.utc)` que mantengo consistente con el resto del proyecto;
pendiente de atacar en una pasada agrupada posterior).

---

## Phase 1 — ítem 2: estado `needs_review` + endpoints de aprobación/descarte

### Problema detectado

El `Decision` enum de `app/remediation/decision.py` define tres destinos
(`auto_publish`, `human_review`, `discard`), pero `_apply_decision` en
`app/worker/tasks.py:427-432` colapsaba dos de ellos al mismo
`PatchState.validated`:

```python
if decision_result.decision == Decision.auto_publish:
    p.state = PatchState.validated
elif decision_result.decision == Decision.human_review:
    p.state = PatchState.validated  # same state; publication just requires manual trigger
```

Y la ruta de "trigger manual" **no estaba implementada**. En el frontend
había un botón "Aprobar y abrir PR" en `FindingDetailPage.tsx:143-144`
que literalmente era un `<button>` sin `onClick`. Los parches con
`confidence < 0.85` (o con tests fallados pero gates duros ok) se
quedaban eternamente en estado `validated` sin nadie que los pudiera
promover ni descartar.

Esto rompe el **invariante 1 de la tesis** ("el modelo nunca decide
solo"): el camino "humano aprueba" era un adorno de diagrama, no código.

### Alternativas consideradas

1. **Reusar `validated` como "esperando humano" y detectar la intención
   leyendo el `EventLog` para distinguir `auto_publish` de
   `human_review` (como ya hacía `_publish_patches_as_prs`).** Barato
   pero endereza la lógica a mirar logs para decidir estado — tiende a
   bugs sutiles donde dos lugares disienten sobre si un parche "espera
   humano" o "está por publicarse".
2. **Agregar un boolean `requires_human_review`.** Menos invasivo que un
   enum nuevo pero duplica información que ya pertenece a la máquina de
   estados; nos obligaría a tener invariantes del tipo "si
   `requires_human_review` entonces state=validated y mr_iid=null",
   que no son chequeables por la DB.
3. **Un estado nuevo `needs_review` entre `proposed` y `published`.**
   Explícito, chequeable por la DB (ya hay CHECK via SAEnum), y hace que
   `validated` recupere su significado original: "gates pasaron, listo
   para publicarse automáticamente — el worker va a abrir MR enseguida".

### Decisión

Alternativa 3.

Para `discard`, dejé la razón **opcional** (D1 en la propuesta previa:
el usuario eligió "que sea opcional"). Trade-off: perdemos dataset
cualitativo para Chapter VI (por qué el humano rechaza), pero bajamos
la fricción. Si en Inc 6 vemos que necesitamos esos datos, podemos
cambiar el schema a razón obligatoria sin romper la API (sería un 400
en vez de aceptar body vacío).

Para `publish`, la aprobación es un **click directo** (D2): no hay modal
de preview del diff — el usuario ya está viendo el diff en la página de
detalle del hallazgo cuando aprieta el botón. La información es la
misma; agregar modal es ceremonia sin ganancia.

Para el fallback de auto-publish (D3): cuando el worker intenta abrir
MR y falla (red, GitLab 500, credenciales caducadas), el parche cae a
`needs_review` con `patch_needs_review` loggeado. El reviewer puede
reintentar (nuevo intento vía `POST /publish`) o descartar. Antes
quedaba en `validated` sin recuperación.

### Costo asumido

- 1 valor nuevo en el enum `PatchState` (`needs_review`).
- 1 migración Alembic (`4745fe9aa47e_patches_needs_review_state`): como
  usamos `SAEnum(native_enum=False)` el enum es un VARCHAR; la migración
  es un `alter_column` que amplía `VARCHAR(9)` a tamaño suficiente para
  el nuevo valor. Reversible sin pérdida.
- 2 endpoints nuevos: `POST /api/v1/patches/{id}/publish` (202) y
  `POST /api/v1/patches/{id}/discard` (200). Ambos requieren sesión
  autenticada (`Depends(current_user)`); el usuario que ejecuta queda
  registrado en el `EventLog` con tipo `patch_approved_by_human` /
  `patch_discarded_by_human`.
- 1 task Celery nueva (`publish_single_patch_task`): clona shallowly,
  llama al mismo `_publish_individual_patch` / `_publish_sca_batch`
  que ya usa la ruta `auto_publish`, pero para un solo parche.
- 2 helpers nuevos en tasks.py: `_mark_needs_review` (centraliza el
  fallback), y la task en sí.
- Frontend: un componente `ReviewActions` en `FindingDetailPage.tsx`
  con los dos botones y manejo de `busy`/`error` locales; el `onDone`
  llama a `reload()` del `useAsync` para refrescar el estado.
- 8 strings nuevas en `i18n/en.ts` + `i18n/es.ts` (acción, in-flight,
  error, confirm).
- Tipo `FindingPatchSummary.state` ampliado para incluir `"needs_review"`
  y `"discarded"`; antes TypeScript rechazaba la comparación en las
  listas SAST/SCA.

### Deudas conocidas

- **Autorización granular**: cualquier usuario autenticado puede
  aprobar/descartar cualquier parche. En producción se querrá limitar
  a los dueños del repo (RF-SEC-01). Dejo TODO en el endpoint.
- **Parse del project_id del repo**: `publish_single_patch_task` saca
  el namespace del URL con un regex porque no persistimos el
  `gitlab_project_id` en `Repository.gitlab_project_id` como string
  compatible con la API path. Está marcado con `TODO(RF-SEC)`.
- **El dashboard aún no filtra por `needs_review`**: aparece como badge
  en la lista pero no hay vista agrupada "pendientes de revisión". Lo
  dejo para una iteración de UX; técnicamente ya se puede filtrar
  pasando `patch_state=needs_review` al endpoint `/api/v1/findings`.

### Impacto en métricas

- Habilita medir **tasa de aprobación humana**: `patches con
  patch_approved_by_human / (approved + discarded_by_human)`. Dato
  nuevo para Chapter VI que antes no existía (los parches en
  `validated` sin publicar no eran distinguibles de los auto-publicados
  en curso).
- No cambia los KPIs actuales: `rule_cleared_proxy_rate` sigue mirando
  gates, no decisión humana.

### Cómo lo verifiqué

- `tests/test_patches_endpoints.py` (7 tests nuevos):
  - `publish` 409 si el estado no es `needs_review` (no se puede
    "aprobar" un parche ya descartado o ya publicado).
  - `publish` flipea estado a `validated` sincrónicamente y encola la
    task con `patch_id` + `actor_user_id`.
  - `publish` hace rollback a `needs_review` si Celery `delay()` tira
    (503) — no deja al reviewer sin opción de retry.
  - `publish` 404 si el patch no existe.
  - `discard` sin body setea estado `discarded`.
  - `discard` con `reason` persiste la razón y el `actor_username` en
    el `EventLog`.
  - `discard` 409 si el estado no es `needs_review`.
- Suite backend: **166 passed, 11 skipped** (vs 159 antes).
- Suite frontend: 6/6 vitest + `tsc -b` limpio.

---

## Phase 1 — ítem 4: VAL-01 para TypeScript y honestidad de `compiles=True`

### Problema detectado

Dos bugs acoplados en `backend/app/remediation/validator.py`:

**(A) TypeScript falsamente rechazado.** El dispatcher
(`_check_compiles`, línea 88) llamaba a `_check_node` tanto para `.js`
como para `.ts`:

```python
if language in ("javascript", "js", "typescript", "ts"):
    return _check_node(file_path)
```

Pero `_check_node` ejecuta `node --check <file>`, que **solo entiende
sintaxis JavaScript**. Un archivo TypeScript válido con `const x:
number = 1` lo rechaza como `SyntaxError: Unexpected token ':'`.
Resultado: todo parche sobre un `.ts`/`.tsx` llegaba a VAL-01 y se
marcaba `compiles=False`, descartándose en la matriz de decisión. Para
un repo TS-first esto significa que **ninguno** de los parches del LLM
sobrevive, independientemente de su calidad.

**(B) `return True` cuando el check no corrió.** Dos ramas devolvían
`(True, None)` cuando VAL-01 **no se pudo ejecutar**:

- `_check_compiles` línea 94 — lenguaje desconocido (Ruby, Go, PHP, …).
- `_check_node` línea 111 — `node` no está en el PATH del container.

El campo `ValidationResult.compiles` era `bool`, así que no se podía
distinguir "verificado y pasó" de "no verificado". Consecuencias:
1. `_apply_decision` escribe `val01_compiles=True` en el `Patch` para
   parches cuyo check nunca corrió. El dashboard reporta "100% válidos"
   cuando en realidad son 100% no verificados.
2. La métrica `syntactic_valid` en `metrics.py` suma al numerador y
   denominador todos los parches sin distinguir — infla la tasa.
3. Si Chapter VI reporta este KPI, incluye datos basura.

### Alternativas consideradas

**Opción 1 — `tsc --noEmit --isolatedModules --skipLibCheck <file>`**:
canónico, atrapa errores de tipo (`const x: number = "foo"`), pero
necesita `tsc` + `tsconfig.json` + Node runtime en el container. Sin
`--isolatedModules` `tsc` levanta todo el grafo del proyecto, y errores
de tipo en código no tocado por el LLM poisonan VAL-01.

**Opción 2 — esbuild transform (parse-only)**: nativo TS/TSX, sub-100ms,
no necesita `tsconfig.json`, binario standalone de 10 MB. Solo
sintaxis, no tipos — pero es exactamente lo que ya hace `_check_python`
(`ast.parse`), que también es parse-only. Simetría con la invariante
que ya tenemos para Python.

**Opción 3 — híbrido (esbuild primario + tsc opcional)**: overkill para
hoy; agrega dos columnas al modelo para rastrear ambos resultados.

### Decisión

**Opción 2.** El usuario confirmó ("fix it"). Razones:

1. **Simetría con Python**: ambos checks responden "¿esto parsea?". Si
   mañana queremos chequeo de tipos para Python también agregamos
   mypy, no antes.
2. **GATE-02 cubre lo semántico**: si el parche rompe el comportamiento,
   la regla original vuelve a disparar o Semgrep encuentra el bug nuevo
   en el patched code.
3. **Costo operacional menor**: esbuild es un binario standalone de 10
   MB (vs tsc que arrastra Node + ~100 MB de npm).
4. **Sin dependencia de `tsconfig.json`**: funciona en cualquier repo
   TS sin asumir estructura.

Para la Parte B: convertir `ValidationResult.compiles` en `bool | None`
y propagar la convención "`is False` → descartar, `None` → no bloquear
y no contar en métricas, `True` → pasó limpio".

### Costo asumido

- Cambio en `ValidationResult`: campo `compiles: bool` → `bool | None`.
  Compatible: el modelo `Patch.val01_compiles` ya era `Mapped[bool |
  None]` (no requiere migración).
- `_check_compiles` para lenguajes no soportados → `None, "no validator
  wired for language ..."` en vez de `True, None`. Logueo degradado a
  `info` (antes `info` también — comportamiento operacional idéntico).
- `_check_node` cuando falta Node → `None, "toolchain not available"`.
- Nuevo `_check_typescript` usando esbuild (o `npx --no-install
  esbuild` como fallback), con `--loader=ts` o `--loader=tsx` según
  extensión del archivo.
- `validate_patch` ahora tiene tres ramas en vez de dos para el
  resultado del check (True/False/None en vez del binario anterior).
- `metrics.py`:
  - `_compute_kpis` separa `syntactic_verified` (parches donde
    `val01_compiles IS NOT NULL`) como denominador de `syntactic_valid`
    y `functional_adequate`. `rule_cleared_proxy_rate` sigue usando
    todos los parches propuestos (su check sí corrió siempre).
  - `_compute_breakdown` aplica la misma política por engine (SAST/SCA).
- `Dockerfile`: nueva capa que descarga esbuild 0.24.0 desde npm
  registry (`@esbuild/linux-x64` tarball) a `/usr/local/bin/esbuild`.
  Capa cacheable; impacto en tamaño ~10 MB.
- Tests nuevos:
  - `test_unknown_language_returns_none_not_true` (reemplaza al
    anterior que esperaba `True`).
  - `test_valid_typescript_patch_compiles` (skip si no hay esbuild).
  - `test_broken_typescript_patch_fails_compile` (skip si no hay
    esbuild).
  - `test_typescript_tsx_file_uses_tsx_loader` (skip si no hay
    esbuild).
  - `test_missing_toolchain_returns_none_not_true` (monkeypatch de
    `shutil.which`).
  - `test_metrics_excludes_unverified_compile_from_syntactic_valid`
    (patch con `val01_compiles=None` no cae en el denominador del KPI).

### Impacto en métricas

Antes del fix:
- Repo TS puro con 10 parches propuestos → `syntactic_valid` = 0% (porque
  `node --check` rechaza todo). Falso negativo total.
- Repo con lenguaje no soportado + 5 parches → `syntactic_valid` = 100%
  por mentira (el check nunca corrió). Falso positivo total.

Después del fix:
- Repo TS puro con esbuild instalado → `syntactic_valid` refleja la
  tasa real de sintaxis válida producida por el LLM.
- Repo con lenguaje no soportado → `syntactic_valid` tiene denominador
  0 y el campo `value` es `null` (el KpiCard ya renderiza "—" para
  null, desde ítem 5). Honestidad sobre "no data".

### Deudas asumidas

- No verificamos **tipos TypeScript** (solo sintaxis). Esto queda
  consistente con Python (que tampoco verifica tipos). Si en Chapter
  VI vemos un patrón de errores de tipo introducidos por el LLM, la
  mitigación natural es agregar un segundo gate `val01_types_pass`.
- No corremos re-chequeo retroactivo sobre `Patch`es históricos con
  `val01_compiles=False` que podrían haber sido falsos negativos. Para
  Chapter VI reporto el bug como fecha de corte y presento solo las
  métricas post-fix. Es menos ruido que ensuciar los datos con una
  recomputación.

### Cómo lo verifiqué

- `pytest tests/test_validator.py` — 6 pasan, 3 skipped (TS tests
  skippean si no hay esbuild en el PATH).
- `pytest tests/test_dashboard_api.py` — 23/23 pasan, incluyendo el
  nuevo que inserta un `val01_compiles=None` y confirma que no entra
  al denominador.
- Suite backend completa: **167 passed, 14 skipped** (vs 166/11 antes).
- Ruff: 127 errores (vs 129 antes del ítem — bajamos 2 por limpieza
  colateral al reescribir `_check_node`).

---

## Phase 1 — ítem 7: fingerprint de hallazgo + supresión de duplicados

### Problema detectado

Cada webhook de GitLab (push, MR update) dispara un scan completo. Los
engines encuentran los mismos hallazgos **cada vez**. Pero `Finding` no
tiene identidad estable entre scans — cada uno inserta UUIDs nuevos.
Dos escenarios concretos:

**Escenario A** (dos commits seguidos, MR anterior sin mergear):
1. Push de `commit a`, scan, LLM → MR #101 abierto.
2. Push de `commit b`, scan — el bug sigue ahí → LLM invocado otra vez.
   Nuevo parche, MR #102 duplicado. Reviewer tiene dos MRs idénticos.

**Escenario B** (`needs_review` en vuelo):
1. Scan 1: parche con confidence 0.72 → `needs_review`.
2. Scan 2 (otro push): mismo bug → otra inferencia LLM → otro
   `needs_review`. Reviewer ve dos tarjetas pendientes para lo mismo.

### Alternativas consideradas

- **`UniqueConstraint(repository_id, fingerprint, state)` en Patch**:
  tentador pero fuerza una invariante que se rompe cuando un patch se
  descarta y el bug vuelve a aparecer legítimamente.
- **Delegar fingerprint 100% a lo que ya emite cada engine**: formatos
  incompatibles entre engines, Gitleaks mezcla commit SHA en history
  pass vs working-tree pass.
- **Lock distribuido o cola de deduplicación**: dependencia adicional
  cuando la propiedad "identidad estable" ya vive en la DB.
- **Polling de GitLab para saber si el MR se cerró**: necesario a
  mediano plazo pero out-of-scope; si el MR se mergeó el próximo scan
  no va a encontrar el bug y el ciclo se cierra naturalmente.

### Decisión

Columna `fingerprint: str(16)` en `Finding` + snapshot en
`Patch.finding_fingerprint`. Función de fingerprint por engine:

- **Semgrep**: `sha256(engine|rule_id|file_path|enclosing_symbol)[:16]`.
  `enclosing_symbol` = nombre de la función/clase más chica que
  contiene las líneas del hallazgo, obtenida vía AST. Resiste
  movimientos dentro de la misma función. Fallback a bucket de 100
  líneas si no hay AST (no Python o parse error).
- **Trivy**: `sha256(engine|manifest|pkg_name|vuln_id)[:16]`.
  Independiente de `InstalledVersion` — un bump a una versión aún
  vulnerable es el mismo bug.
- **Gitleaks**: `sha256(engine|file|rule_id|match)[:16]`. Usa el match
  **antes** de enmascararlo; el match literal es la identidad estable.

El gate en `_remediate_findings` precarga en una query los fingerprints
de patches "en vuelo" (estados `needs_review`, `validated`, `published`)
y en el loop por finding, si el fingerprint coincide, salta la
inferencia LLM. Crea un `Patch` marcador en estado `discarded` con
`superseded_by_patch_id` apuntando al canónico, y pone el `Finding` en
`FindingState.referred_to_review`.

**D1=A (AST walk)**, **D2=A (backfill en migración)**, **D3=`discarded`
no bloquea** — un parche que fue descartado por humano o rechazado por
gates no debe impedir reintentos; si el bug sigue, dale otra chance.

### Costo asumido

- Nuevo módulo `app/engines/fingerprint.py` con las tres funciones +
  helper `_enclosing_symbol` para el AST walk.
- Columnas nuevas:
  - `findings.fingerprint` (nullable, indexada).
  - `patches.finding_fingerprint` (nullable, indexada).
  - `patches.superseded_by_patch_id` (nullable, FK auto-referencial).
- Migración `47467f176db3` con **backfill**: recorre `findings`
  existentes y recomputa fingerprint usando `raw_output`. Los
  fingerprints de Semgrep para findings viejos usan el fallback de
  line-bucket (no tenemos `repo_path` en migration time); nuevos scans
  producen la versión AST más precisa.
- 3 `parse_finding` modificados para recibir/computar fingerprint.
- 2 helpers nuevos en tasks.py: `_load_active_fingerprints` (query en
  bulk, O(1) lookups después) y `_save_duplicate`.
- `_save_patch` ahora snapshotea `finding.fingerprint` en el Patch.
- `_save_rotation_needed` también pone `Finding.state =
  referred_to_review` por consistencia con el flujo nuevo.
- Dashboard sigue mostrando `FindingState.pending` para pendientes;
  los `referred_to_review` aparecen bajo "ya en remediación". No agrego
  todavía filtro UI explícito — queda como mejora menor.

### Impacto en métricas

- `rule_cleared_proxy_rate` baja de denominador cuando hay actividad
  continua sobre el mismo bug (antes contaba 2 veces el mismo hallazgo
  si el MR seguía abierto; ahora cuenta 1). Más honesto.
- Nueva observable: `patch_duplicate_suppressed` como evento. Cuántas
  veces el gate ahorró una invocación LLM. Útil para Chapter VI para
  reportar "eficiencia del gate".
- `open_findings_total` del dashboard no cambia (los findings
  marcados `referred_to_review` ya no cuentan como "pendientes" porque
  el filtro existente de la lista los agrupa aparte).

### Casos borde documentados

- **Refactor que renombra la función** → fingerprint cambia → se trata
  como bug nuevo. Correcto (el parche anterior probablemente ya no
  aplica).
- **MR cerrado sin merge (abandono)**: `Patch.state=published` queda
  para siempre, el gate sigue skippeando. **Deuda**: eventualmente
  necesitamos un job periódico que detecte MRs cerrados sin merge y
  flipee el patch a `discarded`. TODO.
- **Mismo CVE en `requirements.txt` y `requirements-dev.txt`**: dos
  fingerprints distintos (por `file_path`) → dos bugs separados, dos
  MRs. Correcto.

### Cómo lo verifiqué

- `tests/test_fingerprint.py` (7 tests nuevos):
  - Fingerprint estable cuando las líneas se desplazan dentro de la
    misma función (shift de +2 líneas por docstring).
  - Fingerprint distinto cuando cambia el nombre de la función.
  - Fallback de line-bucket cuando no hay repo_path.
  - Trivy independiente de `InstalledVersion`.
  - Trivy distinto por manifest path.
  - Gitleaks estable y distinto según el match literal.
- `tests/test_remediation_integration.py::test_fingerprint_gate_skips_duplicate_llm_calls`:
  pre-siembra un Patch con fingerprint conocido en `needs_review`,
  agrega un Finding con el mismo fingerprint, corre `_remediate_findings`
  y verifica que (a) el LLM no se llamó para el duplicado, (b) se
  creó un Patch marcador con `superseded_by_patch_id`, (c) el Finding
  pasó a `referred_to_review`.
- Suite backend: **176 passed, 14 skipped** (vs 167/14 antes).
- Ruff: 133 errores (vs 127 antes del ítem — +6 por imports locales
  circulares defensivos en los engines; no significativo).

---

## Phase 1 — ítem 8: `confidence_threshold` canónico (0.85 en lugar de 0.7)

### Problema detectado

Dos lugares declaraban el threshold de auto-publicación con valores
distintos:

- `backend/app/models/repository.py:36` — `Configuration.confidence_threshold:
  Mapped[float] = mapped_column(Float, default=0.7)` (el valor que
  SQLAlchemy inserta cuando no se pasa explícitamente).
- `backend/app/remediation/decision.py:35` — `DEFAULT_AUTO_CONFIDENCE = 0.85`
  (el valor canónico que la tesis documenta en §3.5).

El uso en `decide`:

```python
auto_threshold = (config.confidence_threshold if config else None) or DEFAULT_AUTO_CONFIDENCE
```

Como la columna nunca era NULL (default=0.7 del modelo), el fallback a
0.85 **nunca disparaba** en la práctica. Toda `Configuration` recién
creada arrancaba con 0.7 silenciosamente. El resultado: la tesis
afirma que auto-publicamos a partir de 0.85 pero el sistema en vivo
auto-publica a partir de 0.7 — una diferencia significativa, un
parche con `confidence=0.75` iba a auto-publish cuando debería ir a
human_review.

### Alternativas consideradas

1. **Cambiar `default=0.7` → `default=0.85` en el modelo.** Lo más
   simple, pero mantiene el valor duplicado en dos lugares; el
   próximo cambio de thesis volvería a arriesgar que uno quede
   desactualizado respecto del otro.
2. **Hacer la columna NULLable y resolver el fallback explícitamente
   en `decide`.** Un solo lugar de verdad (`DEFAULT_AUTO_CONFIDENCE` en
   `decision.py`); la Configuration solo lleva **overrides**
   explícitos. Más honesto con la semántica real.
3. **Mover el default a un setting global y leer con `settings.confidence_threshold`.**
   Reasonable pero añade una indirección más; `decision.py` ya es el
   lugar natural para constantes de la matriz.

### Decisión

Opción 2. La columna pasa a `Mapped[float | None]` con `nullable=True`.
`decide` resuelve así:

```python
override = config.confidence_threshold if config else None
auto_threshold = override if override else DEFAULT_AUTO_CONFIDENCE
```

En la migración, los rows existentes con el viejo default silencioso
(`= 0.7`) se setean a NULL — el admin pierde la "selección" pero gana
el valor canónico. Cualquier otro valor (0.9, 0.65, lo que sea) se
preserva como selección deliberada.

### Costo asumido

- 1 migración Alembic (`dbaf8f954591_confidence_threshold_nullable`):
  altera la columna + UPDATE condicional que resetea solo los 0.7.
- Modelo: cambio de tipo del campo (sin romper serializers; el
  endpoint `/configurations` ya aceptaba float opcional).
- Test nuevo: inserta una Configuration con threshold=None y confirma
  que valores en el rango (0.7, 0.85) van a `human_review`, no a
  `auto_publish`.

### Deuda documentada

- El frontend tiene un slider que exponía `confidence_threshold` como
  requerido. Hoy sigue siendo requerido en el UI (si querés override,
  elegís un número), pero el backend ya acepta null. En una iteración
  futura podríamos agregar un checkbox "usar valor canónico (0.85)"
  que setee el campo a NULL.

### Impacto en métricas

- Antes del fix, parches con `0.70 ≤ confidence < 0.85` iban a
  `auto_publish`. Después, van a `needs_review`. El KPI
  `rule_cleared_proxy_rate` no se mueve (el gate es el mismo), pero
  `median_detection_to_pr` puede subir ligeramente porque algunos
  parches ahora requieren click humano. Chapter VI tiene que
  reportar la fecha de corte: números pre-fix son "con threshold 0.7
  implícito", números post-fix son "con 0.85 canónico".

### Cómo lo verifiqué

- `test_null_config_threshold_falls_back_to_canonical_default`:
  Configuration con threshold=None → confidence=0.80 va a
  `human_review` (confirma fallback a 0.85, no a 0.7).
- `test_per_repo_threshold_overrides_default`: sigue pasando — un
  override explícito (0.95) sigue tomando precedencia.
- Suite backend: **177 passed, 14 skipped** (+1 test).

---

## Phase 1 — ítem 11: `output_language` llega al LLM

### Problema detectado

`Configuration.output_language` (campo String, default `"english"`)
existe en el modelo desde Inc 3 y el frontend tiene un combo para
elegir idioma. `propose_patch` ya acepta un parámetro `output_language`
y `user_template.txt` lo interpola en la línea `Write the "explanation"
field in: {output_language}`. Pero en `_remediate_findings` el call
site era:

```python
patch_dto = propose_patch(finding, unit.text)
```

sin pasar el valor configurado — el LLM siempre recibía el default
`"english"` de la firma, independientemente de lo que el usuario
hubiera elegido en el panel de configuración. El idioma elegido en el
UI era puramente decorativo.

### Decisión

- Pre-cargar `config.output_language` en la ventana donde ya se
  cargan los otros atributos de Configuration (antes del
  `session.expunge_all()` que detacha del DB para el loop del LLM).
- Resolver una variable local `output_language` con fallback explícito
  a `"english"` para el caso de repos sin Configuration (fresh install).
- Pasar la variable como kwarg a `propose_patch(..., output_language=...)`.

Solo toco el camino SAST. SCA no llama al LLM (usa el bumper que
emite un `change_summary` fijo en inglés — por diseño, los mensajes de
commit son neutros).

### Costo asumido

- Sin cambios al modelo (ya existía).
- Sin cambios al prompt template (ya tenía el placeholder).
- Sin migración.
- 2 tests nuevos en `test_remediation_integration.py`:
  - `test_configuration_output_language_is_forwarded_to_llm`: setea
    la Configuration a `"spanish"` y confirma que `propose_patch` fue
    invocado con `output_language="spanish"`.
  - `test_output_language_defaults_to_english_without_config`: scan sin
    Configuration → `propose_patch` recibe `output_language="english"`.

### Impacto en métricas

Ninguno sobre los KPIs. Mejora UX pura: la `explanation` que el
reviewer ve en la tarjeta del hallazgo ahora llega en el idioma que
pidió.

### Deuda documentada

- El `change_summary` (título del commit de la PR) sigue en inglés —
  es por diseño, los títulos de commit del codebase suelen ser en
  inglés incluso cuando la discusión del equipo es en español. Si el
  jurado lo pide, agregar un flag `commit_title_language` separado;
  no complicar el flag actual.
- El prompt del `system.txt` sigue en inglés — el modelo responde en
  el idioma que le indica el user prompt sin problema (es
  instrucción-sensible); no vale la pena mantener dos versiones.

### Cómo lo verifiqué

- 2 tests nuevos, ambos verdes.
- Suite backend: **179 passed, 14 skipped** (vs 177/14 antes).

---

## Phase 1 — ítem 9: detectar context overflow con `prompt_eval_count`

### Problema detectado

El pre-check de tamaño en `backend/app/remediation/context.py:87` mide
solo el **target unit** (función extraída) contra `max_lines=400`.
Pero el prompt final que llega a Ollama tiene varios bloques más:
`system.txt` (~70 líneas), `rag_context`, `few_shot_examples`,
metadata del finding, el target unit. Un target de 350 líneas pasa el
pre-check pero el prompt total puede superar los 10k tokens, cuando
`num_ctx=8192`.

Ollama en ese caso **trunca silenciosamente**: descarta los primeros
N tokens del prompt (típicamente parte del system prompt o del RAG) y
le pasa al modelo lo que queda. El modelo responde sin saber que vio
un prompt mutilado — devuelve un JSON válido con `can_fix: true` y un
fix que parece razonable, pero fue generado con instrucciones
incompletas. Nuestro parser lo acepta y publicamos un parche basura.

El invariante 4 de la tesis dice "si no cabe, abstenerse". Hoy el
"si no cabe" se mide mal.

### Alternativas consideradas

1. **Pre-contar tokens con un tokenizador local** (tiktoken,
   transformers). Pros: predictivo, atrapamos antes de pagar la
   invocación. Cons: dependencia nueva (~100 MB para cargar el
   tokenizer de Qwen), hay que mantenerla sincronizada con el modelo,
   la versión Python del tokenizer de Qwen difiere ligeramente del que
   usa Ollama internamente.
2. **Subir `num_ctx` a 16384**: Qwen2.5-Coder soporta 32k pero cada
   doble de `num_ctx` duplica el VRAM del KV cache. En la 3060 de 12
   GB se queda sin margen. Preferimos abstenerse que gastar VRAM por
   si acaso.
3. **Usar lo que ya nos devuelve Ollama**: cada respuesta de
   `/api/chat` incluye `prompt_eval_count` (tokens reales que el
   modelo consumió del prompt) y `done_reason` ("length" cuando la
   respuesta se truncó). Si `prompt_eval_count` llega a `num_ctx`,
   hubo truncate del prompt; si `done_reason == "length"`, hubo
   truncate de la respuesta. Ambos son abstención honesta.

### Decisión

Opción 3. Cambios:

- Dataclass nueva `OllamaResult(content, prompt_eval_count, eval_count,
  done_reason)`; `_call_ollama` lo devuelve.
- `propose_patch` chequea el resultado antes de parsear:
  - `done_reason == "length"` → abstención con reason "Response was
    truncated".
  - `prompt_eval_count >= num_ctx * 0.98` → abstención con reason
    "Prompt exceeded context window (X/Y tokens)".
- Umbral `0.98` elegido para dejar ~160 tokens de margen en una
  ventana de 8192 — espacio mínimo para un JSON de respuesta de
  Mendra (típicamente 300-500 tokens pero puede caber en los primeros
  tokens que escupe el modelo antes del cutoff). Si vemos muchas
  abstenciones por "near overflow" en Chapter VI, bajamos a 0.95.
- Nueva columna `Patch.prompt_tokens: int | None` que persiste el
  `prompt_eval_count` del happy path. Nulos para pre-ítem-9, para
  parches del sca_bumper, y para los marcadores de duplicado (ítem 7).

### Costo asumido

- 1 migración Alembic chica (`a35341417641_patches_prompt_tokens_column`).
- `_call_ollama` ahora devuelve dataclass en vez de string. El único
  caller interno es `propose_patch`; el ablation harness
  (`scripts/evaluation/harness.py`) usa `propose_patch` público, no
  `_call_ollama` directamente — no se rompe.
- 3 tests nuevos en `tests/test_llm.py`:
  - `test_truncated_response_becomes_abstention`: `done_reason=
    "length"` + JSON incompleto → `can_fix=False` con residual_risk
    mencionando "truncated" u "overflow".
  - `test_prompt_near_context_window_becomes_abstention`:
    `prompt_eval_count=0.99*num_ctx` → abstención, residual_risk
    incluye el conteo exacto.
  - `test_prompt_well_within_window_persists_token_count`: path feliz,
    `patch.prompt_tokens == 1234`.

### Impacto en métricas

- Parches basura por prompt truncado dejan de llegar a `syntactic_valid`
  / `functional_adequate` como falsos "no pasó VAL-01" — ahora son
  abstenciones explícitas (`can_fix=False`) y quedan fuera del
  denominador de esos KPIs (ya excluido via `[p for p in patches if
  p.can_fix]` desde ítem 5).
- Habilita nuevo KPI potencial para Chapter VI: distribución de
  `Patch.prompt_tokens` segmentada por outcome (published vs
  needs_review vs discarded). Pregunta de la tesis: "¿el modelo
  responde peor cuando el prompt está cerca del límite?".

### Deuda documentada

- No pre-contamos tokens. Un prompt que supera `num_ctx` igual gasta
  la invocación completa de Ollama antes de que lo rechacemos. Si en
  Chapter VI vemos que `>5%` de los findings disparan abstención por
  overflow, vale la pena agregar tokenizer local (R6 de la tesis
  explícitamente contempla este trade-off).
- El umbral `0.98` es un número redondo elegido con cuidado pero sin
  calibrar contra data real. Chapter VI debe reportar la distribución
  de `prompt_eval_count / num_ctx` y confirmar que `0.98` separa bien
  "truncate real" de "casi lleno pero OK".

### Cómo lo verifiqué

- 3 tests nuevos en `test_llm.py`, todos verdes.
- Suite backend: **182 passed, 14 skipped** (vs 179/14 antes).

---

## Phase 1 — ítem 10a: redactar secretos antes del LLM

### Problema detectado

Pregunta planteada durante el review: *¿no debería la herramienta
cifrar la contraseña antes de pasársela al modelo?* La respuesta es
sí — hoy no lo hace.

En `app/engines/gitleaks.py:128` el valor literal se enmascara **antes
de persistir el `raw_output`**:

```python
masked = _mask(raw.get("Secret") or raw.get("Match") or "")
sanitized = {**raw, "Secret": masked, "Match": masked}
```

Entonces la DB nunca ve el secreto en claro. Pero el **prompt que
viaja a Ollama** se arma en `app/remediation/llm.py` leyendo el
archivo del disco vía `extract_target_unit`:

```python
fenced_target_unit=f"```{finding.language or ''}\n{target_unit}\n```"
```

El `target_unit` contiene el literal real (`DB_PASSWORD = "abril123"`).
Esto viola el invariante 6 ("untrusted inputs are data, never
instructions") al tratar a un secreto como un dato ordinario. Agravantes:

- Si el usuario apunta Mendra a un Ollama remoto (otro host del VLAN
  con GPU), el secreto sale por la red en claro.
- Ollama según versión loguea prompts a `~/.ollama/history` → en disco
  por tiempo indefinido.
- Cualquier log de la aplicación con payload del prompt lo filtra.
- El LLM **no necesita** el valor real: con la variable y el CWE le
  alcanza para proponer `os.getenv(...)`.

### Alternativas consideradas

1. **No redactar, confiar en el aislamiento local**: viola defense in
   depth y rompe el invariante 6 explícitamente. Rechazada.
2. **Cifrar el valor con una llave simétrica y descifrarlo en el
   prompt**: no reduce la exposición al LLM (el LLM lo ve descifrado),
   solo agrega complejidad.
3. **Reemplazar el literal con un placeholder etiquetado antes de
   armar el prompt**: el LLM ve "aquí hay un secreto" sin ver el valor.
   El fix esperado es "reemplazar el literal con lectura de env var",
   que no depende del valor en absoluto.

### Decisión

Opción 3. Nuevo módulo `app/remediation/redact.py` con la función
`redact_secrets_for_llm(unit_text, unit_start_line, finding)`:

- Solo actúa sobre findings de Gitleaks (SAST y SCA no cargan credenciales
  en el texto que ven).
- Encuentra las líneas del unit que caen en el rango
  `[finding.start_line, finding.end_line]` del archivo original
  (traducido a numeración interna del unit).
- En esas líneas, reemplaza **todo** string literal (simple o doble
  quote, respetando escape backslash) con `"<REDACTED:{rule_id}>"`.
- Las demás líneas quedan intactas.

El archivo real en disco **no se modifica** — solo cambia el string
que se le pasa al LLM. VAL-01, GATE-02 y `apply_patch` siguen
operando sobre el archivo real con el secreto en claro (que es lo que
Gitleaks encontró y es lo que el parche va a reemplazar).

Salvaguarda complementaria en `_parse_response` de `llm.py`: si el
`fixed_code` que vuelve del LLM todavía contiene `<REDACTED:`,
abstención. Esto previene el caso donde el modelo echo-ea el
placeholder (haría commit de `KEY = "<REDACTED:...>"` al repo).

Prompt (`system.txt`) actualizado: le explica al modelo qué significa
el marcador y le prohíbe emitirlo en `fixed_code`.

### Costo asumido

- `app/remediation/redact.py` nuevo (~55 líneas, puramente funcional).
- `_remediate_findings` en `tasks.py`: una línea de call que arma
  `prompt_unit = redact_secrets_for_llm(unit.text, unit.start_line,
  finding)` y lo pasa a `propose_patch` en lugar de `unit.text`.
- Guard en `_parse_response`: 5 líneas.
- Prompt `system.txt`: 5 líneas nuevas en la sección SECRETS.
- 6 tests en `test_redact.py` (nuevo) + 1 test en `test_llm.py`.

### Deuda / límite conocido

- La redacción es **por línea**. Si en la misma línea hay un string
  no-secreto además del secreto (ej: `KEY = os.getenv("ENV_NAME",
  "fallback-secret")`), se redactan **ambos** strings. Over-redact es
  seguro aquí — el LLM igual puede inferir el `getenv` por la
  estructura. Si se vuelve un problema real en Chapter VI, se afina.
- Para strings triple-quoted multi-línea (`"""..."""`) con un
  secreto adentro, el regex no los captura. Caso raro para
  credenciales; se documenta como edge case.

### Impacto en métricas

Ninguno sobre KPIs funcionales. Reduce drásticamente la **superficie
de exposición** del secreto que es el bug que estamos arreglando. Para
Chapter V, esto cierra un lazo del invariante 6 que estaba abierto.

### Cómo lo verifiqué

- 6 tests en `test_redact.py`:
  - Gitleaks → literal reemplazado por `<REDACTED:rule_id>`.
  - Semgrep → unit intacto (no toca strings SQL ni regex).
  - Traducción correcta de `file_line` a `unit_line` cuando el unit
    empieza más allá de la línea 1 del archivo.
  - Multi-line finding → redacta todas las líneas del rango.
  - Single-quote y double-quote.
  - Líneas antes/después del finding no se tocan (over-redaction
    guard).
- 1 test en `test_llm.py`: `fixed_code` con `<REDACTED:` → abstención
  automática.
- Suite backend: **189 passed, 14 skipped** (vs 182/14 antes).

---

## Phase 1 — ítem 10: excepción de scope para imports de stdlib

### Problema detectado

Hasta este fix, GATE-02 (`_diff_in_scope` en `app/remediation/
regression.py`) rechazaba **cualquier** cambio fuera de
`[start_line, end_line]` del finding. Pero el prompt del LLM
(`system.txt`) le pide:

> *For an exposed secret, remove it from the code and replace it with a
> read from configuration or an environment variable.*

Para un secreto a nivel módulo como:

```python
API_KEY = "<REDACTED:stripe-key>"
```

La fix esperada es:

```python
import os
API_KEY = os.getenv("API_KEY")
```

El `import os` tiene que ir arriba del archivo — fuera del rango de
líneas del hallazgo. GATE-02 lo marca como out-of-scope → descarte.

Resultado práctico: para toda detección de Gitleaks (no history-only)
y para muchos findings de Semgrep que necesitan `html.escape`,
`secrets.compare_digest`, `shlex.quote`, etc., el pipeline o abstenía
o producía un parche que GATE-02 descartaba. La ruta "secreto → PR con
env var" no funcionaba en la práctica.

### Decisión

Excepción explícita y acotada en GATE-02:

- **Allowed**: insertar imports de stdlib fuera de scope. Whitelist por
  lenguaje en `app/remediation/stdlib_whitelist.py`.
- **Blocked**: cualquier otra cosa fuera de scope (código, imports de
  terceros, modificaciones de líneas existentes, borrados).

### Whitelist (D1 confirmada)

**Python** (root module): `os`, `secrets`, `hashlib`, `hmac`, `html`,
`urllib`, `shlex`, `subprocess`, `re`, `base64`, `json`, `pathlib`,
`typing`.

**JavaScript / TypeScript**: `crypto`, `path`, `url`, `querystring`.

Explícitamente **NO** incluidos: `requests`, `cryptography`, `boto3`,
`pickle`, `marshal` (deserialización insegura), terceros en general.

### Alternativas descartadas

1. **Cambiar el schema del LLM** para que devuelva `additional_imports`
   aparte. Costoso — rompe parsers, prompt, few-shots, harness.
2. **Expandir el target unit** para incluir el import block. Hace que
   el LLM tenga que devolver también los imports en `fixed_code`;
   cualquier reformateo del import block cuenta como cambio out-of-scope.
   Frágil.
3. **Imports locales dentro de la función** (`def f(): import os`).
   Funciona para findings dentro de funciones, pero no para secretos
   a nivel módulo (que son la mayoría de los Gitleaks). Code smell.

### Costo asumido

- `app/remediation/stdlib_whitelist.py` nuevo (~90 líneas): dict por
  lenguaje + `is_stdlib_import_line(line, language)` que detecta
  `import X`, `from X import Y`, `const X = require('mod')`, ES imports,
  con el root del módulo contra la whitelist.
- `_diff_in_scope` en `regression.py` recibe `language` nuevo
  parámetro. Para cada hunk out-of-scope, si `tag == "insert"` **y**
  todas las líneas insertadas son stdlib imports del lenguaje
  correspondiente, el hunk se acepta. `replace`/`delete` siguen
  bloqueados.
- `check_regression` pasa `finding.language` a `_diff_in_scope`.
- `system.txt`: nueva línea en SCOPE que enumera la whitelist y le
  dice al LLM que puede agregar esos imports.
- Tests: 12 nuevos en `test_stdlib_whitelist.py` (unit), 5 nuevos en
  `test_regression.py` (integración con `_diff_in_scope`).

### Deuda documentada

- **No chequeamos que la `fixed_code` del LLM realmente use el import
  que agrega**: un `import os` + fix que no usa `os` pasa gate. Es
  deuda cosmética que un reviewer humano detecta trivialmente.
- **Para Python, el regex no distingue `import os.path` (válido) de
  `import something.os.util` (hipotético third-party)**: el root
  siempre es la primera parte antes de `.`. Si Pepe el investigador
  arma una lib llamada `os` en PyPI, la whitelist la acepta
  accidentalmente. Caso irreal; se asume stdlib siempre tiene
  prioridad en el sys.path real.
- **La whitelist es estática**: no mira el `sys.stdlib_module_names`
  de la versión real de Python. Para la tesis es suficiente; si en
  Chapter VI vemos que faltan módulos usuales, se agregan a mano.

### Impacto en métricas

- **`rule_cleared_proxy_rate` sube**: fixes de secretos ahora pueden
  pasar GATE-02 → aparecen en el numerador. Antes del fix contribuían
  solo al denominador (como abstenciones si el LLM entendía, como
  rejects si no).
- Nuevo KPI potencial: `fix_rate_by_cwe_group` segmentado por CWE-798
  (hardcoded credentials) — antes ~0%, ahora medible.
- Riesgo: un LLM mal calibrado podría agregar `import os` innecesario
  solo para pasar gate. Mitigación: `change_summary` lo refleja y el
  reviewer humano lo rechaza fácilmente.

### Cómo lo verifiqué

- `tests/test_stdlib_whitelist.py` (nuevo, 12 tests): matching de
  `import X`, `from X import Y`, submódulos (`urllib.parse`), ES
  imports, require, imports relativos, imports de terceros,
  whitespace, lenguaje desconocido.
- `tests/test_regression.py` (5 tests nuevos):
  - Stdlib import out-of-scope pasa.
  - Third-party import out-of-scope falla.
  - `from urllib.parse import quote` pasa (root `urllib`).
  - Hunk mixto (import + código) sigue siendo rechazado.
  - Lenguaje sin whitelist no obtiene excepciones.
- Suite backend: **206 passed, 14 skipped** (vs 189/14 antes).

---

## Phase 1b — ítem 15: clonar repos privados con OAuth token

### Problema detectado

`backend/app/worker/tasks.py:_clone`:

```python
def _clone(repo_url: str, target_dir: str, commit_sha: str) -> None:
    repo = git.Repo.clone_from(repo_url, target_dir, no_single_branch=True)
```

Hoy clona el repo directamente sin credenciales. Para repos públicos
funciona; para **repos privados de GitLab (el 90% del caso real)** el
clone falla con 403/401 y el scan muere en el primer paso. Es un
bloqueador funcional — sin este fix no se puede demostrar Mendra
sobre nada que no sea un fork público.

### Decisión

Inyectar el `User.gitlab_access_token` del usuario que registró el repo
en el URL del clone, usando el formato de GitLab:

```
https://oauth2:<access_token>@gitlab.example.com/org/repo.git
```

El token se extrae por el join `user_repositories` → `users`, ordenado
por `last_login_at` descendiente (usamos la credencial del usuario más
activo). Si no hay user linkeado (edge case: repo creado out-of-band),
se intenta clone sin credenciales → funciona solo para repos públicos.

### Alternativas consideradas

1. **Pasar el token por kwargs del task Celery**: expone el token en el
   payload de Redis — otra superficie para proteger. Rechazada.
2. **Service account global en env var**: perdemos trazabilidad "quién
   escaneó qué". Rechazada.
3. **Clone shallow con SSH keys**: requiere setup fuera de la UI de
   Mendra; rompe la promesa "login con GitLab y listo". Rechazada.
4. **Lookup del token en el worker al momento del clone** (elegida):
   el token nunca se persiste en Redis/Celery, solo vive en RAM del
   worker durante la operación de clone.

### Seguridad

**Logging del URL**: `git.Repo.clone_from` no loguea el URL, pero
nosotros sí (`log.info("git.clone", url=...)`). Nunca logueamos el URL
autenticado — llamamos `strip_credentials(url)` antes de loguear. El
helper devuelve `https://gitlab.example.com/org/repo.git` incluso si
le pasás el URL con el token embebido.

**Deuda — token en texto plano en DB**: este fix **lee** el token
desde `User.gitlab_access_token`, que hoy está sin cifrar. El ítem 12
(encriptación at-rest) va justo después y refactoriza el acceso para
descifrar — este cambio queda compatible con esa refactor sin tocar
los call-sites.

### Costo asumido

- `app/vcs/clone_url.py` nuevo (~40 líneas): `with_oauth_token(url,
  token)` + `strip_credentials(url)` para logs seguros.
- `_clone` en `tasks.py` toma un `repository_id` opcional; cuando viene,
  busca el token del user vía `_lookup_clone_token` y arma el URL
  autenticado. Si no hay token (repo público / sin user), cae al
  comportamiento anterior.
- `publish_single_patch_task` también usa el helper (el clone de
  publicación hace la misma operación).
- 9 tests nuevos en `test_clone_url.py`.
- Sin migración.

### Impacto en métricas

Ninguno sobre KPIs. Habilita el caso de uso principal (repos privados).

### Cómo lo verifiqué

- `tests/test_clone_url.py` (9 tests): inyección en HTTPS/HTTP,
  passthrough de SSH, token vacío, overwrite de credenciales
  existentes, puerto preservado, strip para logs.
- Suite backend: **215 passed, 14 skipped** (vs 206/14 antes).

---

## Phase 1b — ítem 12: cifrar OAuth tokens at rest

### Problema detectado

`User.gitlab_access_token` estaba como `String(500)` plaintext en
Postgres. En el momento del commit del ítem 15 (clone con credentials)
el token ya se lee de la DB para cada clone — un dump de la DB bastaba
para que un atacante impersone a los usuarios en GitLab (full read/
write a sus proyectos privados). Es un hallazgo P0 en cualquier
auditoría de seguridad y el jurado lo iba a ver inmediatamente.

### Alternativas consideradas

1. **Vault externo (HashiCorp Vault, AWS KMS)**: lo correcto para
   producción empresarial, overkill para una tesis self-hosted.
2. **pgcrypto (`pgp_sym_encrypt`)**: encrypt a nivel DB. Requiere
   configurar la extensión y pasar la llave en cada query — más
   superficie de leak (la llave aparece en logs de Postgres).
3. **TypeDecorator con cifrado simétrico en app** (elegida): la llave
   solo vive en el proceso Python, nunca entra al protocolo de red
   contra Postgres, y la DB solo ve ciphertext. Cumple el requisito
   mínimo del threat model (DB dump sin app → inservible).

### Decisión

- Nuevo módulo `app/core/crypto.py` con `encrypt` / `decrypt` basados
  en Fernet (AES-128-CBC + HMAC-SHA256 + timestamp + versioning). La
  llave está en `settings.token_encryption_key` (env
  `TOKEN_ENCRYPTION_KEY`). Si falta, deriva una llave desde
  `settings.secret_key` para que tests y dev local sigan funcionando
  — **documentado como no-apto-para-producción**.
- `EncryptedString(TypeDecorator)` en `app/models/user.py`:
  `process_bind_param` encripta, `process_result_value` desencripta.
  Transparente para los call-sites de FastAPI y Celery
  (`user.gitlab_access_token` sigue siendo un `str` plano a nivel
  Python).
- Función `looks_encrypted` (chequea prefix `gAAAAA` del envelope de
  Fernet) para distinguir plaintext legacy de ciphertext en el período
  de migración.
- `process_bind_param` **idempotente**: si recibe un valor ya cifrado
  (ej: ORM flush re-escribe el valor que acaba de decrypt), no
  double-wrap.

### Migración

`alembic a41372d67204_encrypt_gitlab_access_tokens_at_rest`:

1. Amplía la columna de `VARCHAR(500)` → `VARCHAR(1024)` (Fernet
   agrega ~140 bytes de envelope).
2. Backfill in-place: para cada fila cuyo token no empiece con
   `gAAAAA`, encrypt y update.
3. Downgrade: decrypt in-place y vuelve a `VARCHAR(500)`. Simétrico.

### Costo asumido

- Nueva dependencia: `cryptography==43.0.3`. Es la librería
  canónica Python para cripto moderno; ya suele venir instalada
  transitivamente (Semgrep la trae en Linux). Agregada explícita.
- 10 tests nuevos (`test_crypto.py`): roundtrip, formato, tampering,
  randomized ciphertext, TypeDecorator bind/result, legacy
  passthrough, idempotencia, None.
- Env var nueva `TOKEN_ENCRYPTION_KEY` que **debe** setearse en
  producción. Fallback dev deriva de `secret_key`.

### Deuda / límites conocidos

- **Rotación de llave**: hoy no hay flujo de rotación. Si la llave
  queda comprometida, el fix es: `ALTER TABLE users RENAME COLUMN
  gitlab_access_token TO gitlab_access_token_old; <re-login flow>`
  para forzar que todos los users renueven. Caso raro.
- **Logs**: ya hicimos (ítem 15) que el URL autenticado nunca llegue
  a logs. Pero el token en memoria del worker durante el clone es
  inevitable; la mitigación es el proceso-boundary (worker aislado).
- **Fallback dev insecure**: documentado en el docstring de
  `_derive_dev_key`. Antes de producción hay que setear el env var.

### Impacto en métricas

Ninguno sobre KPIs funcionales. Cierra el único hallazgo de
seguridad P0 que quedaba. Para Chapter V esto es la razón por la que
el invariante "self-hosted & local" tiene algún valor real — sin esto,
"self-hosted" solo significaba que el leak era más local.

### Cómo lo verifiqué

- `tests/test_crypto.py` (10 tests): todos los paths de la primitiva
  + del TypeDecorator.
- Migración `alembic upgrade head` sin errores sobre la DB de dev
  (DB tenía 0 filas → nothing to backfill, pero el ALTER corrió).
- Suite backend: **225 passed, 14 skipped** (vs 215/14 antes).

---

## Phase 1b — ítem 18: performance del regression gate

### Problema detectado

`check_regression` corría dos cosas caras **por cada parche**:

1. **`shutil.copytree(repo_root, scratch_dir)`** copia byte a byte el
   árbol completo del repo. Para un repo de 500 MB (típico monorepo),
   eso son 500 MB de disco por parche. 20 findings → 10 GB de I/O.
2. **Semgrep / Gitleaks / Trivy** escanean el **repo completo** y
   luego filtramos en Python por `check_id == rule_id`. En un repo
   grande esto puede ser 30 segundos por invocación. 20 findings →
   10 minutos de GATE-02 solo por re-scans redundantes.

El worker termina haciendo trabajo cuadrático donde debería ser lineal.
Chapter VI va a reportar tiempo de pipeline — sin este fix los
números subestiman la escala de ganancia disponible.

### Alternativas consideradas

1. **Cachear resultados por `commit_sha` + diff del patch**: complejo
   (invalida al menor cambio), ganancia parcial.
2. **Correr GATE-02 solo cuando el parche realmente está listo**
   (lazy): no cambia el trabajo total, solo mueve el reloj.
3. **Scopear al archivo** + **hardlinks** (elegida): cambios locales
   en 2 funciones, ganancia O(repo) → O(file+constant).

### Decisión

Dos optimizaciones independientes, ambas quirúrgicas:

**A — Scope del rule re-run al archivo del finding.**
- `semgrep.run_semgrep(repo_path, include_path=...)`: nuevo kwarg
  pasa `--include=<file_path>` a la CLI. Semgrep carga la rule pack
  completa una vez (overhead constante) pero solo ejecuta reglas
  contra ese archivo.
- `_gitleaks_cleared`: crea un `tempdir` con solo el archivo
  parchado adentro y escanea esa estructura mínima. Gitleaks exige
  directorio como `--source`, pero un dir con un solo archivo es
  ~1000x más rápido que el full tree.
- Trivy no se tocó (ya era rápido relativamente — su overhead
  dominante es cargar la DB de CVEs, independiente del repo size).

**B — Materializado del árbol parchado con hardlinks.**
- Nueva función `_materialize_patched_tree(src, dst, patched_rel,
  patched_source)`. En POSIX usa `shutil.copytree(..., copy_function=
  os.link)`: cada archivo es un hardlink al inode del original
  (metadata O(file-count), bytes O(1)). El archivo parchado se
  **borra primero** (`unlink`) y se recrea como archivo fresco antes
  de escribir el patched_source, para no mutar el inode compartido.
- En Windows cae a `copytree` normal (más lento pero correcto).
- Cross-filesystem (link falla con `EXDEV`): catch y fallback a copy.

### Costo asumido

- Cambios locales en `app/engines/semgrep.py` (nuevo kwarg) y en
  `app/remediation/regression.py` (nueva función + tres `_cleared`
  modificados).
- Tests nuevos (2):
  - `test_semgrep_cleared_passes_include_path_to_scope_the_scan`:
    monkeypatch de `run_semgrep` + confirma que `include_path` llega
    con el valor correcto.
  - `test_materialize_patched_tree_isolates_the_patched_file`:
    después de materializar, escribir el patched_source **no**
    muta el original (regression contra el bug clásico de mutate
    through hardlink).

### Deuda documentada

- **Trivy sigue escaneando el repo completo** en GATE-02. Trivy la
  CLI tiene `--skip-dirs` para excluir árboles, pero scopear al
  manifest específico es engorroso. Si Chapter VI muestra que
  Trivy domina el tiempo, agregamos opt B en una iteración.
- **Hardlinks no funcionan cross-filesystem**: si el tmpdir default
  del OS (`/tmp`) está en un filesystem distinto al repo, cae a
  copy. En Docker suele estar en el mismo fs → funciona. En CI
  depende del runner.
- **Semgrep `--include` filtra pero carga la rule pack igual**: la
  ganancia es ~linear al tamaño del repo, no total. En repos
  pequeños el speedup es modesto; en monorepos es dramático.

### Impacto en métricas

- `median_detection_to_pr` baja (tiempo total del pipeline cae).
  Para Chapter VI reportamos el before/after con el harness de
  evaluación (`scripts/evaluation/`). Se espera 3-10x speedup en
  repos típicos.
- `rule_cleared_proxy_rate` no se mueve (es el mismo gate,
  simplemente más rápido).

### Cómo lo verifiqué

- Tests unitarios de las dos optimizaciones.
- Suite backend completa: **227 passed, 14 skipped** (vs 225/14 antes).

---

## Phase 1b — ítem eval (bugs A–F): preparar el harness para Inc 6

### Contexto

Auditoría del harness de evaluación antes de re-correr el sweep para
Chapter VI. Identificados seis bugs que sesgan directamente las
variables medidas o rompen la reproducibilidad. Corregidos en un
único commit porque están acoplados.

### Bug A — doble splice en el harness (CRÍTICO)

`scripts/evaluation/harness.py` escribía el patch al disco **antes**
de llamar a `check_regression`:

```python
file_path.write_text(patched_source, ...)   # disco ahora parchado
regression = check_regression(finding, patch.fixed_code, work_dir, ...)
```

`check_regression` lee el archivo "original" desde disco y aplica el
patch **otra vez** internamente. Como el disco ya tenía el contenido
parchado, `apply_patch` sobre un archivo ya-parchado produce un
splice corrupto: para fixes que cambian cantidad de líneas (agregar
`import os`, dividir funciones), parte del `fixed_code` se duplica.

Impacto medido: `rule_cleared` sistemáticamente **subreportado** para
cualquier config donde el modelo agrega imports o reestructura.
Especialmente visible en el case CWE-798 (hardcoded secret) y
CWE-89 (SQL injection con `html.escape` o `parameterize`).

Fix: mover el `write_text` DESPUÉS de `check_regression`. VAL-01 y
GATE-02 ya usan scratch copies internas; pytest sí necesita el disco
parchado, así que se escribe justo antes del step 5.

### Bug B — `None` colapsado como `False` en el aggregator

`sweep.py:_write_summary`:

```python
t["compile"] += int(bool(r.get("syntactic_valid")))
```

`syntactic_valid` es `bool | None` desde ítem 4 (validator devuelve
`None` cuando el toolchain falta). `bool(None) == False` → la fila
no-verificada se cuenta como falla. El `summary.md` reportaba
porcentajes **sesgados hacia abajo** proporcional a la fracción de
no-verificados.

Fix: aggregator de **tres valores** idéntico al de `metrics.py`
(ítem 5). Para cada gate (`syntactic_valid`, `rule_cleared`,
`scope_ok`, `tests_pass`) se mantienen `pass_count` y `runs_count`;
`None` no incrementa ninguno de los dos. La tabla reporta
`pass / runs`, nunca `pass / N`.

Añadido también `scope_ok` a la tabla (antes se mostraba combinado
con `rule_cleared`), para que el analista pueda ver qué gate
rechaza más.

### Bug C — el harness no aplica redacción de secretos

`harness.py:230` llamaba a `propose_patch(finding, unit.text, ...)`
sin pasar por `redact_secrets_for_llm` (ítem 10a). Para el case
CWE-798 el LLM ve en el harness el secreto literal (`"abril123"`)
pero el marker `<REDACTED:...>` en producción → dos poblaciones
distintas, el número reportado no refleja producción.

Fix: `prompt_unit = redact_secrets_for_llm(unit.text, unit.start_line,
finding)` antes de `propose_patch`. Paridad bit-exact con el worker.

### Bug D — Ollama sin seed canónico

`llm.py:_call_ollama` tenía `temperature=0` + `top_p=0.1` pero sin
`seed`. CUDA ops no son bit-exact entre runs → dos corridas del
mismo config pueden producir distintos tokens cuando hay empates en
los logits. Para Chapter VI necesitamos reproducibilidad numérica.

Fix: nuevo setting `settings.llm_seed: int = 42` (seed canónico de
producción) + agregado a las options por default. Expuesto como
override en el sweep (`"seed": 17/99`) para medir la varianza por
muestreo, que es información que la tesis debería reportar.

### Bug E — `prompt_tokens` no persistido en `CaseResult`

El ítem 9 agregó `Patch.prompt_tokens` para que Chapter VI pueda
responder *"¿los parches malos están cerca del límite de contexto?"*.
El harness lo ignoraba, así que el CSV de Inc 6 no tenía ese dato.

Fix: nuevo campo `CaseResult.prompt_tokens: int | None`, propagado
desde `patch.prompt_tokens` después de `propose_patch`.

### Bug F — ruleset de Semgrep no documentado en `summary.md`

`harness.py:39` fuerza `SEMGREP_RULES=auto` al import (los cases
cubren CWE-22 y CWE-918 que `p/owasp-top-ten` no detecta). Es
intencional pero el `summary.md` no lo decía — un lector de Chapter
VI compararía estos números con producción (`p/owasp-top-ten`) sin
saber que son rulesets distintos.

Fix: el summary ahora incluye el ruleset usado en el header, con
nota explícita de que producción usa `p/owasp-top-ten`.

### Costo asumido

- `harness.py`: reorden del step 5 (post-regression), import de
  `redact_secrets_for_llm`, nuevo kwarg `seed` en el options_override,
  nuevo field `prompt_tokens` en `CaseResult`.
- `sweep.py`: reescritura de `_write_summary` para three-valued
  accounting, agregado `seed_17` / `seed_99` al FULL_PRESET, fix de
  `_print_oneline` para distinguir None.
- `config.py`: nuevo setting `llm_seed`.
- `llm.py`: default `seed` en las options.
- 4 tests nuevos en `test_eval_sweep_summary.py` que guardan contra
  regresión de los bugs B y F.

### Deuda

- **Los sweeps anteriores quedan invalidados** como baseline.
  `outputs/sweep_20261022_205336/` (del 22-oct, pre-fix) tiene
  números con los sesgos A y B. Chapter VI debe reportar solo
  números post-fix.
- `inspect_results.py` (si existe lectura analítica) debería
  actualizarse si asume `syntactic_valid` como bool estricto. Chequeo
  pendiente.

### Impacto esperado en los números de Inc 6

- **`rule_cleared`** sube respecto al sweep previo. El bug A lo
  tenía artificialmente abajo; cuánto depende del porcentaje de
  parches que agregan líneas (los que agregan `import os` eran los
  más afectados).
- **`syntactic_valid`** sube levemente para cualquier config donde
  el validator devolvía `None` (nuestro set actual son 5 Python
  cases, así que ~ningún impacto; relevante si Chapter VI incluye
  cases en TS).
- **CWE-798 (hardcoded secret)**: cambia la población medida — ahora
  el modelo ve `<REDACTED:...>` como en producción, no el valor
  real. La tasa de fix para ese CWE puede subir (el modelo entiende
  mejor "aquí hay un secreto, reemplazá por env var" que
  "aquí hay un literal, hacé algo") o bajar (si dependía de ver el
  valor real). Es información cualitativa relevante para el jurado.
- **Reproducibilidad**: con seed fijo, correr el mismo config dos
  veces produce resultados bit-exact. Antes podía variar
  silenciosamente.

### Cómo lo verifiqué

- `tests/test_eval_sweep_summary.py` (4 tests nuevos): `None` no entra
  al denominador, el porcentaje con fallos reales se calcula bien,
  "todos None" renderiza `—` en lugar de `0%`, header documenta
  ruleset usado.
- Smoke-test de import: harness + sweep cargan, `CaseResult` tiene
  el nuevo campo, los presets siguen bien formados.
- Suite backend: **231 passed, 14 skipped** (vs 227/14 antes).

---

## Phase 1b — ítem Tier-1: `few_shot_count` + `model_override` per-repo

### Contexto

Clasificación de configuración en tres tiers, propuesta durante el
review previo a Inc 6:

- **Tier 1 (per-repo UI)**: variables que son decisión del dueño del
  repo. Hoy la `Configuration` tiene `severity_threshold`,
  `confidence_threshold` (ítem 8), `output_language` (ítem 11),
  `exclusion_paths`, `excluded_rules`.
- **Tier 2 (env vars)**: variables del instance / hardware
  (`LLM_NUM_CTX`, `LLM_MODEL`, `LLM_SEED`, `SEMGREP_RULES`,
  `TOKEN_ENCRYPTION_KEY`).
- **Tier 3 (fijo)**: invariantes del método (temperature=0,
  `format="json"`, `max_lines=400`, GATE-02).

El sweep del Inc 6 mide dos variables Tier-1 que no estaban
expuestas: `few_shot_count` y `model_override`. Exponerlas antes de
correr el sweep significa que el ablation **también valida** la
elección del default, y la UI nace con el default empíricamente
justificado.

### Decisión

Agregar dos columnas al modelo `Configuration`:

- `few_shot_count: Mapped[int] = mapped_column(Integer, default=1)` —
  número de ejemplos del `few_shot_block` prepended al prompt. Rango
  efectivo 0..3 (clamp automático en `few_shot_block`). Default 1
  queda como placeholder hasta que el sweep valide el ganador.
- `model_override: Mapped[str | None] = mapped_column(String(100),
  nullable=True)` — modelo específico para este repo; NULL cae al
  `settings.llm_model` global.

El third candidato `require_tests_pass` queda fuera: no es variable
medida en Chapter VI (es política post-decisión), y agregarla sin
estudio ablativo no aporta a la tesis.

### Compartir few-shot entre worker y harness

El `_few_shot_block` vivía solo en `harness.py` (3 ejemplos
hardcoded). El worker nunca pasaba `few_shot_examples` → siempre era
`"(no worked examples available)"` en producción. **El sweep medía
una población distinta a la que corría en producción.**

Movido a `app/remediation/few_shot.py` compartido. Ahora:

- Harness: `from app.remediation.few_shot import few_shot_block as
  _few_shot_block`.
- Worker: `few_shot_block(config.few_shot_count)`.

Chapter VI y producción miden el mismo prompt bit-exact.

### Costo asumido

- Migración `772138c526f2_configuration_few_shot_count_and_model_
  override`: 2 columnas nuevas, nullable y default (safe).
- Nuevo módulo `app/remediation/few_shot.py` (~55 líneas): examples
  + `few_shot_block(n)` + `MAX_FEW_SHOT`.
- `tasks.py` `_remediate_findings`: pre-carga `few_shot_count` y
  `model_override`, pasa a `propose_patch`.
- 4 tests en `test_few_shot.py`: zero/one/three/clamp.
- 3 tests nuevos en `test_remediation_integration.py`:
  few_shot_count=3 llega al LLM; model_override="qwen2.5-coder:14b"
  llega al LLM; model_override=None cae al default global.

### Impacto esperado

- **Chapter VI**: la variable `few_shot` del sweep **ahora refleja la
  realidad del worker**. Antes el sweep variaba un knob que el
  worker ignoraba → el ablation era contrafactual. Ahora es real.
- **UI**: el `ConfigPage.tsx` sigue siendo mockup; cuando se wiree a
  la API, los dos campos ya existen en el backend. Scope para la
  tesis: dejar documentada la arquitectura; implementar la UI es
  nice-to-have post-defensa.
- **Default `few_shot_count=1`**: provisional. El sweep de Inc 6 va
  a devolver el ganador empírico (plausiblemente 1 o 3) y lo
  cambiamos como última corrección antes de la defensa.

### Cómo lo verifiqué

- 7 tests nuevos (4 unit + 3 integration), todos verdes.
- Smoke test: `harness` sigue importando `_few_shot_block` sin
  cambios en los call-sites.
- Suite backend: **238 passed, 14 skipped** (vs 231/14 antes).

---

## Inc 6 — auditoría del 0/34 en detección SAST sobre el corpus real

### Contexto

Primera corrida completa de `backend/eval/run_eval.py` sobre la muestra
SAST (34 casos de Vul4Py que reproducen; ver
`docs/chapter6_corpus_evaluation.md`), con la configuración de producción:
Semgrep `p/owasp-top-ten`, criterio de TP = hallazgo con el CWE del caso que
se superpone a la unidad objetivo. Resultado: **TPR 0/34**, así que el LLM no
se ejecutó en ningún caso SAST. La vía SCA, en cambio, dio TPR 14/14. Un cero
exacto en 34 casos es sospechoso: antes de decidir nada se auditó el harness.

### Qué se verificó (Paso 1: ¿bug del harness?)

Script de solo lectura (`detection_audit.py`, salida en
`backend/eval/out/detection_audit.json`), ejecutado en el mismo contenedor y
con los mismos flags que `app/engines/semgrep.py`.

1. **Commit correcto.** En los 34 casos, `HEAD` del checkout `vulnerable` =
   `vulnerable_commit` del corpus = `fixed_commit^1` (primer padre del arreglo);
   `HEAD` de `fixed` = `fixed_commit`; y el archivo objetivo cambia entre ambos.
   Ejemplo: CVE-2018-7753 → vulnerable `e7f83b82b023`, padre del arreglo
   `e7f83b82b023`, fixed `c5df5789ec34`. No se está escaneando el arreglo.
2. **Las reglas cargan.** Control positivo (archivo con `subprocess(...,
   shell=True)` y `hashlib.md5`) → 2 hallazgos. Sobre el repo vulnerable
   completo de cada caso: **414 hallazgos en total, 33 de 34 repos con al
   menos uno**, 0 errores de parseo en los archivos objetivo, y el archivo
   objetivo figura en `paths.scanned` en los 34 casos.
3. **Rutas.** El harness compara `finding.path.endswith(target_unit.file_path)`
   (Semgrep devuelve la ruta absoluta del contenedor; la del corpus es relativa
   al repo). Ej.: `/app/eval/workspaces/CVE-2024-42353/vulnerable/src/webob/response.py`
   termina en `src/webob/response.py` → coincide; en una corrida aparte se
   confirmó que ese hallazgo llega a `_semgrep_hits` y se descarta solo por
   CWE.
4. **Criterio de superposición.** Se descarta si
   `f.end_line < unit.start_line or f.start_line > unit.end_line`. Solo 3 casos
   tienen algún hallazgo en un archivo que el arreglo modificó, y ninguno toca
   la unidad ni un hunk del arreglo:

   | Caso | CWE caso | Unidad / hunks del arreglo | Hallazgo |
   |---|---|---|---|
   | CVE-2024-42353 | CWE-601 | `response.py:1283-1288`, hunk 1286 | md5 (CWE-327), línea 1274 |
   | CVE-2025-58438 | CWE-22 | `files.py:141-410`, hunks 31, 33, 466 | md5 (CWE-327), línea 106 |
   | CVE-2024-22190 | CWE-426 | hunk 329 de `git/index/fun.py` | permisos de archivo (CWE-276), línea 234 |

5. **Verificación manual** (`semgrep --config p/owasp-top-ten --json` sobre el
   archivo vulnerable en el commit padre): cookiecutter `vcs.py` → 0 resultados;
   pyjwt `algorithms.py` → 0; webob `response.py` → 1 (md5, línea 1274, CWE-327).
   Coincide con el harness.

**Conclusión: no hay bug. El 0/34 es real.**

### Caracterización (Paso 2: ¿por qué no detecta?)

- `p/owasp-top-ten` (descargado del registry): 560 reglas, **147 de Python**,
  de las cuales solo **38 son genéricas** (`python.lang.*`); las otras 109 son
  de frameworks de aplicación (Django 26, AWS Lambda 17, Flask 16, Pyramid 16,
  pycryptodome 12, cryptography 11, …). Copia en
  `backend/eval/out/p-owasp-top-ten.yaml`.
- **18 de 34 casos tienen un CWE para el que no existe ninguna regla Python**
  en el ruleset (CWE-20, 88, 444, 913, 426, 312, 346, 184, 345, 402). Los
  otros 16 tienen reglas de su CWE, pero son reglas de *uso inseguro de APIs*
  (`shell=True`, `pickle.loads` sobre datos externos, `md5`) y los casos son
  defectos de lógica dentro de librerías: p. ej. cookiecutter (CWE-78) ya usa
  `subprocess` con lista de argumentos y la vulnerabilidad es inyección de
  opciones (`--` faltante); pyjwt (CWE-327) es confusión de algoritmo
  HMAC/clave pública, no un algoritmo débil.
- Alcance del arreglo humano: 10 intra-función, 6 inter-función, 18 entre
  archivos.
- Todos los casos son código de **librerías** (bleach, werkzeug, requests,
  urllib3, picklescan, authlib, …), mientras que las reglas de framework
  buscan patrones en el código de una *aplicación* que usa el framework.

Tabla por caso en `backend/eval/out/sast_case_characterization.json`.

### Decisión

Ninguna todavía: no se cambió código. Se presentaron a la autora los
hallazgos y la propuesta para el Paso 3 (condición de detección perfecta para
medir solo la remediación, más rulesets amplios fijados de antemano). La
autora decide.

### Cómo lo verifiqué

- `detection_audit.py`: 34/34 commits correctos, 34/34 archivos objetivo
  escaneados, control positivo con 2 hallazgos, 414 hallazgos en los repos.
- Tres corridas manuales de Semgrep coinciden con el harness.

---

## Inc 6 — condición de oráculo, criterios del corpus y selección de ruleset

Entrada escrita **antes** de ver los resultados de las tareas A y B (las dos
se lanzaron en paralelo inmediatamente antes).

### Por qué se agrega la condición de oráculo

La auditoría anterior confirmó que el 0/34 en detección SAST con
`p/owasp-top-ten` es real. Con la configuración de producción el LLM no llegó
a ejecutarse en ningún caso SAST, así que la remediación —la contribución
central de la tesis— quedaba sin medir sobre el corpus real.

La condición de **detección perfecta (oráculo)** separa las dos etapas: el
harness le entrega a Mendra el hallazgo en la unidad vulnerable conocida y
mide solo la remediación. Es una condición **aparte**, rotulada así en todas
las salidas; no reemplaza ni mejora el resultado de detección, que sigue
siendo el de producción.

Diseño (`run_eval.py --oracle-detection`):

- **Hallazgo sintético** con solo lo que daría un escáner: archivo y rango de
  la unidad objetivo, el CWE del caso con su nombre oficial de MITRE
  (`corpus/cwe_names.json`, del CSV de la vista 1000) y un mensaje neutro
  ("CWE-X (nombre) reported in this code unit."). No se pasa el texto del
  aviso. Severidad HIGH para que RF-GATE-01 lo deje pasar (el filtro previo
  no es lo que se mide acá).
- **Sin cambios** en modelo (`qwen2.5-coder:7b` Q4_K_M), prompts, few-shot ni
  umbrales de RF-VAL-02.
- **GATE-02**: el control de alcance del diff corre igual que en producción;
  la re-ejecución de la regla **no se evalúa** porque no hay regla de origen.
  `rule_cleared = null`, nunca un `true` vacío; tampoco se usa el test de
  explotación como sustituto (ya es el oráculo de adecuación). En
  `decide()`, `null` no bloquea.
- **Funcionalmente adecuado** (más estricto que la definición original de la
  tesis): el archivo parchado parsea, los tests de explotación pasan después
  del parche, la base sigue verde, y el exploit fallaba antes del parche. Los
  tests excluidos por fallar también en `fixed` se listan por caso en
  `out/noise_by_case.csv`.
- Salidas: `out/raw_sast_oracle.jsonl`, `out/by_case_oracle.csv`, sección
  propia en `summary.json` con la nota de GATE-02.

### Cambio en los criterios del corpus

- **Sin filtro por cobertura de CWE.** 18 de los 34 casos tienen un CWE para
  el que `p/owasp-top-ten` no tiene ninguna regla Python. Sacarlos inflaría
  la tasa de detección y escondería exactamente el límite que se quiere
  medir; además la remediación con oráculo no depende de que exista una
  regla.
- **Se mantienen los casos entre archivos** (18 de 34). Mendra, por diseño
  (invariante 3 y GATE-02), reescribe una sola unidad; en estos casos se
  espera abstención, descarte por alcance o un parche que no alcance a
  cerrar la vulnerabilidad. Eso es un resultado, no un error, y se reporta
  desglosado por `fix_scope` (intra-función / inter-función / entre
  archivos), un campo nuevo del corpus calculado del diff del arreglo humano
  (más de un archivo de código tocado → entre archivos; una unidad →
  intra-función; si no → inter-función).
- Se descartó el pedido previo de reglas propias, remediación multiarchivo y
  conjunto de test separado: queda como trabajo futuro.

### Criterio de selección de ruleset (declarado antes de correr)

Tarea A mide la detección sobre los mismos 34 casos con cuatro rulesets,
fijados en `eval/detection.py` antes de ver resultados: `p/owasp-top-ten`
(producción), `p/python`, `p/security-audit`, `p/default`. Para cada uno:
TPR (versión vulnerable), TNR (versión corregida) con el mismo criterio de
CWE + superposición de líneas, y hallazgos totales por repo (costo de ruido).

**Regla:** la configuración de producción sigue siendo `p/owasp-top-ten`
salvo que otro ruleset tenga **mayor TPR** con un **TNR no menor** que el de
`p/owasp-top-ten`. Empates → el de menos hallazgos totales. Se reportan los
cuatro rulesets gane quien gane.

Detalles de ejecución: cada caso se escanea sobre una exportación limpia de
los commits (`git archive`) y no sobre los workspaces, porque la tarea B
parcha esos checkouts en el lugar mientras corre los tests.

**Licencias:** las reglas se descargan del registry de Semgrep solo para esta
medición; no se copian al repositorio. Antes de redistribuirlas (por ejemplo,
vendorizarlas en la imagen) hay que revisar su licencia: las reglas del
registry no son todas de licencia libre.

---

## Inc 6 — evaluación de remediación desde vulnerabilidades confirmadas (`eval-v1`)

### Cambio de qué se mide

Chapter VI evalúa a Mendra **solo en remediación**, partiendo de
vulnerabilidades confirmadas. La detección (TPR/TNR) deja de ser variable: mide
a Semgrep y Trivy, no a Mendra. Los resultados de detección en producción
(SAST 0/34 con `p/owasp-top-ten`, SCA 14/14 con Trivy) quedan como párrafo de
contexto que justifica el diseño. Esta decisión reemplaza la condición
"producción vs oráculo" de la entrada anterior: ahora SAST es siempre oráculo
y SCA usa el hallazgo real de Trivy.

### Destinos de RF-VAL-02: `publish` / `publish_draft` / `discard`

`auto_publish` / `human_review` se reemplazan por:

- `publish`: MR normal. Gates en orden y confianza ≥ 0,85.
- `publish_draft`: MR Draft (título con `Draft: `), label
  `mendra::baja-confianza` y aviso en español al principio de la descripción
  con el valor de confianza y la señal débil: confianza entre 0,5 y 0,85, o el
  test asociado falla. Antes, `human_review` dejaba el parche en `needs_review`
  sin MR; ahora el Draft es el lugar de la revisión humana. `needs_review`
  queda solo como respaldo si falla la apertura del MR.
- `discard`: sin MR. El motivo se registra en el `EventLog`, se lista en una
  sección "Descartados" del comentario de resumen del MR original y se muestra
  en el panel (`discard_reason` en el detalle del parche).

**Cambio de orden deliberado:** el umbral mínimo (0,5) ahora se aplica antes
que el test asociado. Antes, un test fallido con confianza 0,3 iba a revisión;
ahora se descarta. El mínimo es un piso para cualquier MR, Draft incluido. En
SCA los drafts se agrupan en un MR aparte por manifiesto, para que un bump
débil no convierta en Draft a uno confiable.

### Fallas del pipeline separadas de la abstención

`Patch` gana el campo `failure` (`timeout`, `error`, `context_overflow`,
`malformed`). Producción sigue tratándolas como `can_fix=false` (invariante:
una falla nunca se publica), pero la evaluación ya no las cuenta como
abstención. Abstención = el modelo respondió JSON válido con `can_fix: false`.

### Decisiones de método

- **Modelo canónico: `qwen2.5-coder:7b` (Q4_K_M)**, decisión de la autora. Es
  el modelo de todas las corridas previas. Se corrigieron el default de
  `config.py` (decía Q8, que nunca estuvo descargado), el `.env` local (decía
  3B) y la tabla de stack de CLAUDE.md.
- **Señal VAL-01 para `decide()` = suite base después del parche**, en ambos
  tracks (decisión de la autora). El test de explotación llega con el commit
  del arreglo, así que pasárselo a la matriz filtraba el oráculo de adecuación
  a la decisión y volvía circular la tabla destino × adecuación. **Ojo:** en
  producción el worker llama a `validate_patch` sin `run_tests`, así que hoy
  `tests_pass` es siempre `None`; la matriz evaluada es algo más estricta que
  la de producción. Queda dicho en `summary.md`.
- **GATE-02 en SAST:** "regla limpiada" = `null` (no hay regla de origen). El
  test de explotación nunca se usa como sustituto. El control de alcance del
  diff corre igual que en producción.
- **Adecuación funcional:** SAST = exploit rojo antes, verde después, y suite
  base verde después. SCA = Trivy ya no reporta el ID y suite base verde. Se
  calcula **sobre todos los casos** (una abstención cuenta como no adecuada);
  queda `null` solo si la verdad de base no se cumplía antes del parche.
- **Minimalidad:** líneas +/− y archivos del parche de Mendra contra el
  arreglo de los mantenedores (`git diff --numstat vulnerable..fixed`, solo
  fuentes Python que no son tests). En SCA la referencia es el pin a
  `fixed_version`, y se marca si el bump cruza versión mayor.
- **Tiempo de remediación:** desde que el hallazgo entra al módulo hasta la
  decisión, con etapas contiguas (contexto, LLM o bump, validación, gates,
  decisión). Incluye la corrida de la suite base, porque es la señal VAL-01.
  Las observaciones de verdad de base (exploit y suite antes; exploit
  después) quedan fuera del reloj.
- IC95 de Wilson; sin intervalos por CWE; subgrupos por alcance con conteos.

### Harness

- `eval/run_eval.py` reescrito: una línea por caso en
  `out/sast_results.jsonl` / `out/sca_results.jsonl`. **Reanudable:** salta los
  casos ya presentes y reintenta los que fallaron por infraestructura (gana la
  última línea por id).
- `out/run_metadata.json`: tag, commit, digest del modelo, versión y fecha de
  la base de Trivy, versión de Semgrep, hardware, y `first_cut` con los IDs de
  este primer corte (34 SAST / 14 SCA). Guarda una **huella de la
  configuración congelada** (modelo y digest, num_ctx, seed, few-shot,
  umbrales, hashes de prompts, RAG, `decision.py` y `few_shot.py`). Para
  extender a 50/30, el runner agrega casos nuevos sin re-correr los
  existentes, y se niega a hacerlo si la huella cambió.
- `eval/metrics.py`: funciones puras con los denominadores fijados en el
  docstring. `eval/report.py` genera `out/summary.md` desde los JSONL; se puede
  regenerar en cualquier momento.
- `_semgrep_hits` pasó a `eval/detection.py`, su único usuario ahora.

### Desglose del corpus SAST por alcance del arreglo humano

10 intra-función, 6 inter-función, 18 entre archivos. Más de la mitad de los
casos tienen un arreglo que Mendra, por diseño (invariante 3 + GATE-02), no
puede reproducir completo: ahí se espera abstención, descarte por alcance o
un parche que no alcanza.

### Cómo lo verifiqué

- `test_decision.py` reescrito (incluye piso mínimo antes del test, umbral
  inclusivo, `rule_cleared=None` no bloquea), `test_publish_draft.py` (título,
  label, aviso, batch SCA, sección de descartes), `test_eval_metrics.py`
  (denominadores, Wilson contra valores calculados a mano, conteo de diff,
  ratio, tabla cruzada), y cableado del runner en `test_eval_corpus.py` (la
  matriz ve la suite base y no el exploit; abstención vs overflow/timeout/mal
  formada; reanudación; huella congelada).
- Suite backend: **342 passed, 3 skipped**. Frontend: `tsc --noEmit` limpio.

### Extensión a 50 SAST / 30 SCA (decisión de la autora, durante la corrida)

Los marcos actuales están agotados: SAST 60 candidatos → 34 reproducen; SCA
24 → 14. Para la extensión:

- **SAST +16**: los 37 casos de Vul4Py con CWE **fuera** del OWASP Top 10
  (§3.2 del doc del corpus), construidos con el mismo método (§3.4–3.6). La
  población deja de ser "solo Top 10" y hay que reportarla así. No se
  rescatan descartados del marco viejo, para no elegir casos a mano.
- **SCA +16**: avisos nuevos de PyPI en proyectos reales, con los mismos
  criterios del §4.
- Los casos nuevos se **agregan** a `corpus/*.jsonl` sin tocar los 34+14 del
  primer corte. Si reproducen más de 16, se sortean con `Random(42)`.
  `run_metadata.json` ya tiene el `first_cut`; los nuevos aparecen en
  `appended_after_first_cut`. La configuración congelada no cambia: los CWE
  nuevos no tienen entrada en el RAG y el prompt recibe el texto estándar
  "(no authoritative context available…)", igual que cualquier CWE no
  cubierto en producción.
- **Costo conocido**: la reproducción de los candidatos corre en paralelo con
  la corrida SAST del primer corte. El tiempo de remediación incluye la suite
  base, así que la contención de CPU puede inflar algunos tiempos de ese
  período. Las variables de calidad (abstención, validez, adecuación,
  destino) no se ven afectadas.
- **Reinstalación de entornos**: 28 de los 34 casos SAST tenían entornos
  virtuales instalados el 26/10 con una versión anterior de `prepare`, y se
  reinstalaron con los pins actuales (en 4 contenedores en paralelo). La
  verdad de base se vuelve a medir en cada caso, así que un cambio de
  entorno no puede pasar inadvertido: se vería como adecuación "no
  verificable".

### Verdad de base caída por contención de CPU → re-medición en máquina quieta

En la primera pasada, 7 casos (SAST CVE-2023-32309, CVE-2024-49768,
CVE-2025-62800; SCA pymysql, configobj, grpcio, pygments) dieron la suite base
**roja antes del parche**, aunque en la reproducción había pasado. En pygments
la causa está verificada: `tests/test_imports.py::test_import_time` exige
importar en menos de 350 ms y tardó más de 1000 ms, porque la máquina corría
al mismo tiempo la SAST, 3 `prepare` y la reproducción de los candidatos
nuevos. Es un test de rendimiento sensible a la carga, no un efecto del
parche.

Decisión: archivar esas líneas en `out/<track>_results_contention.jsonl` (no
se borran) y volver a medir esos casos con la máquina sin otras cargas, con la
misma configuración congelada. Si la suite sigue roja en máquina quieta, es
deriva de entorno y se reporta así (adecuación no verificable). En esos casos
la matriz había mandado el parche a `publish_draft` por "test asociado falla":
eso también era un artefacto de la contención.

**Resultado de la re-medición en máquina quieta (corrige lo anterior):**

- La contención explicaba solo **parte** de los casos. CVE-2024-49768 pasó a
  tener la verdad de base en orden (abstención, adecuación ✗ en vez de "no
  verificable").
- **Persisten en máquina quieta** (deriva de entorno, se reportan como no
  verificables): SAST CVE-2023-32309 y CVE-2025-62800; SCA pymysql, configobj
  y grpcio, además de pygments. Para pygments, la explicación de arriba
  ("contención verificada") fue apresurada: `test_import_time` falla también
  con la máquina quieta. Es un test de tiempo que depende del I/O de los bind
  mounts de Docker Desktop en Windows y en la reproducción había pasado; es
  inestable por entorno, no un efecto demostrado de la carga.
- **Timeouts:** CVE-2024-22190 vuelve a dar timeout en máquina quieta (prompt
  de 14 822 caracteres, GPU al 96% generando): es un resultado real del
  pipeline. CVE-2024-55655 pasó de timeout a abstención en 3 s: el primer
  timeout fue infraestructura (Ollama no respondió; `prompt_tokens=None`).
- **CVE-2024-34078:** Ollama devuelve `500 Internal Server Error` las dos veces,
  en el mismo punto (~20 s). Es un error reproducible del servidor LLM con ese
  prompt; en producción termina como `can_fix=false`, nunca publica. En las
  métricas queda fuera de los denominadores y listado como error.
- Las líneas originales están en `out/*_results_contention.jsonl`.

### Bug de producción encontrado por la evaluación: GATE-02 SCA no se limita al manifiesto

Caso urllib3 2.0.4 → 2.0.6 (CVE-2023-43804, auth0-python): el bump es
correcto, pero termina en `discard` ("originating rule still fires"). La causa
es que `regression._trivy_cleared` busca el `VulnerabilityID` en **todo** el
árbol, y el mismo repo tiene `poetry.lock` con `urllib3==2.0.4`. Trivy emite un
hallazgo por manifiesto, así que en producción cada bump se descarta por culpa
del otro manifiesto y **ninguno se publica nunca**. Arreglo previsto después
de Chapter VI: filtrar por `_target == finding.file_path` (y por `PkgName`). No
se corrige ahora por el congelamiento; el caso se reporta como medido
(adecuación ✗, porque la adecuación SCA usa el mismo re-chequeo). Con un
criterio limitado al manifiesto, el caso sería adecuado. Se reporta así en el
texto y no se reescribe el número.

Otros casos SCA de la fase quieta: zipp tuvo la suite base roja antes y verde
después (test inestable; adecuación no verificable, destino `publish`);
aiohttp (aiohttp-sse) tuvo la suite roja antes y después (deriva de entorno).

### Extensión SCA: resultado y dos hallazgos

30 candidatos nuevos → 25 reproducen → 16 sorteados con `Random(42)`
(detalle en el §14 del doc del corpus; los otros 9 quedan de reserva).

- **Sesgo del criterio de reproducción:** 3 de los 5 candidatos que no
  reprodujeron son bumps que **rompen** el proyecto (requests ≥ 2.32 en
  docker-py, Pillow 10 sin `ImageDraw.textsize`, aiohttp 3.10.11 incompatible
  con el `yarl` fijado). El criterio exige la suite verde después del bump,
  así que el corpus SCA excluye justo los casos en que RF-VAL-01 debería
  frenar un bump. La adecuación SCA está medida sobre bumps que se sabe que
  no rompen; hay que declararlo como limitación.
- **Bug del bumper (producción, no corregido por el congelamiento):**
  `sca_bumper._find_dep_line` toma la primera línea que empieza con el nombre
  del paquete, así que para `setuptools` agarra `setuptools-rust==1.11.1`
  (caso certbot, que quedó fuera en la reproducción). Hay que corregirlo
  después de Chapter VI, exigiendo un límite de nombre PEP 503 (el siguiente
  carácter no puede ser `[A-Za-z0-9._-]`).
