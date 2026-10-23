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
