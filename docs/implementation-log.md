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
