# Revisión de avisos ESLint de seguridad (V5)

Salida original: `evidence/eslint.json`. 96 avisos, 0 errores: 53 en código de producto o scripts, 43 en pruebas y auditorías.

| Clasificación | Avisos |
|---|---|
| CONFIRMED_RISK | 0 |
| FIXED_VERIFIED | 1 |
| FALSE_POSITIVE_WITH_EVIDENCE | 95 |
| NOT_VERIFIED | 0 |

## Por qué creció de 42 (V2) a 86 (V4) y 92 (V5)

- La cifra 42 de V2 se midió sobre una copia que solo contenía `src/`, `scripts/`, `test/` y un helper de auditoría.
- El lint actual cubre todo el repositorio, incluidas las pruebas y scripts de evidencia de V1, V2, V3 y V5: cada auditoría añade avisos.
- El resto es código nuevo (cifrado, DSN, cursores, módulos compartidos y declaración de tipos).

No se desactivó ninguna regla ni se excluyó ningún archivo.

## Aviso por aviso

| Archivo:línea:columna | Regla | Clasificación | Evidencia |
|---|---|---|---|
| audit/tests/helpers.mjs:38:9 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/tests/helpers.mjs:38:29 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v2/evidence/regex-timing.mjs:3:24 | detect-unsafe-regex | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v2/evidence/regex-timing.mjs:4:22 | detect-unsafe-regex | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v2/evidence/regex-timing.mjs:5:22 | detect-unsafe-regex | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v2/evidence/regex-timing.mjs:6:56 | detect-unsafe-regex | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v2/evidence/regex-timing.mjs:7:18 | detect-unsafe-regex | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v2/evidence/regex-timing.mjs:8:18 | detect-unsafe-regex | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v2/evidence/regex-timing.mjs:9:29 | detect-unsafe-regex | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v2/tests/helpers.mjs:15:9 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v2/tests/helpers.mjs:15:33 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v2/tests/resilience.audit.mjs:23:5 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v2/tests/resilience.audit.mjs:23:23 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v2/tests/resilience.audit.mjs:51:5 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v2/tests/resilience.audit.mjs:51:25 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v2/tests/resilience.audit.mjs:106:16 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v2/tests/resilience.audit.mjs:106:54 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v3/evidence/mutate.mjs:57:20 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v3/evidence/mutate.mjs:60:3 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v3/evidence/mutate.mjs:62:3 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v3/tests/access.audit.mjs:148:34 | detect-non-literal-regexp | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v3/tests/access.audit.mjs:220:23 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v3/tests/access.audit.mjs:222:23 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v3/tests/delivery.audit.mjs:43:68 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v3/tests/gaps.audit.mjs:68:9 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v3/tests/gaps.audit.mjs:69:3 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v3/tests/gaps.audit.mjs:75:14 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v3/tests/transport.audit.mjs:35:30 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v5/evidence/mutate.mjs:68:20 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v5/evidence/mutate.mjs:71:3 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v5/evidence/mutate.mjs:73:3 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v5/evidence/regex-timing.mjs:8:16 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v5/evidence/regex-timing.mjs:11:10 | detect-non-literal-regexp | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v5/evidence/upgrade-history.mjs:61:8 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v5/tests/architecture.audit.mjs:6:24 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v5/tests/architecture.audit.mjs:17:19 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v5/tests/architecture.audit.mjs:26:24 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v5/tests/architecture.audit.mjs:43:47 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v5/tests/architecture.audit.mjs:63:24 | detect-non-literal-regexp | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| audit/v5/tests/contract.audit.mjs:43:108 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| scripts/license-audit.js:26:17 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Script de construcción: recorre directorios del repositorio y de dependencias instaladas, sin entrada de red. |
| scripts/license-audit.js:42:40 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Script de construcción: recorre directorios del repositorio y de dependencias instaladas, sin entrada de red. |
| scripts/license-audit.js:46:7 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Script de construcción: recorre directorios del repositorio y de dependencias instaladas, sin entrada de red. |
| scripts/license-audit.js:47:20 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Script de construcción: recorre directorios del repositorio y de dependencias instaladas, sin entrada de red. |
| scripts/license-audit.js:48:34 | detect-unsafe-regex | FALSE_POSITIVE_WITH_EVIDENCE | Escalado lineal medido con entrada hostil (`evidence/regex-timing.jsonl`). |
| scripts/license-audit.js:53:28 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Script de construcción: recorre directorios del repositorio y de dependencias instaladas, sin entrada de red. |
| scripts/license-audit.js:55:29 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Script de construcción: recorre directorios del repositorio y de dependencias instaladas, sin entrada de red. |
| scripts/license-audit.js:65:7 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Script de construcción: recorre directorios del repositorio y de dependencias instaladas, sin entrada de red. |
| scripts/license-audit.js:66:33 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Script de construcción: recorre directorios del repositorio y de dependencias instaladas, sin entrada de red. |
| scripts/syntax-check.js:7:22 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Script de construcción: recorre directorios del repositorio y de dependencias instaladas, sin entrada de red. |
| src/dkim.js:34:9 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Índice numérico del bucle, u objeto `Object.create(null)` con rechazo de duplicados. |
| src/dkim.js:98:5 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Índice numérico del bucle, u objeto `Object.create(null)` con rechazo de duplicados. |
| src/domain-auth.js:99:30 | detect-unsafe-regex | FALSE_POSITIVE_WITH_EVIDENCE | Escalado lineal medido con entrada hostil (`evidence/regex-timing.jsonl`). |
| src/domain-auth.js:124:45 | detect-unsafe-regex | FALSE_POSITIVE_WITH_EVIDENCE | Escalado lineal medido con entrada hostil (`evidence/regex-timing.jsonl`). |
| src/domain-diagnostics.js:10:94 | detect-unsafe-regex | FALSE_POSITIVE_WITH_EVIDENCE | Escalado lineal medido con entrada hostil (`evidence/regex-timing.jsonl`). Además la etiqueta se limita a 63 caracteres antes de evaluar. |
| src/domain-diagnostics.js:29:66 | detect-unsafe-regex | FALSE_POSITIVE_WITH_EVIDENCE | Escalado lineal medido con entrada hostil (`evidence/regex-timing.jsonl`). Además la etiqueta se limita a 63 caracteres antes de evaluar. |
| src/domain-diagnostics.js:65:22 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Índice numérico de `map`. |
| src/domain-verification.js:10:72 | detect-unsafe-regex | FALSE_POSITIVE_WITH_EVIDENCE | Escalado lineal medido con entrada hostil (`evidence/regex-timing.jsonl`). Además la etiqueta se limita a 63 caracteres antes de evaluar. |
| src/dsn.js:12:44 | detect-unsafe-regex | FALSE_POSITIVE_WITH_EVIDENCE | Escalado lineal medido con entrada hostil (`evidence/regex-timing.jsonl`). |
| src/http-api.js:71:36 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Clave numérica (código de estado) sobre tabla constante. |
| src/http-api.js:112:29 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | La ruta sale de la tabla constante `DASHBOARD_FILES`; la URL solo selecciona una clave exacta. |
| src/index.js:23:29 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Rutas de `dataDir`/backup dadas por el operador (CLI o API en proceso); ninguna ruta HTTP las acepta. |
| src/index.js:41:5 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Rutas de `dataDir`/backup dadas por el operador (CLI o API en proceso); ninguna ruta HTTP las acepta. |
| src/index.js:46:17 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Rutas de `dataDir`/backup dadas por el operador (CLI o API en proceso); ninguna ruta HTTP las acepta. |
| src/index.js:46:35 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Rutas de `dataDir`/backup dadas por el operador (CLI o API en proceso); ninguna ruta HTTP las acepta. |
| src/index.js:58:10 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Rutas de `dataDir`/backup dadas por el operador (CLI o API en proceso); ninguna ruta HTTP las acepta. |
| src/index.js:61:55 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Rutas de `dataDir`/backup dadas por el operador (CLI o API en proceso); ninguna ruta HTTP las acepta. |
| src/index.js:67:5 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Rutas de `dataDir`/backup dadas por el operador (CLI o API en proceso); ninguna ruta HTTP las acepta. |
| src/index.js:69:11 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Rutas de `dataDir`/backup dadas por el operador (CLI o API en proceso); ninguna ruta HTTP las acepta. |
| src/index.js:249:18 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Claves de listas constantes (`resource`, `column`). |
| src/index.js:356:69 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Claves de listas constantes (`resource`, `column`). |
| src/index.js:360:57 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Claves de listas constantes (`resource`, `column`). |
| src/index.js:361:47 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Claves de listas constantes (`resource`, `column`). |
| src/index.js:538:11 | detect-possible-timing-attacks | FALSE_POSITIVE_WITH_EVIDENCE | Compara el hash del cuerpo que envía el propio llamante, ya autenticado, con el guardado en su proyecto; no hay secreto. |
| src/index.js:612:9 | detect-possible-timing-attacks | FALSE_POSITIVE_WITH_EVIDENCE | Compara el hash del cuerpo que envía el propio llamante, ya autenticado, con el guardado en su proyecto; no hay secreto. |
| src/index.js:1135:9 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Rutas de `dataDir`/backup dadas por el operador (CLI o API en proceso); ninguna ruta HTTP las acepta. |
| src/index.js:1136:5 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Rutas de `dataDir`/backup dadas por el operador (CLI o API en proceso); ninguna ruta HTTP las acepta. |
| src/index.js:1142:7 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Rutas de `dataDir`/backup dadas por el operador (CLI o API en proceso); ninguna ruta HTTP las acepta. |
| src/index.js:1143:7 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Rutas de `dataDir`/backup dadas por el operador (CLI o API en proceso); ninguna ruta HTTP las acepta. |
| src/index.js:1145:11 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Rutas de `dataDir`/backup dadas por el operador (CLI o API en proceso); ninguna ruta HTTP las acepta. |
| src/index.js:1145:32 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Rutas de `dataDir`/backup dadas por el operador (CLI o API en proceso); ninguna ruta HTTP las acepta. |
| src/index.js:1146:7 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Rutas de `dataDir`/backup dadas por el operador (CLI o API en proceso); ninguna ruta HTTP las acepta. |
| src/index.js:1148:73 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Rutas de `dataDir`/backup dadas por el operador (CLI o API en proceso); ninguna ruta HTTP las acepta. |
| src/postgres-store.js:150:18 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Claves de listas constantes (`resource`, `column`). |
| src/postgres-store.js:230:75 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Claves de listas constantes (`resource`, `column`). |
| src/postgres-store.js:234:57 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Claves de listas constantes (`resource`, `column`). |
| src/postgres-store.js:235:47 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | Claves de listas constantes (`resource`, `column`). |
| src/postgres-store.js:704:11 | detect-possible-timing-attacks | FALSE_POSITIVE_WITH_EVIDENCE | Compara el hash del cuerpo que envía el propio llamante, ya autenticado, con el guardado en su proyecto; no hay secreto. |
| src/provider-adapters.js:8:52 | detect-object-injection | FIXED_VERIFIED | Un `kind` heredado del prototipo daba `TypeError` interno; ahora exige `Object.hasOwn` (test en `tests/protocol.audit.mjs`). |
| src/provider-adapters.js:12:16 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | `method` sale del contrato constante. |
| src/rules.js:71:115 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | `object[part]` protegido por `Object.hasOwn`; `ENTITIES[char]` limitado por la clase de la expresión. |
| src/rules.js:73:69 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | `object[part]` protegido por `Object.hasOwn`; `ENTITIES[char]` limitado por la clase de la expresión. |
| src/vault.js:38:54 | detect-object-injection | FALSE_POSITIVE_WITH_EVIDENCE | `config.keys[id]` solo tras `Object.hasOwn(config.keys, id)`. |
| test/postry.test.js:208:65 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| test/postry.test.js:416:24 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
| test/postry.test.js:417:25 | detect-non-literal-fs-filename | FALSE_POSITIVE_WITH_EVIDENCE | Código de prueba o de auditoría, fuera de `files` del paquete; rutas, índices y expresiones los fija el propio test. |
