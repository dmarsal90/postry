# Revisión de las 42 advertencias ESLint Security

Árbol congelado, `eslint .` (`evidence/eslint.json`). CONFIRMED_VULNERABILITY: 0 · POTENTIAL_RISK: 4 · FALSE_POSITIVE: 38 · NOT_VERIFIED: 0

**La única regex vulnerable del proyecto (`src/dkim.js:21`, V2-002) no la señala ESLint.** Las 10 que sí señala son lineales. Un resultado limpio de esta herramienta no descarta ReDoS.

No recomiendo desactivar reglas. Si el ruido molesta, anotar línea a línea con su justificación, y corregir las 4 de riesgo.

| # | Ubicación | Regla | Clasificación | Impacto | Evidencia |
|---|---|---|---|---|---|
| 1 | `audit/tests/helpers.mjs:24` | detect-object-injection | FALSE_POSITIVE | Solo pruebas | Ruta o clave construida por la propia prueba. |
| 2 | `audit/tests/helpers.mjs:24` | detect-object-injection | FALSE_POSITIVE | Solo pruebas | Ruta o clave construida por la propia prueba. |
| 3 | `scripts/license-audit.js:25` | detect-non-literal-fs-filename | FALSE_POSITIVE | Script de desarrollo | Rutas derivadas del lockfile y node_modules locales, sin entrada externa. |
| 4 | `scripts/license-audit.js:41` | detect-non-literal-fs-filename | FALSE_POSITIVE | Script de desarrollo | Rutas derivadas del lockfile y node_modules locales, sin entrada externa. |
| 5 | `scripts/license-audit.js:45` | detect-non-literal-fs-filename | FALSE_POSITIVE | Script de desarrollo | Rutas derivadas del lockfile y node_modules locales, sin entrada externa. |
| 6 | `scripts/license-audit.js:46` | detect-non-literal-fs-filename | FALSE_POSITIVE | Script de desarrollo | Rutas derivadas del lockfile y node_modules locales, sin entrada externa. |
| 7 | `scripts/license-audit.js:47` | detect-unsafe-regex | FALSE_POSITIVE | Script de desarrollo | Medido: <1 ms con 40 k (regex-timing.log). |
| 8 | `scripts/license-audit.js:52` | detect-non-literal-fs-filename | FALSE_POSITIVE | Script de desarrollo | Rutas derivadas del lockfile y node_modules locales, sin entrada externa. |
| 9 | `scripts/license-audit.js:54` | detect-non-literal-fs-filename | FALSE_POSITIVE | Script de desarrollo | Rutas derivadas del lockfile y node_modules locales, sin entrada externa. |
| 10 | `src/dkim.js:37` | detect-object-injection | FALSE_POSITIVE | Ninguno | Índice numérico interno. |
| 11 | `src/domain-auth.js:50` | detect-unsafe-regex | FALSE_POSITIVE | Ninguno observado | Lineal medido con 10 k y 40 k (evidence/regex-timing.log). |
| 12 | `src/domain-auth.js:70` | detect-unsafe-regex | FALSE_POSITIVE | Ninguno observado | Lineal medido con 10 k y 40 k (evidence/regex-timing.log). |
| 13 | `src/domain-diagnostics.js:10` | detect-unsafe-regex | FALSE_POSITIVE | Ninguno observado | Lineal medido con 10 k y 40 k (evidence/regex-timing.log). |
| 14 | `src/domain-diagnostics.js:29` | detect-unsafe-regex | FALSE_POSITIVE | Ninguno observado | Lineal medido con 10 k y 40 k (evidence/regex-timing.log). |
| 15 | `src/domain-diagnostics.js:65` | detect-object-injection | FALSE_POSITIVE | Ninguno | Índice numérico interno. |
| 16 | `src/domain-verification.js:10` | detect-unsafe-regex | FALSE_POSITIVE | Ninguno observado | Lineal medido con 10 k y 40 k (evidence/regex-timing.log). |
| 17 | `src/index.js:36` | detect-non-literal-fs-filename | FALSE_POSITIVE | Ninguno observado | Ruta dada por el integrador de la librería; no expuesta por la API HTTP. |
| 18 | `src/index.js:68` | detect-non-literal-fs-filename | FALSE_POSITIVE | Ninguno observado | Ruta dada por el integrador de la librería; no expuesta por la API HTTP. |
| 19 | `src/index.js:69` | detect-non-literal-fs-filename | POTENTIAL_RISK | Cambia a 0700 los permisos de un directorio existente que elija el integrador | Inspección; dataDir no llega por HTTP. |
| 20 | `src/index.js:187` | detect-non-literal-fs-filename | FALSE_POSITIVE | Ninguno observado | Ruta dada por el integrador de la librería; no expuesta por la API HTTP. |
| 21 | `src/index.js:193` | detect-non-literal-fs-filename | FALSE_POSITIVE | Ninguno observado | Ruta dada por el integrador de la librería; no expuesta por la API HTTP. |
| 22 | `src/index.js:194` | detect-non-literal-fs-filename | POTENTIAL_RISK | Cambia a 0700 los permisos de un directorio existente que elija el integrador | Inspección; dataDir no llega por HTTP. |
| 23 | `src/index.js:196` | detect-non-literal-fs-filename | FALSE_POSITIVE | Ninguno observado | Ruta dada por el integrador de la librería; no expuesta por la API HTTP. |
| 24 | `src/index.js:518` | detect-object-injection | FALSE_POSITIVE | Ninguno | Protegido con Object.hasOwn. |
| 25 | `src/index.js:520` | detect-object-injection | FALSE_POSITIVE | Ninguno | La clave está restringida por la regex a & < > " '. |
| 26 | `src/index.js:1003` | detect-non-literal-fs-filename | FALSE_POSITIVE | Ninguno | El nombre sale de un Map constante. |
| 27 | `src/index.js:1047` | detect-unsafe-regex | FALSE_POSITIVE | Ninguno observado | Lineal medido con 10 k y 40 k (evidence/regex-timing.log). |
| 28 | `src/index.js:1075` | detect-unsafe-regex | FALSE_POSITIVE | Ninguno observado | Lineal medido con 10 k y 40 k (evidence/regex-timing.log). |
| 29 | `src/index.js:1308` | detect-non-literal-fs-filename | FALSE_POSITIVE | Ninguno observado | Ruta dada por el integrador de la librería; no expuesta por la API HTTP. |
| 30 | `src/index.js:1309` | detect-non-literal-fs-filename | FALSE_POSITIVE | Ninguno observado | Ruta dada por el integrador de la librería; no expuesta por la API HTTP. |
| 31 | `src/index.js:1311` | detect-non-literal-fs-filename | POTENTIAL_RISK | El backup existe con permisos del umask hasta este chmod | VACUUM INTO crea el fichero antes (inspección). |
| 32 | `src/index.js:1312` | detect-non-literal-fs-filename | FALSE_POSITIVE | Ninguno observado | Ruta dada por el integrador de la librería; no expuesta por la API HTTP. |
| 33 | `src/postgres-store.js:418` | detect-object-injection | POTENTIAL_RISK | Plantillas leen miembros heredados de variables; {{constructor}} se renderiza. Sin contaminación de prototipo | parity.audit.mjs (falla). Relacionado con POSTRY-022. |
| 34 | `src/postgres-store.js:420` | detect-object-injection | FALSE_POSITIVE | Ninguno | La clave está restringida por la regex a & < > " '. |
| 35 | `src/postgres-store.js:849` | detect-non-literal-fs-filename | FALSE_POSITIVE | Ninguno | El nombre sale de un Map constante. |
| 36 | `src/provider-adapters.js:8` | detect-object-injection | FALSE_POSITIVE | Ninguno | kind y adapter los da el integrador; solo lectura. |
| 37 | `src/provider-adapters.js:12` | detect-object-injection | FALSE_POSITIVE | Ninguno | kind y adapter los da el integrador; solo lectura. |
| 38 | `src/smtp-transport.js:88` | detect-unsafe-regex | FALSE_POSITIVE | Ninguno observado | Lineal medido con 10 k y 40 k (evidence/regex-timing.log). |
| 39 | `src/smtp-transport.js:154` | detect-unsafe-regex | FALSE_POSITIVE | Ninguno observado | Lineal medido con 10 k y 40 k (evidence/regex-timing.log). |
| 40 | `test/postry.test.js:205` | detect-non-literal-fs-filename | FALSE_POSITIVE | Solo pruebas | Ruta o clave construida por la propia prueba. |
| 41 | `test/postry.test.js:413` | detect-non-literal-fs-filename | FALSE_POSITIVE | Solo pruebas | Ruta o clave construida por la propia prueba. |
| 42 | `test/postry.test.js:414` | detect-non-literal-fs-filename | FALSE_POSITIVE | Solo pruebas | Ruta o clave construida por la propia prueba. |
