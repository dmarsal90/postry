# Resultados — manifiesto `da7776e67456`

Sin correo real ni red externa en las pruebas (contenedores con solo loopback o bubblewrap). Con red: instalación de dependencias desde el registro npm y descarga de reglas públicas de Semgrep (no se envió código).

| Comprobación | Resultado | Evidencia |
|---|---|---|
| Suite original + PostgreSQL, Node 22.13.0 / 22 / 24 / 26 | 27 pasan, 1 omitida (sin openssl) en cada una | suite-node*.log |
| Suite sin PostgreSQL en host (incluye STARTTLS) | 23/23 | suite-host-starttls.log |
| Cobertura (con PostgreSQL, sin STARTTLS) | 79,7 % líneas, 62,0 % ramas | coverage.log |
| 37 pruebas de auditoría actuales | 37/37 | audit37-current.log |
| 37 originales sin modificar | 18/37 (casi todo por el nuevo requisito de dominio) | audit37-original.log |
| Pruebas nuevas | 51: 14 pasan, 37 fallan | audit-v2.log, parity.log |
| Mutaciones | M1 detectada; M2 y M3 no | mutation-*.log |
| Interoperabilidad DKIM | **falla** en ambos sentidos | dkim-interop*.log |
| Actualización PostgreSQL desde 334964d | correcta | pg-upgrade.log |
| npm run check | pasa | check.log |
| npm pack + instalación limpia | pasa; flujo local CLI falla | pack.json, tarball-smoke.log |
| npm audit | 0 | npm-audit.json |
| Semgrep (6 rulesets) | 1 hallazgo (release age en .npmrc), 0 errores, 119 archivos | semgrep.json |
| Gitleaks (árbol y 26 commits) | sin secretos | gitleaks-* |
| ESLint Security | 0 errores, 42 avisos | eslint.json |
| TypeScript checkJs | 106 errores; 561 estricto (sin TS en el proyecto; indicador) | tsc*.log |
| CodeQL | NOT_EXECUTED: CLI no instalado; CI no ejecutado sobre árbol sin commit | - |
| SMTP público, entregabilidad, S3 real, proveedores | NOT_VERIFIED_EXTERNAL | - |

`parity.log` son las 3 pruebas añadidas después; `audit-v2.log` es la ejecución consolidada de las 51.
Dos escaneos iniciales de Semgrep/Gitleaks leyeron 0 archivos por un montaje mío y se repitieron; no se conservan como evidencia. Tres pruebas nuevas mías tenían errores (método inexistente, sumidero lento sin usar, orden de `redirect=`) y se corrigieron antes de la ejecución final.
