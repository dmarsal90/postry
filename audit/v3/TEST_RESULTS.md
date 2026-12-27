# Resultados finales

Node 22 (alpine) y PostgreSQL 17.12 en contenedores sin red externa; host Node 22.22.2 dentro de bwrap sin red (con openssl). Comandos: `evidence/run-all.sh` y `evidence/run-in-container.sh`.

| Suite | Pass | Fail | Skip | Evidencia |
|---|---|---|---|---|
| Producto (`test/*.test.js`) | 34 | 0 | 2 (guardia solo CI; STARTTLS sin openssl en alpine) | final-suite.log |
| Producto en host (`test/postry.test.js`, incluye STARTTLS) | 22 | 0 | 0 | final-host.log |
| Auditoría V1 sin modificar | 34 | 3 | 0 | final-v1.log |
| Auditoría V2 sin modificar | 49 | 2 | 0 | final-v2.log |
| V3 | 163 | 0 | 0 | final-v3.log |

Los 5 fallos de V1/V2 están justificados en [REGRESSION_REPORT.md](REGRESSION_REPORT.md).

- V3 incluye: interoperabilidad DKIM, transporte, entrega, acceso, huecos, captura, fuzzing acotado y con semilla, caída con SIGKILL y concurrencia multiproceso.
- `npm run check`, `npm run pack:check` (57 ficheros, sin tests ni auditorías), `git diff --check`: correctos.
- Instalación limpia desde el tarball con Node 22.13.0: README, CLI `init`/`start`, ejemplo (el mensaje llega al buzón) y `npm audit` 0. SHA-256 del tarball probado: `2017f77d40ea4ba55bf0716760e7a05881e43f649a1e0c86f4c5b954f8b68765`.

No ejecutado: Node 24 y 26, CI remota, CodeQL, interoperabilidad con proveedores reales, pruebas de carga prolongadas.
