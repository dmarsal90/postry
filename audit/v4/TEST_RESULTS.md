# Resultados de pruebas V4

Entorno: Node v22.22.2, npm 10.9.7, Linux. Los listeners de prueba se limitan a loopback. No se envió correo real ni se accedió a infraestructura SMTP pública.

- `npm test`: 34 PASS, 0 FAIL, 9 SKIP; log `evidence/product-final.log`.
- Cifrado local: 4 pruebas PASS en `test/vault.test.js`, incluyendo AAD tenant/proyecto/fila/campo, migración `pe1`→`pe2`, recepción SMTP local, captura y reinicio.
- V1: 27 PASS, 3 FAIL, 7 SKIP; log `evidence/v1-final.log`.
- V2: 38 PASS, 2 FAIL, 11 SKIP; log `evidence/v2-final.log` (re-run con snapshot legacy `334964d` temporal requerido).
- V3: 137 PASS, 0 FAIL, 26 SKIP; log `evidence/v3-final.log`.
- `npm run check`: PASS, 86 advertencias ESLint Security; log `evidence/check-final.log`.
- `npm pack --dry-run`: PASS, 57 archivos; log `evidence/pack-final.log`.
- Tarball real: CLI `version`, `doctor`, `init` y captura de buzón vía SDK pasaron en `/tmp`; ver `evidence/cli-smoke.log`, `evidence/tarball-smoke.log` y `evidence/tarball-artifact.sha256`. Las dependencias fueron enlazadas desde el workspace; esto no es instalación limpia. `npm install --offline` quedó bloqueado por `ENOTCACHED` para `mailparser`, registrado en `evidence/tarball-install.log`.
- npm audit offline: sin avisos en la caché local; no es una consulta fresca a registry.
- PostgreSQL, Semgrep, Gitleaks, CodeQL, jscpd, Node 24/26: no ejecutados por falta de servicio/herramienta/runtime.
