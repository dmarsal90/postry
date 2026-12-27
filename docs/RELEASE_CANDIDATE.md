# Preparación de release candidate

Este documento describe gates; no autoriza publicar el paquete, desplegar SMTP público ni enviar correo real.

## Estado V4

El candidato actual es `NOT_READY`. Resultados reproducibles: `audit/v4/TEST_RESULTS.md`, `SECURITY_EVIDENCE.md` y `RELEASE_VERDICT.md`. En Node 22 el producto reporta 34 PASS, 0 FAIL y 9 SKIP. V1 conserva 3 fallas, V2 conserva 2, y faltan pruebas PostgreSQL. `npm run check` pasa con 86 advertencias ESLint Security. `npm pack --dry-run` pasa, pero falta instalación limpia del tarball y smoke test CLI/SDK.

## Gates pendientes

- Revisión individual de hallazgos históricos y cierre de POSTRY-041/042.
- Ejecutar las pruebas PostgreSQL (cuota concurrente, webhook, cifrado, migraciones y contract tests).
- Clasificar advertencias ESLint; ejecutar Semgrep, Gitleaks, CodeQL y análisis de duplicación.
- Node 24/26 si forman parte de la matriz declarada y CI/CodeQL remotos.
- Instalar tarball en proyecto Node limpio y probar quickstart real.
- Aprobar legalmente la licencia propietaria; Postry permanece `UNLICENSED` y `private:true`.
- Revisión humana independiente.
- Si se pretende SMTP público: staging con IP/DNS/certificado, interoperabilidad autorizada y validación de entregabilidad en buzones propios.

La validación local puede continuar sin staging, pero no equivale a interoperabilidad pública ni entregabilidad comprobada. No publicar ni hacer merge mientras permanezcan gates obligatorios abiertos.
