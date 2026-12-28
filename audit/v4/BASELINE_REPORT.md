# V4 — informe de baseline

Fecha de revisión: 2026-12-26  
Árbol analizado: `fix/independent-security-audit-v4`  
HEAD: `2aef0b88bbeb084436b058b1bd87aea885e09fec`  
Procedencia declarada: rama de trabajo V3, cambios posteriores sin commit.

## Preservación

- Se creó la rama local `fix/independent-security-audit-v4` desde el estado observado.
- El árbol ya contenía cambios V3 en archivos rastreados y nuevos archivos en `src/`, `test/` y `audit/v3/`.
- Git no permitió crear `.git/index.lock` (`Read-only file system`); no se pudo guardar un checkpoint commit. No se ejecutó reset, push, merge ni publicación.
- `git diff --check` no informó errores al inicio.
- Los archivos `audit/tests/`, `audit/v2/` y `audit/v3/` se mantuvieron intactos. El manifiesto SHA-256 previo quedó fuera del repo en `/tmp/postry-v4-protected-before.sha256`; se volverá a verificar al cierre.
- La evidencia de esta revisión está en `audit/v4/evidence/`. No representa un commit reproducible; queda vinculada al HEAD y al estado del árbol descritos aquí.
- Identidad y digest del candidato sin commit: `audit/v4/evidence/CANDIDATE_ID.txt`.

## Cambios que estaban presentes

El diff de trabajo V3 modifica workflow, documentación, CLI, cliente, motor DKIM/DSN, entrega, persistencia SQLite/PostgreSQL, transporte SMTP y pruebas de producto. Añade `src/access.js`, `src/delivery.js`, `src/vault.js`, `src/webhook.js`, `test/ci-environment.test.js` y el conjunto de informes, pruebas y evidencias V3.

El trabajo V3 declara haber atendido 22 hallazgos nuevos y declara como parciales POSTRY-041 (documentación) y POSTRY-042 (arquitectura). Declara 59 hallazgos heredados con 53 `FIXED_VERIFIED`, dos pendientes externos, uno aceptado, uno fuera de alcance y dos parciales. Estas etiquetas no se aceptan como prueba: se contrastan con código, pruebas y comportamiento del árbol actual.

## Herramientas y plataforma disponibles

- Node.js `v22.22.2`, npm `10.9.7`.
- `mailauth@8.2.3`, `nodemailer` no aparece como dependencia directa; está presente transitivamente en el árbol instalado.
- No hay `POSTRY_TEST_POSTGRES_URL`; los tests que dependen de PostgreSQL se omiten.
- El sandbox ordinario no permite abrir loopback (`listen EPERM`). La ejecución integral se repitió con autorización de loopback local; no se habilitaron listeners públicos ni se envió correo real.
- Node 24/26, CodeQL remoto, CI remota, DNS público, staging SMTP y proveedores reales no están disponibles en esta ejecución.

## Ejecución de baseline

La primera ejecución sin permiso de loopback no se usa para evaluar el producto: devolvió `EPERM` en pruebas que intentan crear listeners locales. La ejecución con loopback terminó y quedó en los logs bajo `evidence/`.

`npm test` con loopback: 30 PASS, 0 FAIL y 6 SKIP en Node 22 en el baseline previo a agregar dos pruebas PostgreSQL. La repetición final tras sumar tres pruebas (dos de PostgreSQL y una de cifrado PostgreSQL) da 9 SKIP; ver `TEST_RESULTS.md`. Los seis skip iniciales corresponden a PostgreSQL sin configurar y al gate exclusivo de CI. Auditoría V1: 27 PASS, 3 FAIL y 7 SKIP. Auditoría V2: 38 PASS, 2 FAIL y 11 SKIP. Auditoría V3: 137 PASS, 0 FAIL y 26 SKIP. Los skips de V1/V2/V3 dependen de PostgreSQL no configurado. Los fallos de V1/V2 se clasifican en el informe independiente; los fallos de V3 son cero, pero el conteo histórico “163/163” no describe el entorno actual porque aquí 26 pruebas se omitieron.

## Decisión de baseline

El árbol no es un candidato de release verificable todavía. No existe checkpoint commit, faltan gates de PostgreSQL y plataformas, y el V3 verdict deja explícitamente abiertas la arquitectura y la revisión documental. Las pruebas locales son evidencia útil pero no sustituyen revisión exhaustiva ni auditoría humana independiente.
