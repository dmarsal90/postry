# Informe de remediación V4

Fecha: 2026-12-26  
Candidato: `2aef0b88bbeb084436b058b1bd87aea885e09fec` más cambios V3 presentes en el árbol  
Rama: `fix/independent-security-audit-v4`

## Resultado

**NOT_READY.** La revisión comprobó el árbol presente y corrigió dos defectos confirmados en el adaptador PostgreSQL: la comprobación concurrente de cuota de captura local ahora se serializa por proyecto, y el despacho de webhooks ya no conserva una transacción de base de datos mientras espera una respuesta HTTP. La verificación de esos cambios en PostgreSQL sigue pendiente porque no había un servidor accesible. Se implementó `pe2` con AAD por tabla/fila/campo y compatibilidad/migración desde `pe1`; sus pruebas SQLite y de unidad pasan, mientras la prueba del adaptador PostgreSQL permanece omitida.

No se declara cerrada la remediación. POSTRY-041 y POSTRY-042 siguen abiertos; no se realizó la refactorización hexagonal ni la conversión a TypeScript estricto. Las 86 advertencias ESLint requieren clasificación individual. El inventario consolidado conserva estados por ID: 48 `FIXED_VERIFIED`, 1 `FALSE_POSITIVE_VERIFIED`, 30 `PENDING_EXTERNAL_VALIDATION`, 1 `PENDING_LEGAL_APPROVAL` y 4 `NOT_FIXED`. Los estados `FIXED_VERIFIED` se asignaron solo donde la prueba asociada volvió a pasar; no se copiaron ciegamente las etiquetas de V3.

## Cambios de código

- `src/postgres-store.js`: `completeMessage` bloquea la fila del proyecto antes del cálculo e inserción de capturas locales. La cuota se calcula sobre la longitud cifrada que realmente se persiste.
- `src/index.js`: la cuota SQLite también mide el MIME cifrado almacenado.
- `src/postgres-store.js`: webhooks reclaman eventos con lease persistido, liberan la transacción antes del POST HTTP y actualizan resultado solo si conservan el lease. Un evento `sending` con lease vencido puede recuperarse tras caída.
- `test/postgres-queue.test.js`: regresiones de concurrencia de cuota y liberación de locks durante webhook lento.
- `src/vault.js`, `src/index.js`, `src/postgres-store.js`: formato `pe2` liga AES-GCM a tabla, ID y campo; lecturas `pe1` permanecen compatibles y `reencrypt()` migra filas.
- `test/vault.test.js`: downgrade/tamper de campo, conversión pe1 y persistencia/reinicio SQLite.

## Verificación

- Producto: 34 PASS, 0 FAIL, 9 SKIP: 8 pruebas PostgreSQL sin `POSTRY_TEST_POSTGRES_URL` y 1 gate que solo se exige en CI.
- ESLint Security y checks: comando exitoso, 0 errores y 86 advertencias.
- Licencias: 141 paquetes bloqueados; avisos coinciden con lockfile.
- `npm pack --dry-run`: PASS, 57 archivos.
- V1: 27 PASS, 3 FAIL, 7 SKIP (final run). Las tres fallas estudiadas incluyen dos fixtures DKIM no conformes y una expectativa 409 que contradice el contrato uniforme 403 anti-oráculo.
- V2: 38 PASS, 2 FAIL, 11 SKIP after loading/removing the required legacy `334964d` fixture. Una prueba usa MX loopback sin el opt-in explícito requerido; otra usa el fixture DKIM no conforme.
- V3: 137 PASS, 0 FAIL, 26 SKIP (final run); las 26 son PostgreSQL. El conteo histórico 163/163 confundía skips con pruebas ejecutadas.
- La mutación `smtp-uncertain-to-next-mx` sobrevivió: 29 PASS, 0 FAIL. Bajo la invariante actual es semánticamente equivalente porque un resultado incierto también fija `retryable:false`; los dos caminos dejan de probar el siguiente MX. Evidencia en `evidence/mutation-smtp-uncertain-to-next-mx.log`.
- Cifrado: 4 pruebas PASS en SQLite, incluyendo SMTP entrante, captura saliente y restart; prueba PostgreSQL de compatibilidad/tamper añadida y SKIP por servicio no disponible.

Los comandos y salidas están en `audit/v4/evidence/`. No se ejecutaron pruebas públicas ni se envió correo real.

## Riesgos y pendientes

- Verificar las dos regresiones PostgreSQL en PostgreSQL real y ejecutar paridad de adaptadores.
- Validar la migración de cifrado `pe1`→`pe2` con contexto tenant/proyecto/fila/campo en PostgreSQL.
- Resolver POSTRY-041 y POSTRY-042 con cambios y gates ejecutados.
- Clasificar las 86 advertencias SAST; herramientas Semgrep, Gitleaks, CodeQL y jscpd no disponibles en esta sesión.
- Ejecutar Node 24/26 si están en la matriz vigente, instalación npm limpia del tarball (bloqueada por falta de caché; el smoke del CLI/SDK con dependencias enlazadas sí pasó).
- Auditoría humana independiente, CI/CodeQL remoto, aprobación legal y validación pública permanecen pendientes.
