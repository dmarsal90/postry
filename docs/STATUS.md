# Estado de Postry

Actualizado: 2026-12-27

## Veredicto vigente

La fase 6 y la remediación V4 **no están cerradas**. El candidato permanece `NOT_READY`. No se ha hecho merge, push, despliegue ni publicación. La rama es `fix/independent-security-audit-v4`, sobre HEAD `2aef0b88bbeb084436b058b1bd87aea885e09fec` más cambios V3/V4 sin commit. Git no permitió escribir `.git/index`; la identidad de archivos y su digest están en `audit/v4/evidence/CANDIDATE_ID.txt`.

## Validación local V4

- `npm test` en Node v22.22.2: 34 PASS, 0 FAIL, 9 SKIP. Ocho pruebas dependen de PostgreSQL sin `POSTRY_TEST_POSTGRES_URL`; una se ejecuta únicamente en CI.
- Auditoría V1 intacta: 27 PASS, 3 FAIL, 7 SKIP.
- Auditoría V2 intacta: 38 PASS, 2 FAIL, 11 SKIP. Para pruebas de upgrade se materializó temporalmente el commit base `334964d` y luego se retiró.
- Auditoría V3 intacta: 137 PASS, 0 FAIL, 26 SKIP.
- `npm run check`: PASS, 0 errores y 86 advertencias ESLint Security.
- `npm pack --dry-run`: PASS, 57 archivos. El CLI y el SDK extraídos del tarball pasaron un smoke con SQLite y dependencias enlazadas del workspace; npm install limpio quedó bloqueado por `ENOTCACHED` (detalle en V4).
- Licencias: `npm run licenses:check` recorre 141 paquetes exactos y coincide con `THIRD_PARTY_NOTICES.md`; Postry sigue `UNLICENSED`.
- SBOM CycloneDX generado desde lockfile. npm audit solo se consultó en caché offline; no equivale a advisories actuales.
- Evidencia detallada: `audit/v4/TEST_RESULTS.md`, `SECURITY_EVIDENCE.md` y `evidence/`.

## Cambios V4 observados

- Cuota de capturas SQLite/PostgreSQL se calcula sobre bytes cifrados. PostgreSQL serializa el control concurrente bloqueando el proyecto.
- Dispatcher de webhooks PostgreSQL reclama eventos con lease persistido y hace HTTP fuera de la transacción.
- Cifrado AES-GCM `pe2` liga tenant, proyecto, tabla, fila y campo. `pe1` sigue siendo legible y `reencrypt()` lo migra. Cuatro pruebas SQLite/unidad cubren SMTP, captura, tamper y reinicio. La prueba PostgreSQL correspondiente está omitida.
- Mutación que elimina el AAD contextual falló en tres pruebas de la copia desechable; `evidence/mutation-aad-context.log`.

Los cambios PostgreSQL no se consideran verificados hasta ejecutar el adaptador con PostgreSQL. El cambio de webhooks incluye lease de lote calculado según el timeout y tamaño secuencial del lote.

## Fallas de auditorías anteriores

V1 conserva fallas en POSTRY-013/014 (fixtures DKIM con CRLF terminal inválido) y POSTRY-004 (espera 409 frente al 403 uniforme anti-oráculo). V2 conserva POSTRY-029 (loopback sin opt-in `allowPrivateMx`) y V2-005 (fixture DKIM con CRLF terminal). Los fixtures DKIM tienen pruebas equivalentes corregidas y fundamentadas en RFC 6376; las pruebas originales permanecen intactas. Ninguna de las dos suites se declara PASS total.

## Hallazgos y deuda de arquitectura

`audit/v4/MASTER_FINDINGS_STATUS.json` conserva 81 IDs históricos y agrega 3 hallazgos V4. El inventario V4 registra 48 `FIXED_VERIFIED`, 1 `FALSE_POSITIVE_VERIFIED`, 30 `PENDING_EXTERNAL_VALIDATION`, 1 `PENDING_LEGAL_APPROVAL` y 4 `NOT_FIXED`. El smoke del tarball verificó CLI y captura local del SDK, pero `npm install --offline` no pudo resolver `mailparser` por falta de caché; no cuenta como instalación npm limpia. Los cuatro defectos internos abiertos incluyen Nodemailer contra AGENTS.md, documentación, arquitectura y alcance funcional no implementado. No se aceptaron riesgos en nombre del propietario.

POSTRY-041 sigue abierto: quedan documentos históricos por reconciliar y ejemplos por verificar. POSTRY-042 sigue abierto: `src/index.js` concentra SQLite, API y SMTP; PostgreSQL duplica flujos SQL; no existe TypeScript estricto ni `checkJs` completo. `audit/v4/ARCHITECTURE_REPORT.md` registra el límite.

## Dependencias externas

- PostgreSQL 17 compatible: no instalado/accesible; ocho pruebas omitidas.
- Node 24/26: no disponibles.
- Semgrep CE, Gitleaks, CodeQL y jscpd: herramientas no disponibles.
- CI remoto/CodeQL, SMTP público, DNS público, entregabilidad, proveedores reales, aprobación legal y revisión humana independiente: pendientes.

No se afirma certificación ISO, cumplimiento completo, interoperabilidad SMTP pública ni entregabilidad real.
