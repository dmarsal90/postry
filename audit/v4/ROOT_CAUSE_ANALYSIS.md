# Análisis de causa raíz V4

## Baseline y método

Se partió del HEAD `2aef0b88bbeb084436b058b1bd87aea885e09fec`, con cambios V3 legítimos sin commit. Git no permitió escribir el índice, por lo que no se creó checkpoint. La rama V4 conserva el árbol; no hubo reset, push, merge ni publicación. Los hash de `audit/tests/`, `audit/v2/` y `audit/v3/` se verificaron al final y coinciden con el manifiesto previo.

## Hallazgos históricos

El inventario contiene 46 hallazgos V1 + 13 V2 + 22 V3 = 81. Las suites intactas se ejecutaron. Cinco casos fallaron: tres V1 y dos V2. Los casos DKIM de V1 POSTRY-013/014 y V2 V2-005 usan una cabecera de firma con CRLF terminal incluido incorrectamente en la entrada hasheada. RFC 6376 §3.7 define la cabecera DKIM-Signature con `b=` vacío y sin CRLF final. Los vectores V3 corregidos pasan con `mailauth` y conservan el caso negativo rechazando la forma malformada. V1 POSTRY-004 exige 409 mientras la regla V2-020 de respuesta uniforme 403 evita una oracle de existencia; la prueba hermana confirma que el alias legítimo conserva acceso. V2 POSTRY-029 omite el opt-in `allowPrivateMx` al apuntar a loopback y contradice la defensa SSRF. No se tocaron las suites originales.

El estado agregado de V3 no se acepta como certificación por elemento. El JSON V4 conserva IDs, procedencia y estado previo; asigna `FIXED_VERIFIED` solo a pruebas reejecutadas con resultado válido, `PENDING_EXTERNAL_VALIDATION` a gates de PostgreSQL/CI no disponibles y `NOT_FIXED` a cinco hallazgos internos sin cierre. No traslada el 53/59 anterior como conclusión automática.

## V4-001 — cuota de captura PostgreSQL

**Causa:** cada transacción sumaba bytes y luego insertaba, pero dos workers podían observar el mismo remanente. Además, la comprobación medía MIME claro y el almacenamiento cifrado añade bytes de sobrecarga.

**Corrección:** lock de la fila `postry_projects` dentro de la transacción de finalización antes de la lectura de cuota y las inserciones; medición de `sealBytes(rawMime).length`. SQLite ya ejecuta el cierre dentro de transacción síncrona.

**Prueba/evidencia:** test opcional con dos workers y cuota para un solo mensaje. Compila, pero PostgreSQL no está configurado, así que no demuestra concurrencia real. Estado `PENDING_EXTERNAL_VALIDATION` hasta ejecutar la prueba en PostgreSQL.

## V4-002 — transacción mantenida durante webhook

**Causa:** `dispatchEvents` seleccionaba filas `FOR UPDATE`, esperaba hasta cinco segundos por cada POST y actualizaba estado en la misma transacción. El lote podía retener pool y locks durante HTTP lento.

**Corrección:** claim transaccional breve a estado `sending` con owner/expiración; POST fuera de transacción; actualización condicional por owner; recuperación de `sending` con lease vencido. Migración idempotente agrega columnas y esquema pasa a versión 6.

**Prueba/evidencia:** test opcional con receiver HTTP lento y query SQL paralela. Compila pero se omite sin PostgreSQL. Estado `PENDING_EXTERNAL_VALIDATION` hasta ejecución e inspección de reinicio.

## V4-003 — AAD sin contexto de registro

**Causa:** AES-256-GCM autentica solo el identificador de clave. La autenticación no detecta mover un valor cifrado entre campos/filas que usan la misma clave.

**Corrección:** `pe2` usa AAD con tenant, proyecto, tabla, ID y campo; todos los stores escriben con ese contexto. `pe1` aún se descifra con su AAD histórico, y `reencrypt()` vuelve a sellar valores legacy bajo `pe2`. Se corrigió también el upsert concurrente de plantillas para conservar el ID contextual real y la captura local vuelve a sellar el MIME bajo el contexto inbound nuevo.

**Prueba/evidencia:** 4 pruebas SQLite/unidad PASS en `test/vault.test.js`, incluyendo tenant/contexto rechazado, transplant de ciphertext, conversión `pe1`, SMTP entrante, captura saliente y persistencia tras reinicio. Se añadió prueba equivalente PostgreSQL; está omitida sin servicio. Estado `PENDING_EXTERNAL_VALIDATION` para verificar el adaptador PostgreSQL y el ciclo de reencrypt completo allí.

## POSTRY-041 / POSTRY-042

La causa arquitectónica sigue siendo concentración de responsabilidades en `src/index.js` y duplicación en `src/postgres-store.js`, con documentación que describe estados de fase antiguos. No se implementó la extracción hexagonal ni la reconciliación completa de documentación, por lo que ambos permanecen abiertos.

## Límites de evidencia

No hay PostgreSQL, Node 24/26 ni herramientas Semgrep/Gitleaks/CodeQL/jscpd disponibles. El rendimiento adverso de MIME 150 kB no se volvió a perfilar. Esos puntos se mantienen abiertos, sin inferencias de PASS.
