# TRD — diseño técnico actual

## Componentes

Paquete ESM JavaScript nativo para Node `>=22.13.0`. `Postry` usa `node:sqlite` como predeterminado. `PostgresStore` usa `pg` y requiere un PostgreSQL configurado; no es requisito del modo SQLite. API HTTP usa `node:http`; cliente usa fetch; la CLI vive en `bin/postry.js`. `smtp-server` implementa recepción y `smtp-transport.js` implementa el transporte SMTP de Postry. `mailparser` analiza MIME. Nodemailer no es proveedor de transporte obligatorio.

## Seguridad y modos

Los listeners no arrancan al importar. API y SMTP quedan en loopback por defecto; bind SMTP público exige opt-in, TLS y controles de autenticación. El modo local solo captura y no necesita DNS público. La entrega real y el SMTP público no están verificados.

Las API keys se almacenan como digest SHA-256 y el secreto solo se revela al crear/rotar. El cifrado opcional usa AES-256-GCM `pe2`, con AAD derivado de tenant, proyecto, tabla, fila y campo. `pe1` se lee y `reencrypt()` migra. Subject, direcciones y metadatos no se cifran.

## Errores y persistencia

La API devuelve errores JSON y valida tamaño de cuerpo. Los datos se filtran por tenant/proyecto autenticado. SQLite usa transacciones y cola persistente; mensajes SMTP entrantes se escriben antes del `250`. La cola conserva intentos/leases; el resultado SMTP incierto se registra sin prometer exactly-once.

Ambos backends comparten router HTTP, receptor SMTP (SPF, DKIM, DMARC, STARTTLS y límites) y reglas de dominio. El dispatcher de webhooks reclama con lease y hace HTTP fuera de la transacción; la cuota de almacenamiento se serializa por proyecto.

## Gates actuales

Ver [`audit/v5/RELEASE_VERDICT.md`](../audit/v5/RELEASE_VERDICT.md). SMTP público, proveedores reales, CI remoto, licencia y revisión humana siguen pendientes.
