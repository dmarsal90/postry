# Regresiones y cambios de comportamiento

## Pruebas de auditoría anteriores que ahora fallan (5), sin modificar

| Prueba | Motivo | Cobertura sustituta |
|---|---|---|
| V1 POSTRY-013, V1 POSTRY-014, V2-005 (h=) | El fixture firma DKIM-Signature con CRLF final (contrario a RFC 6376 3.7); mailauth también lo rechaza | corrected.audit |
| V2 POSTRY-029 (persistencia antes del siguiente) | Entrega directa a 127.0.0.1 sin `allowPrivateMx`, incompatible con V2-019/POSTRY-019 | corrected.audit |
| V1 POSTRY-004 (primer caso) | Espera 409; V2-020 exige 403 | V1 POSTRY-004 (segundo caso) y access.audit |

## Pruebas de producto actualizadas

`test/postry.test.js` y `test/postgres-queue.test.js`: 403 para dirección ajena (la unicidad se sigue comprobando desde el propietario), `allowPrivateMx` en STARTTLS, DSN con referencia autenticada y remitente nulo, firma de webhook con marca de tiempo.

## Cambios incompatibles para integradores

- Firma de webhook sobre `timestamp.cuerpo`.
- 403 al crear direcciones en dominios ajenos.
- Entrega directa a redes privadas requiere `allowPrivateMx`.
- DSN solo se aplica con el token del mensaje; un MTA remoto que no devuelva ni Envelope-Id ni Message-ID no actualizará el estado.
- Un dominio sin su TXT deja de estar verificado tras tres comprobaciones diarias.
- Los mensajes capturados aparecen en los buzones destinatarios del mismo proyecto y consumen su cuota.
