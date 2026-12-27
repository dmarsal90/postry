# Informe de regresiones (V5)

Regresiones conocidas respecto a V4: **ninguna**. Las pruebas originales de V1–V4 no se modificaron (`git diff d92ecc5 -- audit/tests audit/v2 audit/v3 audit/v4` vacío).

## Fallos históricos (5), iguales en las cuatro versiones de Node

| Prueba original | Por qué falla | Sustituta conforme (superada) |
|---|---|---|
| V1 POSTRY-013 | Firma DKIM con CRLF final no conforme (RFC 6376) | `audit/v3/tests/corrected.audit.mjs`, contrastada con `mailauth` |
| V1 POSTRY-014 | Igual | Igual |
| V2 V2-005 | Igual | Igual |
| V1 POSTRY-004 | Espera 409; la API responde 403 uniforme para no revelar direcciones (V2-020) | V3 «a foreign address answers the same…» |
| V2 POSTRY-029 | Entrega a loopback sin `allowPrivateMx` | V3 «POSTRY-029 (direct, opted-in loopback)…» |

Se cuentan como fallos, no como superadas. Ninguna de las suites V1 y V2 se declara superada por completo.

## Cambios de comportamiento deliberados

PostgreSQL conserva mayúsculas en destinatarios y rechaza ids de borrador inexistentes; ver `CHANGELOG.md`.
