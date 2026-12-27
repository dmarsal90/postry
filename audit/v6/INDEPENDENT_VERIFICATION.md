# Verificación del candidato V5

2026-12-27. Candidato: código `182ab40` (`237e856` y anteriores solo añaden auditoría). Rama `feat/postry-product-completion-v6`. Sin cambios en `src/`.

## Límite de independencia

La remediación V5 y esta verificación son del mismo autor (Claude Code). Se han añadido sondas desde ángulos nuevos, pero **no es una revisión independiente**; ese gate sigue pendiente.

## Método

- Suites de producto, V1, V2, V3 y V5 repetidas en Node 22 y 24 con PostgreSQL 17.12.
- Mutación repetida.
- Sondas nuevas en `tests/verification.audit.mjs`, en ambos backends.
- Los 105 hallazgos se revisan por las pruebas que los cubren (`audit/v5/MASTER_FINDINGS_STATUS.json`), no releyendo el código de cada uno. No se repitieron Node 22.13 ni 26, ni los escáneres: el código no ha cambiado.

## Resultados

| Comprobación | Node 22 | Node 24 |
|---|---|---|
| Producto | 43 / 0 | 43 / 0 |
| V1 | 34 / 3 | 34 / 3 |
| V2 | 49 / 2 | 49 / 2 |
| V3 | 163 / 0 | 163 / 0 |
| V5 | 49 / 0 | 49 / 0 |
| Sondas V6 | 5 / 6 | 5 / 6 |

PASS / FAIL, 0 omitidas. Los 5 fallos de V1 y V2 son los históricos. Mutación: 51 de 52 eliminadas; la superviviente es la equivalente ya conocida. Salidas en `evidence/tests/`.

## Defecto encontrado: V6-001 (HIGH)

V5-002 guarda con un prefijo literal el texto que imita un valor cifrado, pero solo al escribir. Si la base ya contiene ese texto sin marcar (recibido con V4), tras actualizar:

- listar borradores o el buzón lanza `encryption key is not available`;
- `reencrypt()` aborta, así que tampoco se puede activar el cifrado.

Reproducido con `pe1` y `pe2` en SQLite y PostgreSQL. La sonda inserta el valor directamente en la fila, tal como lo habría guardado V4.

## Cierres de V5 que no se sostienen

| Hallazgo | V5 | V6 | Motivo |
|---|---|---|---|
| V5-002 | corregido | parcial | V6-001 |
| POSTRY-042 | corregido | parcial | El prompt maestro pide TypeScript estricto y hexagonal |
| POSTRY-043 | corregido | sin corregir | Se documentó la ausencia; no se implementó |

## Confirmado y antes sin probar

- Envío por relé SMTP externo con AUTH sobre STARTTLS, y rechazo de contraseña errónea.
- El SDK pagina por HTTP con `before` + `beforeId` sin omitir empates.
- Texto que empieza por el marcador literal se conserva, también tras activar el cifrado.

## Requisitos

Contrastados con el prompt maestro: ver [REQUIREMENTS_TRACEABILITY.md](REQUIREMENTS_TRACEABILITY.md). Plan propuesto: [PLAN.md](PLAN.md).
