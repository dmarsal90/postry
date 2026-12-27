# Resumen ejecutivo (V5)

**Veredicto: NOT_READY**, por gates legales, humanos y de infraestructura pública, no por defectos internos conocidos.

| | V4 | V5 |
|---|---|---|
| `FIXED_VERIFIED` | 48 | 101 |
| `PENDING_EXTERNAL_VALIDATION` | 30 | 2 |
| `PENDING_LEGAL_APPROVAL` | 1 | 1 |
| `NOT_FIXED` | 4 | 0 |
| `FALSE_POSITIVE_VERIFIED` | 1 | 1 |
| Total | 84 | 105 |

## Lo importante

- V4 dejó rotos **todos los webhooks en PostgreSQL** (V5-001) y no podía verlo sin PostgreSQL.
- Un correo sin autenticar podía **romper el listado de un buzón** sin cifrado (V5-002).
- SPF rechazaba remitentes IPv6 legítimos autorizados por rango (V5-014).
- De 30 pendientes «externos», 28 solo necesitaban un PostgreSQL local.

## Lo que no es

- POSTRY-043 se cierra declarando lo que no existe: Gmail API, Graph, IMAP, OAuth, adjuntos por API, ARC, submission, supresión, anti-spam y Redis siguen sin implementar.
- El código sigue en JavaScript con JSDoc y dos fachadas de almacenamiento grandes.
- No se ha probado nada contra Internet, ni CodeQL ni el workflow de CI.

Detalle: [RELEASE_VERDICT](RELEASE_VERDICT.md), [REMEDIATION_REPORT](REMEDIATION_REPORT.md), [TEST_RESULTS](TEST_RESULTS.md).
