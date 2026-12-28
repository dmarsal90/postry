# Pruebas de mutación

Método: copia desechable en contenedor; cada mutación reintroduce un defecto, se ejecuta su suite, se restaura y al final se ejecuta toda la V3 (163/163). Script: `evidence/mutate.mjs`; salida: `evidence/mutation-final.log`.

**42 detectadas, 1 superviviente.**

| Mutación | Resultado |
|---|---|
| access-body-before-auth | detectada |
| access-existence-oracle | detectada |
| access-expiry-string | detectada |
| access-no-ip-cap | detectada |
| access-no-limits | detectada |
| access-no-quota | detectada |
| access-no-revocation | detectada |
| access-no-scopes | detectada |
| access-plaintext-at-rest | detectada |
| access-test-bypass-with-transport | detectada |
| access-typeerror-400 | detectada |
| capture-not-delivered | detectada |
| delivery-accepted-not-persisted | detectada |
| delivery-retry-window-before-attempt | detectada |
| delivery-status-ignores-uncertain | detectada |
| delivery-uncertain-as-retry | detectada |
| dkim-leading-wsp | detectada |
| dkim-no-expiry | detectada |
| dkim-no-oversign | detectada |
| dkim-quadratic-trim | detectada |
| dkim-relaxed-empty-body | detectada |
| dkim-trailing-crlf | detectada |
| dkim-two-from | detectada |
| dkim-unbounded-signatures | detectada |
| dkim-weak-key | detectada |
| dsn-quadratic-content-type | detectada |
| dsn-unauthenticated | detectada |
| pg-capture-not-delivered | detectada |
| pg-dsn-ignored | detectada |
| pg-dsn-unauthenticated | detectada |
| pg-limits | detectada |
| pg-plaintext-inbound-send | detectada |
| pg-poison-job | detectada |
| pg-scopes | detectada |
| poison-job-reclaimed | detectada |
| restore-stale-wal | detectada |
| smtp-auth-permanent | detectada |
| smtp-blocklist-multicast | detectada |
| smtp-no-session-deadline | detectada |
| smtp-no-smtputf8 | detectada |
| smtp-private-default | detectada |
| webhook-replay-accepted | detectada |
| smtp-uncertain-to-next-mx | superviviente (equivalente) |

- `smtp-uncertain-to-next-mx`: el error incierto lleva además `retryable: false`, así que la otra condición detiene el bucle. Sin efecto observable.
- En la primera pasada sobrevivieron seis mutaciones; se añadieron pruebas más estrictas (no se tocaron las de V1/V2).
- No todos los hallazgos tienen mutación: los marcados sin ella en NEW_FINDINGS.json se apoyan solo en su prueba de regresión.
