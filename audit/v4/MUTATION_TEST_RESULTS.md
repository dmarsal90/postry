# Mutaciones V4

Se repitió la mutación superviviente V3 `smtp-uncertain-to-next-mx` en copia desechable: se quitó temporalmente `error.deliveryUncertain ||` de la condición. Resultado: 29 PASS, 0 FAIL. La mutación es semánticamente equivalente bajo el contrato actual: `sendSmtp` fija `retryable:false` cuando persiste `deliveryUncertain:true`, y la política del siguiente MX se detiene al observar cualquiera de esos dos indicadores. La prueba registra una única conexión y una única transmisión DATA. Log: `evidence/mutation-smtp-uncertain-to-next-mx.log`.

No se ejecutó campaña de mutaciones para cuota/webhooks porque PostgreSQL no está disponible. Sus pruebas añadidas no demuestran detección de los defectos en el motor PostgreSQL.

## V4-003 — AAD contextual

En `/tmp` se copió el código y la prueba de cifrado, se mutó pe2 para usar solo el AAD histórico de key ID en ambos lados y se ejecutó `node --test test/vault.test.js`. La suite mutada dio 1 PASS y 3 FAIL; las fallas incluyen “Missing expected exception” en el traslado de ciphertext entre campos, por lo que las regresiones detectan la causa. La copia desechable se eliminó; log íntegro: `evidence/mutation-aad-context.log`.

Esto prueba la mutación en la implementación SQLite/unidad. La mutación específica del adaptador PostgreSQL no se ejecutó porque no hay PostgreSQL disponible.
