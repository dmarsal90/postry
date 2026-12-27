# Traspaso para revisión independiente

Rama `remediation/v3` sobre `2aef0b8`; los cambios V3 están sin commit en el árbol de trabajo. Sin push ni merge. No modificar `audit/`, `audit/v2/`.

## Cambios y hallazgos resueltos

Ver [REMEDIATION_REPORT.md](REMEDIATION_REPORT.md), [MASTER_FINDINGS_STATUS.json](MASTER_FINDINGS_STATUS.json), [NEW_FINDINGS.json](NEW_FINDINGS.json). Pruebas en `tests/`, evidencias en `evidence/`.

## Decisiones de arquitectura

- Entrega compartida (`delivery.js`); cada backend solo persiste.
- Ante la duda no se reenvía: `delivery_uncertain` + resolución explícita.
- Referencia `<uuid>.<HMAC>` como Message-ID/ENVID; secreto por instancia en la base (`instance_secrets` / `postry_instance_secrets`).
- Cifrado opcional con claves del integrador, sin gestión de claves propia.
- 403 uniforme antes de tocar el registro global de direcciones.
- Webhooks solo loopback y un destino.

## Revisar con especial atención

1. DSN en PostgreSQL (añadido al final de V3): secreto en `postry_instance_secrets`, deduplicación en `postry_dsn_reports`, aplicado dentro de la transacción de recepción.
2. Las 5 pruebas V1/V2 que fallan: validar las justificaciones de forma independiente.
3. `#deliverToLocalMailboxes`: aislamiento por proyecto y cuota.
4. Migraciones desde bases reales anteriores (solo probadas desde fixtures).
5. `purge`/`deleteMailbox`: borrado irreversible; revisar alcance por tenant.
6. `dispatchEvents` de PostgreSQL mantiene una transacción abierta mientras hace POST (máx. 5 s por evento, 20 por lote).
7. `vault.js`: formato `pe1:`, AAD = id de clave (no liga el texto a su fila).
8. La cuota de almacenamiento no incluye mensajes salientes.

## Riesgos residuales y pendientes externos

Ver [RELEASE_VERDICT.md](RELEASE_VERDICT.md). Además: sin TLS ni rate limiting HTTP propios, metadatos en claro, sin antimalware ni lista de supresión.
