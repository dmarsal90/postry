# Interoperabilidad V4

## DKIM local

Las pruebas V3 ejecutadas en esta sesión dieron interoperabilidad local Postry ↔ `mailauth` en las cuatro combinaciones de canonicalización cubiertas, y Nodemailer → Postry. Vectores inválidos son rechazados. Los cinco fallos V1/V2 no se editan: dos V1 y uno V2 incluyen CRLF terminal no firmado en `DKIM-Signature`; otra expectativa V1 requiere 409 donde el contrato actual usa 403 uniforme; POSTRY-029 conecta a loopback sin `allowPrivateMx:true`. Las pruebas V3 corregidas conservan estos casos con vectores RFC conformes o configuración explícita.

La interpretación de DKIM-Signature se contrastó con RFC 6376 §§3.4.3, 3.4.4 y 3.7. Las canonicalizaciones del cuerpo preservan el CRLF de terminación de mensaje según el algoritmo; la cabecera de firma se canonicaliza para el hash sin añadir un CRLF final. Las pruebas antiguas se consideran superseded solo para los fixtures DKIM, según `audit/v3/tests/corrected.audit.mjs`; no se modificaron.

## Límites

No se verificó con un segundo verificador aparte de `mailauth` durante V4, ni con DNS o servidores SMTP públicos. SMTP público y entregabilidad permanecen pendientes externos. PostgreSQL webhook y SMTP no se ejecutaron por falta de servicio.
