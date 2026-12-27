# Entregabilidad y validación SMTP

Postry implementa su propio servidor SMTP entrante y transporte SMTP saliente. Nodemailer aparece como dependencia transitiva de mailparser/smtp-server, pero Postry usa `src/smtp-transport.js` y no requiere un proveedor relay externo.

## 1. Validación funcional local

Resultado V4 de producto: 34 PASS, 0 FAIL, 9 SKIP (ocho pruebas PostgreSQL sin instancia y un gate exclusivo de CI). Incluye instancias Postry loopback, SMTP local, STARTTLS, autenticación de dominio, persistencia y cifrado local. Las suites V1 y V2 todavía tienen 3 y 2 fallas respectivamente; V3 tiene 26 skips PostgreSQL. Ver `audit/v4/TEST_RESULTS.md`.

## 2. Validación de interoperabilidad pública

`PENDING_EXTERNAL_VALIDATION`: no hay staging público. Falta verificar DNS real, PTR/FCrDNS, puertos, certificados, STARTTLS y diálogo con MTAs desde Internet. La guía para desplegar una instancia de staging está en [`SMTP_STAGING.md`](SMTP_STAGING.md).

## 3. Validación de entregabilidad real

`PENDING_EXTERNAL_VALIDATION`: no se enviaron correos reales ni se probaron buzones, rebotes asíncronos, reputación o inbox placement. La respuesta `250` de un MX indica aceptación SMTP, no entrega a inbox. No se declara entregabilidad pública verificada.
