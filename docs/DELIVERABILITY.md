# Entregabilidad y validación SMTP

Postry implementa su propio servidor SMTP entrante y transporte SMTP saliente. Nodemailer aparece como dependencia transitiva de mailparser/smtp-server, pero Postry usa `src/smtp-transport.js` y no requiere un proveedor relay externo.

## 1. Validación funcional local

Instancias Postry en loopback, SMTP local, STARTTLS, autenticación de dominio, persistencia y cifrado. Resultados en [`audit/v5/TEST_RESULTS.md`](../audit/v5/TEST_RESULTS.md).

## 2. Validación de interoperabilidad pública

`PENDING_EXTERNAL_VALIDATION`: no hay staging público. Falta verificar DNS real, PTR/FCrDNS, puertos, certificados, STARTTLS y diálogo con MTAs desde Internet. La guía para desplegar una instancia de staging está en [`SMTP_STAGING.md`](SMTP_STAGING.md).

## 3. Validación de entregabilidad real

`PENDING_EXTERNAL_VALIDATION`: no se enviaron correos reales ni se probaron buzones, rebotes asíncronos, reputación o inbox placement. La respuesta `250` de un MX indica aceptación SMTP, no entrega a inbox. No se declara entregabilidad pública verificada.
