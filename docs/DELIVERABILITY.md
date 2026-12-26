# Entregabilidad y validación SMTP

Postry implementa su propio SMTP entrante y transporte SMTP saliente. La dependencia transitiva Nodemailer es auxiliar de parsing/servidor, no un proveedor externo ni un transporte de salida obligatorio.

## 1. Validación funcional local

La suite original usa instancias locales y PostgreSQL local; 26/26 pruebas pasan, incluidos STARTTLS y persistencia. Las 37 pruebas independientes de auditoría dan 35 PASS y 2 FAIL: autorización del dominio From (POSTRY-005) y ordenación de cola (POSTRY-025). Por eso el motor local **no tiene el gate de seguridad completo** y Postry no debe operar envío multi-tenant.

## 2. Validación de interoperabilidad pública

`PENDING_EXTERNAL_VALIDATION`: no hay staging público. Falta verificar DNS real, PTR/FCrDNS, puertos, certificados, STARTTLS y diálogo con MTAs desde Internet. La guía para desplegar una instancia de staging está en [`SMTP_STAGING.md`](SMTP_STAGING.md).

## 3. Validación de entregabilidad real

`PENDING_EXTERNAL_VALIDATION`: no se enviaron correos reales ni se probaron buzones, rebotes asíncronos, reputación o inbox placement. La respuesta `250` de un MX indica aceptación SMTP, no entrega a inbox. No se declara entregabilidad pública verificada.
