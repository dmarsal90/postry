# Entregabilidad

# Entregabilidad

Postry incluye transporte SMTP directo con resolución MX, STARTTLS configurable, firma DKIM, validación SPF/DKIM/DMARC de entrada y estados por destinatario. La aceptación `250` de un MX significa aceptación SMTP, no inbox placement.

## 1. Validación funcional local

Se prueba con instancias locales independientes de Postry. Incluye SMTP entrante/saliente, STARTTLS, firma y validación DKIM, SPF/DMARC, open relay, persistencia, recuperación, reintentos/rebotes, scope tenant/proyecto y eventos/webhooks HMAC.

## 2. Validación de interoperabilidad pública

Pendiente: no hay staging público. Falta comprobar DNS real, PTR/FCrDNS, puertos, TLS/certificados y diálogo entre MTAs desde Internet.

## 3. Validación de entregabilidad real

Pendiente: no se han hecho envíos a buzones de prueba ni comprobado rebotes asíncronos, reputación o inbox placement. No se afirma entregabilidad pública ni cumplimiento.
