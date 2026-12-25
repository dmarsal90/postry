# Esquema de datos inicial

| Tabla | Claves y datos | Aislamiento |
|---|---|---|
| tenants | id, name, created_at | raíz de propiedad |
| projects | id, tenant_id, name | FK a tenant |
| api_keys | id, tenant_id, project_id, digest, revoked_at | FK compuesta tenant/proyecto |
| mailboxes | id, tenant_id, project_id, address | dirección única por proyecto |
| messages | id, tenant_id, project_id, from/to, subject, body, status, idem key/hash | FK compuesta y dedupe scoped |
| jobs | id, tenant_id, message_id, status, available_at, attempts, lease owner/expiry, last error code, completed_at | cola durable y lease |
| local_captures | id, tenant_id, project_id, message_id, to, created_at | una captura por mensaje, en la transacción que finaliza el job |
| inbound_messages | id, tenant_id, project_id, mailbox_id, SMTP envelope sender, parsed bodies, raw MIME, created_at | FK a buzón scoped |

La recepción SMTP local limita MIME a 1 MiB por defecto. Adjuntos no tienen representación/descarga propia, hilos y tablas de proveedor siguen sin implementar. Las nuevas direcciones de buzón se registran con exclusión global; si una base antigua contiene una dirección duplicada, SMTP rechaza ese RCPT ambiguo.
