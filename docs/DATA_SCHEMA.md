# Esquema de datos

| Tabla | Claves y datos | Aislamiento |
|---|---|---|
| tenants | id, name, created_at | raíz de propiedad |
| projects | id, tenant_id, name | FK a tenant |
| api_keys | id, tenant_id, project_id, digest, revoked_at | FK compuesta tenant/proyecto |
| mailboxes | id, tenant_id, project_id, address | dirección única global; queries scoped |
| messages | id, tenant_id, project_id, from/to, subject, body, status, idem key/hash | FK compuesta y dedupe scoped |
| jobs | id, tenant_id, project_id, message_id, status, available_at, attempts, lease, last error, completed_at | cola durable y lease |
| local_captures | id, tenant_id, project_id, message_id, to, created_at | una captura por mensaje local |
| inbound_messages | id, tenant_id, project_id, mailbox_id, envelope sender, bodies, raw MIME, status, auth results | FK a mailbox scoped |
| delivery_recipients | tenant_id, project_id, message_id, recipient, status, response code, attempts | estado SMTP por destinatario |
| delivery_events | id, tenant_id, project_id, message_id, type, payload, webhook status/retry | outbox scoped por proyecto |
| dsn_reports | report hash, tenant_id, project_id, message_id, recipient, action | dedupe y correlación de DSN scoped |
| drafts | id, tenant_id, project_id, from/to, subject, bodies, timestamps | persistencia editable por proyecto |
| mailbox_aliases | id, tenant_id, project_id, mailbox_id, address | alias global único que enruta al mailbox del mismo scope |
| templates | id, tenant_id, project_id, name, subject, bodies, timestamps | nombre único por proyecto |

La recepción SMTP limita MIME a 1 MiB por defecto. Adjuntos no tienen representación/descarga propia. El threading local inicial conserva `Message-ID`, `In-Reply-To` y `References` del MIME entrante. RCPT requiere dirección de mailbox o alias configurado sin ambigüedad. El MIME entrante y sus resultados SPF/DKIM/DMARC se escriben en SQLite antes del `250`.
