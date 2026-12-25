# Esquema de datos inicial

| Tabla | Claves y datos | Aislamiento |
|---|---|---|
| tenants | id, name, created_at | raíz de propiedad |
| projects | id, tenant_id, name | FK a tenant |
| api_keys | id, tenant_id, project_id, digest, revoked_at | FK compuesta tenant/proyecto |
| mailboxes | id, tenant_id, project_id, address | dirección única por proyecto |
| messages | id, tenant_id, project_id, from/to, subject, body, status, idem key/hash | FK compuesta y dedupe scoped |
| jobs | id, tenant_id, message_id, status, timestamps | captura local |

No hay adjuntos, hilos, MIME original ni tablas de proveedor en este incremento.
