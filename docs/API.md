# API REST v1 (implementación inicial)

Solo se escucha en loopback y no usa TLS local. La clave se envía como `Authorization: Bearer …`.

| Método y ruta | Acceso | Respuesta |
|---|---|---|
| `GET /api/v1/health` | pública en loopback | `{ "status": "ok", "mode": "local" }` |
| `POST /api/v1/messages` | API key | 202 con `{ id, status: "queued", duplicate }` |
| `GET /api/v1/messages?limit=50` | API key | `{ data: [...] }`, límite 1–100 |
| `POST /api/v1/mailboxes` | API key | 201 con mailbox del proyecto de la clave |
| `GET /api/v1/mailboxes/:id/messages?limit=50` | API key | mensajes MIME parseados del buzón dentro del proyecto de la clave |
| `GET /api/v1/queue` | API key | conteos por estado para el proyecto de la clave |

Send acepta `from`, `to`, `subject`, `text` o `html`, y `idempotencyKey`. También acepta `Idempotency-Key`. Límite actual: 1 MiB por contenido, 100 destinatarios. Conflicto 409 si la misma clave idempotente se reutiliza con payload distinto. Los errores usan `{ error: { code, message }, requestId }`.

La respuesta significa que el mensaje y el job se confirmaron en SQLite. El worker local cambia el estado a `captured_local`; nunca significa aceptación por SMTP remoto ni entrega a inbox.

El receptor SMTP de prueba no es HTTP. Se inicia solo por llamada explícita a `listenSmtp()` o mediante `postry start`, siempre ligado a loopback, sin AUTH ni STARTTLS y con RCPT limitado a direcciones de buzón configuradas sin ambigüedad. En el listener de prueba, `250` se responde después del commit del MIME entrante.
