# API REST v1 (implementación inicial)

Solo se escucha en loopback y no usa TLS local. La clave se envía como `Authorization: Bearer …`.

| Método y ruta | Acceso | Respuesta |
|---|---|---|
| `GET /api/v1/health` | pública en loopback | `{ "status": "ok", "mode": "local" }` |
| `POST /api/v1/messages` | API key | 202 con `{ id, status: "captured_local", duplicate }` |
| `GET /api/v1/messages?limit=50` | API key | `{ data: [...] }`, límite 1–100 |

Send acepta `from`, `to`, `subject`, `text` o `html`, y `idempotencyKey`. También acepta `Idempotency-Key`. Límite actual: 1 MiB por contenido, 100 destinatarios. Conflicto 409 si la misma clave idempotente se reutiliza con payload distinto. Los errores usan `{ error: { code, message }, requestId }`.

La respuesta significa captura local durable, nunca aceptación por SMTP remoto ni entrega a inbox.
