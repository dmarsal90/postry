# Modelo de amenazas inicial (STRIDE)

| Activo / flujo | Amenaza | Mitigación actual o requerida | Estado |
|---|---|---|---|
| API key en HTTP | Suplantación/interceptación | Solo loopback; fuera del host requiere TLS en proxy configurado por operador | parcial |
| Mensaje y tenant | IDOR/divulgación | Claves compuestas y tenant derivado de credencial; test obligatorio | partial |
| Archivo SQLite | Robo/modificación | permisos locales; cifrado y backup separado pendientes | partial |
| Cola local | Pérdida o duplicación | transacción y clave idempotente; resiliencia aún por probar | partial |
| SMTP de prueba | open relay / pérdida antes de aceptación | loopback, allowlist RCPT y commit antes de 250 | verified para pruebas locales |
| Job worker | worker caído / lease stale | lease expirable, re-claim y capture idempotente | verified en suite local |
| Entrada HTTP | DoS/inyección | límites, validación y rate limit por implementar/verificar | not_started |
| Listener | Exposición pública | loopback por defecto; arranque explícito | partial |

Activos: secretos de API, cuerpos de correo, direcciones, DB y claves de cifrado futuras. Límite de confianza: proceso/host local y clientes API autenticados. Riesgo residual alto para datos sensibles por falta de cifrado en reposo.
