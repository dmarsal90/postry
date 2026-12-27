# PRD — Postry

## Propósito

Proveer un motor de correo integrable en aplicaciones Node, con un modo local que capture correo en SQLite y un motor SMTP propio para despliegues configurados explícitamente.

## Usuarios

- Desarrollador Node que necesita capturar correo localmente y administrar el ciclo de entrega.
- Operador que configura dominios, buzones y rutas propias.
- Backend de otro lenguaje que consume REST loopback.

## Alcance actual

El paquete incluye SQLite predeterminado, tenants/proyectos, API keys, mailbox/alias, cola durable, SMTP entrante, transporte SMTP saliente, SPF/DKIM/DMARC, DSN, eventos/webhooks, drafts y plantillas. El modo local no entrega correo fuera de Postry. `PostgresStore` es optativo y su paridad no está verificada completamente.

V4 ejecuta las pruebas de producto con 34 PASS, 0 FAIL y 9 SKIP (ocho PostgreSQL sin servicio, uno de CI). V1 y V2 conservan fallas; V3 tiene skips PostgreSQL. El estado de release es `NOT_READY` hasta cerrar `audit/v4/RELEASE_VERDICT.md`.

Los contratos OAuth/SMTP/IMAP no son integraciones completas de proveedor. No se afirman scopes, sincronización ni tokens con proveedores reales. SMTP público, DNS real e inbox placement dependen de staging y siguen pendientes.

## Principios

Durabilidad antes de aceptar; mínimo privilegio por proyecto; no exponer secretos; estados de entrega honestos; ninguna salida pública por defecto.

## Métricas

No hay SLO de rendimiento verificado. Latencia, event-loop delay, memoria y throughput deben medirse con configuración/hardware publicados antes de prometer metas.
