# PRD — Postry

## Propósito

Proveer un motor de correo integrable en aplicaciones Node y utilizable como servicio REST. Debe empezar en modo local seguro, sin proveedor ni listener público implícito.

## Usuarios

- Desarrollador Node que necesita capturar y luego enviar correo transaccional.
- Operador que administra dominios y rutas propias.
- Backend de otro lenguaje que consume REST.

## Alcance verificado

El motor local cubre persistencia SQLite, entidades y claves scoped, cola durable, captura y SMTP propio, envío SMTP directo, recepción de MIME, drafts, alias, templates y agrupación inicial de hilos. El SMTP local se prueba con instancias separadas. La interoperabilidad pública y la entregabilidad real están pendientes de staging externo.

Los adaptadores OAuth/SMTP/IMAP solo tienen contratos locales. No se consideran integraciones con proveedores listas: faltan adaptadores completos y pruebas de scopes, tokens y sincronización con servicios de staging.

## Principios

Durabilidad antes de aceptar; autorización por proyecto; no exponer secretos; estados de entrega honestos; ninguna salida pública por defecto.

## Métricas por definir

Latencia y throughput se medirán con protocolo, configuración y hardware publicados antes de fijar SLO. Sin baseline todavía.
