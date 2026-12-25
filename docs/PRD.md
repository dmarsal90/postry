# PRD — Postry

## Propósito

Proveer un motor de correo integrable en aplicaciones Node y utilizable como servicio REST. Debe empezar en modo local seguro, sin proveedor ni listener público implícito.

## Usuarios

- Desarrollador Node que necesita capturar y luego enviar correo transaccional.
- Operador que administra dominios y rutas propias.
- Backend de otro lenguaje que consume REST.

## Alcance inicial verificado

El incremento actual cubre persistencia SQLite, entidades mínimas, API key y captura local. No cubre entrega SMTP real, inbox completo, buzón de usuario ni panel.

## Principios

Durabilidad antes de aceptar; autorización por proyecto; no exponer secretos; estados de entrega honestos; ninguna salida pública por defecto.

## Métricas por definir

Latencia y throughput se medirán con protocolo, configuración y hardware publicados antes de fijar SLO. Sin baseline todavía.
