# Guía de trabajo de Postry

- Documentación para usuarios y arquitectura en español; código y mensajes técnicos en inglés.
- TypeScript está previsto para el motor completo, pero el paquete actual usa JavaScript ESM nativo. SQLite/API usan Node built-ins; SMTP/MIME usan `smtp-server` y `mailparser`; `nodemailer` solo es dependencia de desarrollo para pruebas loopback. Versiones exactas y lockfile obligatorios. No ampliar APIs sin tests.
- No habilitar listeners públicos ni enviar correo real. El modo local solo captura mensajes.
- No guardar cuerpos, secretos ni credenciales en logs. No afirmar entregabilidad, certificación o cumplimiento sin evidencia.
- Cambios de persistencia requieren migración y prueba de reinicio. Acceso a datos debe quedar dentro de tenant/proyecto autenticado.
- Antes de declarar una fase terminada, ejecutar su gate y registrar comandos/resultados en `docs/STATUS.md`.
- `npm test`, `npm run check` y `npm run pack:check` son las comprobaciones locales iniciales.
- Nunca publicar, desplegar, conectar cuentas reales ni enviar correo sin autorización explícita.
