# Guía de trabajo de Postry

- Documentación para usuarios y arquitectura en español; código y mensajes técnicos en inglés.
- El motor migra a TypeScript estricto módulo a módulo (ADR 0002): todo `src/` tiene ya fuente `.ts`: edítala, ejecuta `npm run build` y confirma el `.js` generado junto a ella. `bin/` y `scripts/` son JavaScript ESM nativo. SQLite/API usan Node built-ins; SMTP/MIME usan `smtp-server` y `mailparser`; `nodemailer` entra en runtime solo como transitiva de esas dos: el código de `src/`, `bin/` y `scripts/` no la importa (lo comprueba `audit/v5/tests/architecture.audit.mjs`). La API pública se tipa en `types/` y `npm run check` exige `typecheck`. Versiones exactas y lockfile obligatorios. No ampliar APIs sin tests.
- No habilitar listeners públicos ni enviar correo real. El modo local solo captura mensajes.
- No guardar cuerpos, secretos ni credenciales en logs. No afirmar entregabilidad, certificación o cumplimiento sin evidencia.
- Cambios de persistencia requieren migración y prueba de reinicio. Acceso a datos debe quedar dentro de tenant/proyecto autenticado.
- Antes de declarar una fase terminada, ejecutar su gate y registrar comandos/resultados en `docs/STATUS.md`.
- `npm test`, `npm run check` y `npm run pack:check` son las comprobaciones locales iniciales.
- Nunca publicar, desplegar, conectar cuentas reales ni enviar correo sin autorización explícita.
