# Revisión de arquitectura V4

La arquitectura no satisface todavía POSTRY-042. `src/index.js` concentra esquema SQLite, API, SMTP, workers, entrega, webhooks y reglas de negocio; `src/postgres-store.js` repite y amplía ese conjunto. No se hizo una extracción amplia durante esta revisión porque no existe aún cobertura de contract tests PostgreSQL ejecutable y las suites independientes anteriores contienen fallas que primero deben reconciliarse.

Se hicieron dos cambios focalizados en el adaptador PostgreSQL: serialización de cuota por bloqueo de proyecto y lease persistente para eventos webhook. La regla de cuota y la secuencia de persistencia siguen duplicadas entre adaptadores, así que la paridad arquitectónica no está resuelta.

No hay TypeScript estricto ni un gate equivalente completo. No se afirma que POSTRY-042 esté cerrado. La siguiente refactorización requiere puertos de persistencia definidos por casos de uso, pruebas contractuales comunes SQLite/PostgreSQL y extracción gradual de dominio, aplicación, infraestructura y adaptadores. SQLite continúa siendo predeterminado.
