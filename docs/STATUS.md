# Estado de implementación

Actualizado: 2026-12-25

## Checkpoint

Repositorio publicado en GitHub: https://github.com/dmarsal90/postry. PR #1 se fusionó por squash tras CI verde en Node 22/24/26. La fase 1 continúa en `feat/phase-1-durable-queue`.

## GitHub y CI

- CI se ejecuta para PR y push a `main` con Node 22/24/26. PR #1: run 51828608823, 3/3 jobs verdes; merge commit `44abe8ff2fb0ce0eddb7a700f0fc2fa60812057d`.
- La rama actual añade `npm audit --audit-level=high` y CycloneDX SBOM como artefacto de CI; aún requiere CI alojado propio.
- La CLI solo pudo usar GitHub tras autenticar con red permitida en esta sesión; nunca se imprimió el token.

## Fase 0

- [x] Inspección de estructura, git y versiones locales.
- [x] ADR de runtime y persistencia.
- [x] Plan, riesgos, arquitectura inicial, guías y criterios de salida.
- [x] Paquete sin dependencias externas, lockfile y dry-run de empaquetado.
- [ ] TypeScript: el prototipo continúa ESM JavaScript nativo.
- [ ] SAST (CodeQL/Semgrep) y decisión de licencia pendientes.
- [x] Workflow CI básico fusionado y probado en 3 runtimes.
- [x] `npm audit` sin findings altos/críticos en el incremento actual; debe confirmarse en CI.
- [ ] Artefacto SBOM agregado al workflow de PR #2; pendiente resultado alojado.
- Fase 0: parcial; base, plan y CI están publicados. Licencia, SAST y hardening de supply chain siguen abiertos.

## Fase 1

- Implementación: SQLite nativo/migración v2, tenant/proyecto, key digest/revocación, mailboxes, cola SQLite con leases/backpressure/retry, captura local, REST, SDK, CLI, receptor SMTP solo loopback.
- Pruebas: `npm test` → 10/10 aprobadas. Incluye migración de esquema anterior, restart, idempotencia, lease vencido, worker, límite/agotamiento de retry, relay rechazado, límite MIME, persistencia SMTP antes de 250 y aislamiento de mailbox entre proyectos.
- Sintaxis: `npm run check` → aprobado para runtime, cliente, CLI y prueba.
- CLI: `init` crea tenant/proyecto/mailbox/key y `doctor` reconoce el runtime. `start` inicia HTTP + SMTP loopback + worker.
- `npm audit --audit-level=high` → 0 vulnerabilidades reportadas.
- SBOM local `npm sbom --sbom-format=cyclonedx` → CycloneDX 1.5 con 15 componentes.
- Empaquetado e instalación limpia del tarball con dependencias → instala 16 paquetes; smoke E2E `queued → captured_local`.
- Fase 1: gate local aprobado para este alcance; PR #2 todavía pendiente de CI alojado. Adjuntos/BlobStorage separado, cifrado de mensajes/keys, controles de cuotas avanzados y CLI de backup/restore quedan abiertos y no se presentan como implementados.
- `node:sqlite` emite `ExperimentalWarning` en Node 22.22.2.

## Comandos ejecutados hasta ahora

- `node --version` → `v22.22.2`
- `npm --version` → `10.9.7`
- `pnpm --version` → `12.11.2`
- Import de `node:sqlite` con memoria → disponible; Node emitió `ExperimentalWarning`.
- PR #1 → 3/3 jobs CI verdes en Node 22/24/26 y mergeado.
- `npm ci --ignore-scripts --offline` → exit 0, instala lockfile.
- `npm test` → 10/10 pass, duración observada 767 ms (loopback local permitido).
- `npm run check` → exit 0.
- `npm_config_cache=/tmp/postry-npm-cache npm run pack:check` → exit 0, 34 archivos en el tarball.
- `npm audit --audit-level=high` → 0 vulnerabilidades.
- `npm sbom --sbom-format=cyclonedx` → CycloneDX 1.5, 15 componentes.
- `npm pack` + `npm install --offline` en prefijo temporal → instala Postry + dependencias y captura `queued → captured_local`.
- `node bin/postry.js init` → crea tenant, proyecto, mailbox y API key; salida sensible quedó en `/tmp` y se eliminó sin imprimirla.

## Reanudación

Desde la raíz, seguir en `feat/phase-1-durable-queue`, correr los gates y abrir PR #2. No iniciar fase 2 hasta que su CI alojado esté verde y el PR se fusione. No activar SMTP público: fase 2 debe empezar solo con análisis de infraestructura y pruebas locales.
