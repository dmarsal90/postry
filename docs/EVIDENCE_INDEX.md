# Índice de evidencias

| Evidencia | Ruta/artefacto | Resultado conocido | Alcance |
|---|---|---|---|
| Unit/integration local | `npm test` | 16/16 aprobadas | migración, SQLite, SMTP entre instancias, STARTTLS, DKIM/SPF/DMARC, DSN, retry/restart, open relay, tenant/domain y webhooks |
| Parseo JS | `npm run check` | pasa | runtime, cliente, CLI, módulos SMTP/auth y tests |
| Empaquetado | `npm_config_cache=/tmp/postry-npm-cache npm run pack:check` | pasa, 41 archivos | dry-run, no publicación; caché predeterminado read-only |
| Instalación tarball | `/tmp/postry-0.1.0.tgz` en prefijo limpio offline | instala 16 paquetes; flujo `queued → captured_local` | Node 22.22.2 |
| npm audit | `npm audit --audit-level=high` | 0 vulnerabilidades | advisories consultados en registro npm |
| SBOM | `npm sbom --sbom-format=cyclonedx` | CycloneDX 1.5, 15 componentes | generación local; artifact workflow pendiente de PR #2 |
| CI remoto | PR #1, workflow run 51828608823 | Node 22, 24, 26: 3/3 success | [PR #1](https://github.com/dmarsal90/postry/pull/1) |
| `node:sqlite` en Node 22 | comando de import y suite | disponible, warning experimental | Node 22.22.2 local |
| Disponibilidad del nombre npm | consulta npm | no verificada: DNS `EAI_AGAIN` | no publicar |
| Licencias transitivas/SAST | pendiente | no evaluado completamente | dependencias declaradas; revisar antes de release |

No se midió cobertura, rendimiento ni conformidad.
