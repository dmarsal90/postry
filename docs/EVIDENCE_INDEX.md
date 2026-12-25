# Índice de evidencias

| Evidencia | Ruta/artefacto | Resultado conocido | Alcance |
|---|---|---|---|
| Unit/integration local | `npm test` | 5/5 pasan con loopback permitido | SQLite, claves, límites, REST, reinicio |
| Parseo JS | `npm run check` | pasa | runtime, cliente, CLI y test; solo sintaxis |
| Empaquetado | `npm_config_cache=/tmp/postry-npm-cache npm run pack:check` | pasa, 33 archivos listados | dry-run, no publicación; caché predeterminado read-only |
| Instalación tarball | `/tmp/postry-0.1.0.tgz` en prefijo limpio offline | instala 1 paquete, importa fachada y captura `captured_local` | Node 22.22.2, sin dependencias transitivas |
| `node:sqlite` en Node 22 | comando de import y suite | disponible, warning experimental | Node 22.22.2 local |
| Disponibilidad del nombre npm | consulta npm | no verificada: DNS `EAI_AGAIN` | no publicar |
| Licencias/transitivas/SCA/SBOM | pendiente | no evaluado | no hay dependencias runtime externas |

No se midió cobertura, rendimiento ni conformidad.
