# Estado de implementación

Actualizado: 2026-12-25

## Checkpoint

Repositorio inicialmente vacío. La primera escritura de `.git` falló por permisos; tras autorizar la ampliación restringida se creó `feat/postry-engine-v0` y el commit inicial `6a3ba5e`. No se sobrescribió contenido previo. El registro npm no resolvió DNS (`EAI_AGAIN`), así que se evita añadir dependencias no descargables.

## GitHub y CI

- Se añadió `.github/workflows/ci.yml`: pull requests y push a `main`, Node 22/24/26, `npm ci`, sintaxis, suite y empaquetado; acciones referenciadas por SHA.
- Localmente, `npm ci --ignore-scripts --offline`, `npm test` (5/5), `npm run check` y `npm pack --dry-run` pasan con caché npm temporal y loopback permitido.
- CI alojado aún no ejecutado: `dmarsal90/postry` responde 404 y no existe un repo remoto Postry accesible. La integración GitHub disponible permite lectura, pero no creación de repositorios. `gh auth status` informa que la credencial local está inválida. No se creó repo, rama remota ni PR.
- Para seguir, reautenticar la CLI con `gh auth login -h github.com`; después se podrá crear `dmarsal90/postry` como público, publicar la rama inicial y abrir PR. El merge esperará al CI alojado verde.

## Fase 0

- [x] Inspección de estructura, git y versiones locales.
- [x] ADR de runtime y persistencia.
- [x] Plan, riesgos, arquitectura inicial, guías y criterios de salida.
- [x] Paquete sin dependencias externas, lockfile y dry-run de empaquetado.
- [ ] TypeScript/dependencias externas; bloqueado por DNS npm, así que el prototipo usa ESM JavaScript nativo.
- [ ] SAST/SCA/SBOM; no configurados aún.
- [x] Workflow CI básico agregado; pendiente ejecutar en GitHub.
- Fase 0: parcial. El árbol y toolchain local funcionan; CI alojado, decisión de licencia, SCA/SBOM y rama Git quedan abiertos.

## Fase 1

- Implementación inicial: SQLite nativo, CRUD mínimo de tenant/proyecto/buzón, API key digest, captura local idempotente, API loopback, SDK y CLI.
- Pruebas: `npm test` → 5/5 aprobadas. Incluye verificación de digest de clave, persistencia tras cerrar/reabrir SQLite, idempotencia/conflicto, revocación, aislamiento por proyecto, CRLF/tamaño, y send/list E2E HTTP en loopback.
- Sintaxis: `npm run check` → aprobado para runtime, cliente, CLI y prueba.
- Empaquetado: `npm_config_cache=/tmp/postry-npm-cache npm run pack:check` → aprobado; `npm pack` creó `/tmp/postry-0.1.0.tgz`.
- Instalación limpia: `npm install --prefix <tmp> --offline /tmp/postry-0.1.0.tgz` → instaló 1 paquete; importó `postry`, creó proyecto/clave y capturó mensaje (`captured_local`); `postry doctor` reportó Node `v22.22.2`, SQLite disponible.
- Gate: parcial, no cerrado. No hay SMTP local, leases/worker recuperable, adjuntos, cifrado de claves/cuerpos, tests de caída/backpressure ni CLI completo de administración.
- `node:sqlite` emite `ExperimentalWarning` en Node 22.22.2.

## Comandos ejecutados hasta ahora

- `node --version` → `v22.22.2`
- `npm --version` → `10.9.7`
- `pnpm --version` → `12.11.2`
- Import de `node:sqlite` con memoria → disponible; Node emitió `ExperimentalWarning`.
- `npm view typescript version --fetch-retries=0 --fetch-timeout=20000` → `EAI_AGAIN registry.npmjs.org`.
- `git switch -c feat/postry-engine-v0` → creó la rama después de permitir escritura limitada en `.git`.
- `git commit -m "feat: bootstrap Postry local mail engine"` → commit inicial `6a3ba5e`.
- GitHub `GET dmarsal90/postry` → 404; GitHub CLI credencial local inválida.
- Workflow CI agregado, pero sin ejecución alojada porque aún no hay repositorio remoto accesible ni credencial CLI válida.
- `npm test` (con loopback permitido) → 5/5 pass; duración observada 221 ms.
- `npm run check` → exit 0.
- `npm_config_cache=/tmp/postry-npm-cache npm run pack:check` → exit 0, 33 archivos incluidos en el último dry-run. El caché npm predeterminado es de solo lectura aquí.
- Empaquetado e instalación tarball limpia en `/tmp` → exit 0, sin paquetes transitivos; smoke capture `captured_local` y comprobación final de import + SQLite correctas.

## Reanudación

Desde la raíz, mantener Node >=22.13, ejecutar `npm test`, `npm run check` y `npm run pack:check`. Para probar HTTP, el proceso de test necesita loopback permitido por el entorno. Completar SMTP local de prueba, worker con lease/recuperación, CLI de gestión y negativos restantes antes de marcar el gate de fase 1 como aprobado.
