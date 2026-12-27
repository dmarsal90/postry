# Estado de Postry

Actualizado: 2026-12-27

## Veredicto vigente

`NOT_READY`. Remediación interna V5 en la rama `fix/internal-remediation-v5`, sin merge, push, despliegue ni publicación. Pendiente: licencia, revisión humana independiente, CI remoto con CodeQL, SMTP público, entregabilidad y proveedores. Detalle en [`audit/v5/RELEASE_VERDICT.md`](../audit/v5/RELEASE_VERDICT.md).

## Gate V5 ejecutado

| Comando | Resultado |
|---|---|
| `npm test` (Node 22.22.2, sin PostgreSQL) | 34 PASS, 0 FAIL, 9 SKIP |
| `npm test` con PostgreSQL 17.12, Node 22.13.0 / 22 / 24 / 26 | 43 PASS, 0 FAIL, 0 SKIP |
| `node --test 'audit/v3/tests/*.audit.mjs'` | 163 PASS |
| `node --test 'audit/v5/tests/*.audit.mjs'` | 49 PASS |
| `node --test 'audit/tests/*.audit.mjs'` / `'audit/v2/tests/*.audit.mjs'` | 34/3 y 49/2 (fallos históricos explicados) |
| `npm run check` | PASS; 0 errores ESLint |
| `npm run pack:check` | PASS, 71 archivos |

Resultados completos: [`audit/v5/TEST_RESULTS.md`](../audit/v5/TEST_RESULTS.md). Estados anteriores: `audit/v3/`, `audit/v4/` y el historial de git.
