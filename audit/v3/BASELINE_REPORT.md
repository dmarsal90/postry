# Línea base V3

Fecha: 2026-12-26. Punto de partida: checkpoint `2aef0b8` (cambios de Codex V1+V2 y evidencias), rama `remediation/v3`. Se excluyó del checkpoint `base/` (copia desechable de 334964d usada por una prueba V2). `audit/` y `audit/v2/` no se modificaron.

## Resultados antes de tocar código (Node 22 en contenedor, PostgreSQL 17.12, sin red externa)

| Suite | Resultado | Evidencia |
|---|---|---|
| Producto | 34 pass, 0 fail, 1 skip (STARTTLS sin openssl) | evidence/baseline-suite.log |
| Auditoría V1 | 37/37 | evidence/baseline-v1.log |
| Auditoría V2 | 50/51 (POSTRY-019, MX 127.0.0.1) | evidence/baseline-v2.log |
| DKIM V3 contra implementaciones externas | 33 pass, 24 fail | evidence/baseline-v3-dkim-before.log |

## Observaciones

- Las suites en verde no reflejaban el estado real: el skip de STARTTLS ocultaba una prueba de DSN rota, y el DKIM solo se validaba contra sí mismo.
- `docs/remediation/v2` de Codex estaba incompleto (57 de 59 marcados NOT_FIXED) y no se ha tomado como evidencia.
