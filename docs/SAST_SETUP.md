# Montaje del gate SAST

La revisión de una persona o de otro agente de código aporta observaciones independientes, pero no sustituye SAST. SAST ejecuta reglas automatizadas sobre el código fuente y deja evidencia repetible en cada cambio.

## Opción recomendada para este repositorio

Usar CodeQL para JavaScript en GitHub Actions si el repositorio y el plan de GitHub tienen code scanning disponible. El proyecto ya usa Actions. Activar el análisis avanzado para `javascript-typescript` y ejecutar en pull requests, push a `main` y con frecuencia semanal. Configurar permisos mínimos (`contents: read`, `security-events: write`, `actions: read`), fijar las acciones por SHA y no exponer secretos al job.

Si CodeQL no está disponible en el plan o la cuenta, usar Semgrep Community Edition desde CI, sin enviar el código a un servicio alojado. Fijar la versión de la herramienta, ejecutar reglas abiertas de seguridad para JavaScript/Node y conservar SARIF como artefacto.

## Criterios de aceptación

1. El escaneo cubre el código propio de `src/`, `bin/` y `dashboard/`; se registran explícitamente exclusiones como `node_modules/`.
2. Corre automáticamente en cada pull request y push a `main`; una ejecución programada evita que la rama quede sin análisis.
3. El resultado queda asociado al commit y se conserva como alerta de code scanning o artifact SARIF.
4. El gate falla ante hallazgos críticos/altos nuevos. Cada falso positivo o excepción tiene ruta, regla, motivo y revisión; no se silencian categorías enteras.
5. Un responsable triagea cada hallazgo y registra correcciones o aceptación de riesgo antes de cerrar fase 6.
6. La primera ejecución se considera baseline. SAST no se declara aprobado hasta que haya una ejecución real sobre el commit candidato, con resultados revisados.

## Estado actual

Este documento define la configuración esperada; no se instaló ni ejecutó un SAST. El entorno local no tiene CodeQL CLI ni Semgrep. Un reporte de Code/Codex puede servir como revisión independiente cuando incluya el hash del commit, alcance revisado, hallazgos y resultado, pero no satisface este gate automatizado.
