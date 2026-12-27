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

## Estado actual V4

`.github/workflows/ci.yml` configura jobs CodeQL `javascript-typescript` con `security-extended`, Semgrep CE `1.190.0` con `p/security-audit` y `p/nodejs`, y Gitleaks `v8.30.1` sobre el historial. Se ejecutan en pull request, push y `workflow_dispatch`. Esta sesión no pudo ejecutar CI remoto; las herramientas locales Semgrep, CodeQL, Gitleaks y PostgreSQL no están disponibles. Por tanto, el gate está configurado pero no verificado sobre el candidato V4. ESLint Security corre localmente con cero errores y 86 advertencias aún sin clasificación individual. Ver `audit/v4/SECURITY_EVIDENCE.md`.

Un reporte de auditoría debe incluir la identidad del candidato, alcance revisado, reglas, hallazgos, resultados, limitaciones y riesgos residuales. No sustituye la ejecución de CodeQL/Semgrep/Gitleaks.
