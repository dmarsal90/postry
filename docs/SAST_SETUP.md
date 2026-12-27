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

## Estado actual V5

`.github/workflows/ci.yml` configura CodeQL (`security-extended`), Semgrep CE (`p/security-audit`, `p/nodejs`) y Gitleaks sobre el historial. En local se ejecutaron Semgrep (sin hallazgos), Gitleaks (sin secretos) y ESLint Security (cada aviso clasificado en `audit/v5/ESLINT_SECURITY_REVIEW.md`). CodeQL no se ejecutó: no hay CLI local y su licencia no cubre código privativo sin GitHub Advanced Security. El workflow no se ha ejecutado sobre el candidato.

Un reporte de auditoría debe incluir la identidad del candidato, alcance revisado, reglas, hallazgos, resultados, limitaciones y riesgos residuales. No sustituye la ejecución de CodeQL/Semgrep/Gitleaks.
