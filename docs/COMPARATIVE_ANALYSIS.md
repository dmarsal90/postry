# Análisis comparativo

Fecha de evaluación de este documento: 2026-12-25. Referencia indicada por el prompt: Nextmail Engine (`https://nextmail.sh/engine`). No se consultó el servicio durante este incremento; por tanto, sus características actuales y cualquier comparación funcional quedan **sin verificar**. La descripción inicial del prompt es contexto del solicitante, no evidencia independiente.

| Área | Postry actual | Referencia Nextmail | Evidencia |
|---|---|---|---|
| Captura local | SQLite y API loopback implementados/testeados | no verificado | pruebas Postry locales |
| SMTP propio y recepción | funcional local: SMTP/STARTTLS, directo por MX y auth de dominio | interoperabilidad pública y entregabilidad real pendientes | staging requerido |
| Inbox/drafts/roles | no implementados | no verificado | backlog |
| Rendimiento/entregabilidad | no medidos | no verificado | sin benchmark ni envío real |

Actualizar solo con páginas fechadas y pruebas reproducibles propias.
