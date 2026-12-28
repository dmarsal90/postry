# Matriz de controles

Commit `334964d54c127eae773303a9f1f87dc9466a26f5`. Indicadores de auditoría; **no es certificación ni declaración de conformidad** (ISO 27001, ISO 5055, ASVS). Los capítulos ASVS son referencia temática, sin mapeo requisito a requisito.

| Control | Referencia | Estado | Hallazgos |
|---|---|---|---|
| Autenticación API | ASVS V6 | Parcial | 028 |
| Autorización y aislamiento | ASVS V8, ISO 27001 A.8.3, CWE-862/863 | Falla | 004, 005 |
| Autenticidad de correo | RFC 7208/6376/7489 | Falla | 001-003, 010-014 |
| Validación de entradas | ASVS V2, CWE-20 | Parcial | 009, 020, 040 |
| Inyección | OWASP A03, CWE-89/93/79 | Sin hallazgo en lo probado | - |
| SSRF | OWASP A10, CWE-918 | Falla | 019 |
| Disponibilidad y abuso | CWE-400/770 | Falla | 008, 018, 022, 023 |
| Criptografía y datos en reposo | ISO 27001 A.8.24 | No implementado | 027 |
| Retención y borrado | ISO 27001 A.8.10 | No implementado | 026 |
| Backup y restauración | ISO 27001 A.8.13 | Parcial | 034 |
| Registro sin secretos | ISO 27001 A.8.15 | Cumple en lo revisado (no hay logging de cuerpos ni claves); sin auditoría de eventos de seguridad | - |
| Desarrollo seguro / SAST | ISO 27001 A.8.28, SSDF PW.7 | Sin evidencia en CI | 037 |
| Cadena de suministro | SSDF PS.3, PW.4 | Parcial | 036, 039 |
| Licenciamiento | ISO 27001 A.5.32 | Falla | 038 |
| ISO 5055 Security | indicador | Falla | 001-005 |
| ISO 5055 Reliability | indicador | Falla | 006-008, 015-017, 046 |
| ISO 5055 Performance | indicador | Débil | 024, 025 |
| ISO 5055 Maintainability | indicador | Débil | 042 |
