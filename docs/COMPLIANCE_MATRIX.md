# Matriz de controles

Actualizado: 2026-12-27 · candidato V5 (identidad en [`audit/v5/CANDIDATE_ID.txt`](../audit/v5/CANDIDATE_ID.txt)).

Registra controles de ingeniería y su evidencia. **No es certificación ni declaración de conformidad** con ISO/IEC 27001:2022, ISO/IEC 5055:2021, OWASP ASVS 5.0 o NIST SSDF, y los capítulos citados son orientativos. Veredicto: ver [`audit/v5/RELEASE_VERDICT.md`](../audit/v5/RELEASE_VERDICT.md).

| Área | Referencia | Estado | Evidencia / límite |
|---|---|---|---|
| Autenticación de API | ASVS V6 | Parcial | Claves con hash, permisos, expiración, rotación. Sin MFA ni rate limiting HTTP |
| Autorización y aislamiento | ASVS V8, CWE-862/863 | Implementado | Contrato de aislamiento en ambos backends; falta revisión humana |
| SPF / DKIM / DMARC | RFC 7208, 6376, 7489 | Implementado | Regresiones locales y `mailauth`; DNS y MTAs reales sin probar |
| Validación y disponibilidad | ASVS V2/V16, CWE-400 | Implementado | Límites, fuzzing acotado, tiempos de expresiones |
| SSRF en entrega MX | CWE-918 | Implementado | Solo destinos públicos, IP fijada |
| Cifrado y retención | ISO 27001 A.8.10/A.8.24 | Parcial | Cifrado optativo y `purge`; metadatos en claro, sin retención automática |
| Backup y restore | ISO 27001 A.8.13 | Parcial | Solo SQLite, con checksum; sin backup remoto ni RPO/RTO |
| Calidad de código | ISO 5055 | Parcial | Complejidad ≤ 20 con gate, duplicación medida, typecheck; sin análisis 5055 formal |
| SAST | SSDF PW.7 | Parcial | ESLint Security y Semgrep locales; CodeQL no ejecutado |
| Secretos | ISO 27001 A.8.12 | Implementado | Gitleaks sobre árbol e historial |
| Supply chain | SSDF PS.3/PW.4 | Parcial | Lockfile, `npm audit`, SBOM, licencias; sin provenance |
| Licencia | ISO 27001 A.5.32 | Pendiente legal | `UNLICENSED`, `private: true` |
| Interoperabilidad y entregabilidad | SMTP/DNS/TLS | Pendiente externo | Sin staging público ni correo real |
