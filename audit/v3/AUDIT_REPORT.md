# Auditoría V3

Fecha: 2026-12-26. Alcance: código, pruebas, empaquetado y documentación del árbol en `remediation/v3`. Revisión estática, pruebas locales aisladas, contraste con mailauth/Nodemailer, mutación y fuzzing acotado. No se envió correo real ni se contactó infraestructura de terceros. No es una certificación ni garantiza ausencia de vulnerabilidades.

Veredicto: ver [RELEASE_VERDICT.md](RELEASE_VERDICT.md).

## Los 59 hallazgos anteriores

1 ACCEPTED, 53 FIXED_VERIFIED, 1 OUT_OF_SCOPE, 2 PARTIAL, 2 PENDING_EXTERNAL.

| ID | Sev. | Estado V3 | Evidencia |
|---|---|---|---|
| POSTRY-001 | HIGH | FIXED_VERIFIED | Corrección previa comprobada de nuevo: pruebas V1/V2 en verde sobre el árbol final (035/036 por inspección de .gitignore y npm pack). |
| POSTRY-002 | HIGH | FIXED_VERIFIED | Corrección previa comprobada de nuevo: pruebas V1/V2 en verde sobre el árbol final (035/036 por inspección de .gitignore y npm pack). |
| POSTRY-003 | HIGH | FIXED_VERIFIED | Corrección previa comprobada de nuevo: pruebas V1/V2 en verde sobre el árbol final (035/036 por inspección de .gitignore y npm pack). |
| POSTRY-004 | HIGH | FIXED_VERIFIED | La segunda prueba V1-004 (el alias de la víctima sigue recibiendo) pasa. La primera espera 409 y ahora responde 403 por V2-020. |
| POSTRY-005 | HIGH | FIXED_VERIFIED | V1/V2 y access.audit: dominio verificado obligatorio, revalidación y bypass .test solo en captura. |
| POSTRY-008 | HIGH | FIXED_VERIFIED | V1/V2 en verde. |
| POSTRY-038 | HIGH | PENDING_EXTERNAL | Licencia sin aprobación legal; el paquete sigue private/UNLICENSED. |
| POSTRY-046 | HIGH | FIXED_VERIFIED | Corrección previa; lógica de entrega unificada en src/delivery.js y cubierta por delivery.audit y resilience.audit. |
| POSTRY-009 | MEDIUM | FIXED_VERIFIED | Corrección previa comprobada de nuevo: pruebas V1/V2 en verde sobre el árbol final (035/036 por inspección de .gitignore y npm pack). |
| POSTRY-036 | MEDIUM | FIXED_VERIFIED | Corrección previa comprobada de nuevo: pruebas V1/V2 en verde sobre el árbol final (035/036 por inspección de .gitignore y npm pack). |
| POSTRY-037 | MEDIUM | PENDING_EXTERNAL | CI/CodeQL nunca ejecutados sobre este contenido (no hay push autorizado). |
| POSTRY-006 | MEDIUM | FIXED_VERIFIED | Corrección previa; lógica de entrega unificada en src/delivery.js y cubierta por delivery.audit y resilience.audit. |
| POSTRY-007 | MEDIUM | FIXED_VERIFIED | Corrección previa; lógica de entrega unificada en src/delivery.js y cubierta por delivery.audit y resilience.audit. |
| POSTRY-010 | MEDIUM | FIXED_VERIFIED | Corrección previa comprobada de nuevo: pruebas V1/V2 en verde sobre el árbol final (035/036 por inspección de .gitignore y npm pack). |
| POSTRY-011 | MEDIUM | FIXED_VERIFIED | V1/V2 en verde; DKIM comprobado además contra mailauth. |
| POSTRY-013 | MEDIUM | FIXED_VERIFIED | DKIM corregido en V3 (dkim.audit contra mailauth y Nodemailer). Las pruebas V1 originales fallan porque firman DKIM-Signature con CRLF final, que mailauth también rechaza: ver corrected.audit. |
| POSTRY-014 | MEDIUM | FIXED_VERIFIED | DKIM corregido en V3 (dkim.audit contra mailauth y Nodemailer). Las pruebas V1 originales fallan porque firman DKIM-Signature con CRLF final, que mailauth también rechaza: ver corrected.audit. |
| POSTRY-015 | MEDIUM | FIXED_VERIFIED | Corrección previa comprobada de nuevo: pruebas V1/V2 en verde sobre el árbol final (035/036 por inspección de .gitignore y npm pack). |
| POSTRY-016 | MEDIUM | FIXED_VERIFIED | partial_bounce y rebote permanente en ambos backends (delivery.audit). |
| POSTRY-017 | MEDIUM | FIXED_VERIFIED | V1/V2 en verde. |
| POSTRY-018 | MEDIUM | FIXED_VERIFIED | Corrección previa comprobada de nuevo: pruebas V1/V2 en verde sobre el árbol final (035/036 por inspección de .gitignore y npm pack). |
| POSTRY-019 | MEDIUM | FIXED_VERIFIED | Lista de bloqueo completada, IP fijada, sin puerta trasera de loopback (transport.audit). |
| POSTRY-020 | MEDIUM | FIXED_VERIFIED | V1/V2 en verde; DKIM comprobado además contra mailauth. |
| POSTRY-021 | MEDIUM | FIXED_VERIFIED | DSN autenticado con token HMAC por mensaje en ambos backends (delivery.audit, gaps.audit). PostgreSQL ignoraba los DSN hasta V3-022. |
| POSTRY-022 | MEDIUM | FIXED_VERIFIED | Corrección previa comprobada de nuevo: pruebas V1/V2 en verde sobre el árbol final (035/036 por inspección de .gitignore y npm pack). |
| POSTRY-023 | MEDIUM | FIXED_VERIFIED | Tope de conexiones por IP, cuota de almacenamiento y límites por proyecto (access.audit). |
| POSTRY-029 | MEDIUM | FIXED_VERIFIED | Seguía abierto: modo directo reenviaba y el CHECK de PostgreSQL rechazaba delivery_uncertain. Estado resoluble y probado con SIGKILL. |
| POSTRY-030 | MEDIUM | FIXED_VERIFIED | Seguía parcial: la captura no llegaba a ningún buzón. README y ejemplo ejecutados desde el tarball. |
| POSTRY-024 | MEDIUM | FIXED_VERIFIED | El worker PostgreSQL drena hasta 50 trabajos por sondeo. |
| POSTRY-025 | MEDIUM | FIXED_VERIFIED | Corrección previa comprobada de nuevo: pruebas V1/V2 en verde sobre el árbol final (035/036 por inspección de .gitignore y npm pack). |
| POSTRY-026 | MEDIUM | FIXED_VERIFIED | Borrado, purge y paginación por before en ambos backends. La retención no es automática. |
| POSTRY-027 | MEDIUM | FIXED_VERIFIED | Cifrado AES-256-GCM opcional de cuerpos/MIME con rotación; base y backup 0600. Direcciones y asuntos quedan en claro. |
| POSTRY-031 | MEDIUM | FIXED_VERIFIED | YAML tenía una clave duplicada. Rutas, estados y parámetros añadidos; la prueba comprueba que cada operación existe, no valida esquemas de respuesta. |
| POSTRY-035 | LOW | FIXED_VERIFIED | Corrección previa comprobada de nuevo: pruebas V1/V2 en verde sobre el árbol final (035/036 por inspección de .gitignore y npm pack). |
| POSTRY-012 | LOW | FIXED_VERIFIED | V1/V2 en verde; DKIM comprobado además contra mailauth. |
| POSTRY-028 | LOW | FIXED_VERIFIED | Permisos, expiración normalizada, rotación y CLI. |
| POSTRY-032 | LOW | FIXED_VERIFIED | Un trabajo cuyo lease vence en el último intento pasa a failed o delivery_uncertain. |
| POSTRY-033 | LOW | FIXED_VERIFIED | Migración SQLite 11; PostgreSQL con tabla de versiones, bloqueo consultivo y rechazo de esquema más nuevo. Las marcas v7/v8 vacías son históricas. |
| POSTRY-034 | LOW | FIXED_VERIFIED | restore verifica SHA-256 opcional y rechaza journals residuales. |
| POSTRY-039 | LOW | ACCEPTED | Nodemailer transitivo de mailparser/smtp-server, autorizado por el propietario. La prueba dkim.audit lo usa como verificador externo. |
| POSTRY-040 | LOW | FIXED_VERIFIED | Autenticación antes de leer el cuerpo; cuerpo no objeto responde 400. |
| POSTRY-041 | LOW | PARTIAL | Actualizados README, API, operación, seguridad, amenazas, riesgos y matriz. No se revisaron línea a línea COMPARATIVE_ANALYSIS, EVIDENCE_INDEX, DATA_SCHEMA, ARCHITECTURE ni STATUS histórico. |
| POSTRY-042 | LOW | PARTIAL | Paridad probada en ambos backends y lógica compartida (delivery, access, vault, webhook). Sin separación por capas, con duplicación SQL entre backends y sin tipos (.d.ts). Deuda interna abierta. |
| POSTRY-044 | LOW | FIXED_VERIFIED | Firma con marca de tiempo, verificador con ventana de 5 min y webhooks en PostgreSQL. Siguen limitados a loopback y un destino (decisión de alcance). |
| POSTRY-045 | LOW | FIXED_VERIFIED | Fallo en CI si falta PostgreSQL u openssl; el workflow ejecuta las regresiones V3 (el workflow no se ha ejecutado). |
| POSTRY-043 | INFO | OUT_OF_SCOPE | Funciones no implementadas; ahora declaradas en la matriz de capacidades del README. |
| V2-001 | HIGH | FIXED_VERIFIED | Comprobado con las pruebas V2 y V3. |
| V2-002 | HIGH | FIXED_VERIFIED | Comprobado con las pruebas V2 y V3. |
| V2-016 | HIGH | FIXED_VERIFIED | La corrección V2 no era interoperable en sangrías, cuerpo vacío y modo simple; rehecho contra mailauth. |
| V2-018 | HIGH | FIXED_VERIFIED | Comprobado con las pruebas V2 y V3. |
| V2-007 | MEDIUM | FIXED_VERIFIED | Comprobado con las pruebas V2 y V3. |
| V2-008 | MEDIUM | FIXED_VERIFIED | Comprobado con las pruebas V2 y V3. |
| V2-010 | MEDIUM | FIXED_VERIFIED | El código SMTPUTF8 de la corrección V2 era inalcanzable; reimplementado y probado. |
| V2-011 | MEDIUM | FIXED_VERIFIED | Comprobado con las pruebas V2 y V3. |
| V2-014 | MEDIUM | FIXED_VERIFIED | Comprobado con las pruebas V2 y V3. |
| V2-015 | LOW | FIXED_VERIFIED | Comprobado con las pruebas V2 y V3. |
| V2-019 | LOW | FIXED_VERIFIED | TypeError interno responde 500 sin mensaje. |
| V2-020 | LOW | FIXED_VERIFIED | Propiedad comprobada antes del registro global: 403 exista o no. |
| V2-021 | LOW | FIXED_VERIFIED | Revalidación diaria; se revoca tras 3 ausencias, los fallos DNS no cuentan. |

## Hallazgos nuevos

| ID | Sev. | Hallazgo | Prueba |
|---|---|---|---|
| V3-001 | HIGH | DKIM relaxed eliminaba el espacio inicial de líneas del cuerpo | dkim.audit |
| V3-002 | MEDIUM | DKIM relaxed: cuerpo vacío canonicalizado como CRLF | dkim.audit |
| V3-003 | HIGH | ReDoS cuadrático al recortar valores de cabecera al verificar DKIM (remoto) | dkim.audit |
| V3-004 | MEDIUM | DKIM aceptaba un CRLF final no conforme y desplegaba cabeceras en modo simple | dkim.audit |
| V3-005 | MEDIUM | DKIM sin oversigning de From, límite de firmas, tamaño mínimo de clave ni expiración x= | dkim.audit |
| V3-006 | MEDIUM | Huecos en la lista de IP bloqueadas y puerta trasera de loopback en el transporte | transport.audit |
| V3-007 | MEDIUM | Un 4xx/5xx definitivo tras DATA se marcaba como incierto | transport.audit |
| V3-008 | HIGH | PostgreSQL rechazaba delivery_uncertain en el CHECK y el mensaje se reenviaba | delivery.audit |
| V3-009 | MEDIUM | Sin forma de resolver una entrega incierta | delivery.audit |
| V3-010 | MEDIUM | El plazo de sesión SMTP era igual al de inactividad | transport.audit |
| V3-011 | MEDIUM | DSN falsificable; la comprobación de remitente nulo rompía la prueba de producto, oculta por un skip | delivery.audit, test/postry.test.js |
| V3-012 | MEDIUM | El barrido de ventana de reintentos rebotaba trabajos nunca intentados y sin eventos | delivery.audit |
| V3-013 | LOW | Entrega parcial limitada a 20 intentos en lugar del máximo configurado | delivery.audit |
| V3-014 | MEDIUM | maxClients subido a 100 sin tope por IP: un cliente ocupaba todas las conexiones | access.audit |
| V3-015 | MEDIUM | expiresAt comparado como texto: claves caducadas aceptadas | access.audit |
| V3-016 | MEDIUM | El bypass .test seguía activo con transporte SMTP real | access.audit |
| V3-017 | HIGH | ReDoS en el parser DSN: 1 MiB entrante bloqueaba el motor unos 50 s | fuzz.audit |
| V3-018 | MEDIUM | La captura local no entregaba a buzones locales (reapertura de POSTRY-030) | capture.audit |
| V3-019 | LOW | openapi.yaml inválido por clave duplicada | gaps.audit |
| V3-020 | LOW | chmod sobre directorios existentes y backup legible durante su creación | access.audit |
| V3-022 | MEDIUM | PostgreSQL no procesaba los rebotes asíncronos (DSN) | gaps.audit |
| V3-021 | LOW | Pruebas V1/V2 con firmas DKIM no conformes (defecto de la auditoría anterior) | corrected.audit |

## Herramientas

| Comprobación | Resultado |
|---|---|
| `npm run check` | correcto |
| ESLint security | 0 errores, 111 avisos (55 en src/bin/scripts). Las regex señaladas en src se revisaron y fuzzearon: sin backtracking superlineal tras corregir V3-017. Rutas de fichero: valores del operador. Object injection: índices internos o `Object.hasOwn`. |
| Semgrep CE 1.189.0 (CI fija 1.190.0), p/security-audit + p/nodejs | 0 resultados, 24 ficheros |
| Gitleaks 8.30.1 (árbol e historial, 27 commits) | sin fugas |
| `npm audit --audit-level=low` | 0 vulnerabilidades |
| SBOM CycloneDX y licencias (141 paquetes del lockfile) | generado / correcto |
| `tsc --checkJs` 5.9.3 | 166 avisos de inferencia sobre JavaScript sin tipos; revisados TS2554/2345/2322, sin defectos. No es un gate superado. |
| CodeQL | NOT_EXECUTED |

## Referencias de control

OWASP ASVS 5.0 (autenticación, autorización, entrada, criptografía), NIST SSDF (PW.7, PW.8, PS.3), ISO/IEC 5055 (fiabilidad, seguridad, rendimiento) e ISO/IEC 27001:2022 A.8 se usaron como guía. No se hizo una evaluación control a control y no se afirma conformidad.
