# V4 — auditoría independiente inicial

Fecha: 2026-12-26  
Árbol: HEAD `2aef0b88bbeb084436b058b1bd87aea885e09fec` más el diff V3 sin commit, en `fix/independent-security-audit-v4`.

## Alcance y método

Se revisaron íntegramente los informes de auditoría V1, V2 y V3, los inventarios JSON, los planes, reportes de regresión, pruebas y evidencias presentes. Se contrastaron los resúmenes V3 con el código, las pruebas intactas y las ejecuciones locales. Se consultó el texto normativo de RFC 6376 §3.4 y §3.7. No se modificó código ni las suites/evidencias originales.

El inventario conserva **81 hallazgos históricos** (46 V1 + 13 V2 + 22 V3) y agrega tres hallazgos V4. Los IDs de procedencia se conservan aunque algunas causas se solapen. La revisión reejecutó V1/V2/V3 y contrastó los estados V3; los estados no validados por falta de PostgreSQL/CI quedan pendientes. El inventario por ID está en `MASTER_FINDINGS_STATUS.json`.

## Evidencia examinada

- V1: `audit/AUDIT_REPORT.md`, `audit/FINDINGS.json`, veredicto, resultados y `audit/tests/`.
- V2: resumen, informe completo, inventario anterior, hallazgos nuevos, plan, regresiones, revisión ESLint Security, veredicto, resultados, pruebas y evidencias.
- V3: handoff, veredicto, master status, informe, remediación, análisis de causa raíz, mutaciones, regresiones, resultados, hallazgos nuevos, pruebas y evidencias.
- RFC 6376: reglas de canonicalización de cuerpo y cálculo de hash de `DKIM-Signature`.

## Cinco fallos históricos de V1/V2

### Tres fixtures DKIM

**Conclusión independiente: las tres pruebas son inválidas como vectores DKIM**, no porque el comportamiento conforme de Postry sea incorrecto. Los helpers V1 y V2 incluyen `CRLF` terminal de la cabecera `DKIM-Signature` en el dato firmado. RFC 6376 §3.7 requiere calcular esa cabecera sin su CRLF terminal, y vaciar el valor de `b=` antes de canonicalizar. Esta diferencia aplica a V1 POSTRY-013, V1 POSTRY-014 y V2-005 (caso `h=` con espacios). El caso V2-005 simple/simple separado no agrega ese CRLF y sí pasa.

La corrección V3 sí aporta cobertura equivalente: `audit/v3/tests/corrected.audit.mjs` crea para cada caso un vector conforme que pasa tanto Postry como mailauth, además de generar la variante antigua con CRLF que ambos rechazan. `audit/v3/tests/dkim.audit.mjs` cubre cruces Postry↔mailauth en las cuatro combinaciones de canonicalización, varios cuerpos, y firma Nodemailer→Postry. Por tanto, las pruebas viejas pueden marcarse `superseded` en una matriz V4 solo si estas pruebas actuales pasan en la ejecución V4 final.

RFC consultado: [RFC 6376 §§3.4 y 3.7](https://www.rfc-editor.org/rfc/rfc6376). En particular, relaxed body canonicalization de un cuerpo vacío tiene longitud cero; simple canonicalization lo transforma en un CRLF. El CRLF terminal se omite solo al calcular la cabecera de firma; esto no significa eliminar el CRLF de las otras cabeceras firmadas.

### Entrega directa a loopback

V2 POSTRY-029 intenta probar persistencia enviando a `127.0.0.1` sin opt-in. El transporte está diseñado para bloquear MX privados por defecto como control SSRF. El resultado esperado no es compatible con esa política. V3 `corrected.audit.mjs` repite la prueba con `allowPrivateMx: true`; V3 `delivery.audit.mjs` y `resilience.audit.mjs` agregan pruebas de entrega incierta, persistencia y reinicio. En el entorno V4 la nueva prueba corregida debe aprobar con loopback autorizado.

### Expectativa de conflicto y oráculo de existencia

V1 POSTRY-004 espera HTTP 409 para el intento de un tenant de reservar una dirección propiedad de otro tenant. V2 V2-020 cambió deliberadamente el contrato a 403 uniforme para no revelar si la dirección existe. La otra prueba V1 POSTRY-004 comprueba el impacto relevante y confirma que el alias de la víctima aún recibe SMTP. La cobertura equivalente de V3 incluye creación desde tenant ajeno y respuesta uniforme; la segunda prueba de aislamiento V1 también debe aprobar.

## Primeras ejecuciones observadas

La primera invocación en el sandbox ordinario falló por `EPERM` al crear sockets loopback y no se interpreta como defecto del producto. La repetición autorizada de `npm test` reportó 34 PASS, 0 FAIL, 9 SKIP en la ejecución final posterior a pe2: ocho son PostgreSQL sin servidor y uno es un gate que solo se exige en CI. El baseline inicial anterior a las regresiones V4 tenía 6 SKIP. Las suites completas están guardadas en `audit/v4/evidence/`.

Resultados V1/V2 ya visibles:

- V1: 27 PASS, 3 FAIL, 7 SKIP. Los 3 FAIL son dos fixtures DKIM no conformes y V1 POSTRY-004 que espera 409 en lugar del 403 uniforme.
- V2: 38 PASS, 2 FAIL, 11 SKIP. Los 2 FAIL son V2 POSTRY-029 sin opt-in para loopback y V2-005 con CRLF terminal incorporado al hash. Los 11 SKIP son dependencias PostgreSQL no configuradas.
- V3: 137 PASS, 0 FAIL, 26 SKIP. La cifra V3 histórica 163/163 no se reprodujo como ejecución de 163 tests activos: el test runner contó 26 omitidos por falta de PostgreSQL. Las pruebas locales ejecutadas pasaron.

Los fallos no justifican cerrar una auditoría: deben quedar trazados como `superseded` con las pruebas actuales equivalentes y sus resultados. Los skip de PostgreSQL permanecen como gates sin verificar, no como PASS.

## Mutación superviviente declarada por V3

V3 declara superviviente `smtp-uncertain-to-next-mx` como semánticamente equivalente, porque el error lleva `retryable: false`. La equivalencia se apoya en que la segunda condición del bucle evita seguir al MX siguiente, pero la mutación solo puede considerarse inocua si el estado y los intentos observables son iguales y las pruebas comprueban número de conexiones/entregas y persistencia. La prueba V3 de transporte comprueba una sola DATA y otra prueba comprueba una sola conexión. El mutante se verificó en una copia desechable; resultado y evidencia están en `MUTATION_TEST_RESULTS.md`.

## Riesgos confirmados por el propio traspaso V3

En el baseline quedaron bajo revisión cuota PostgreSQL, transacción durante webhook y AAD sin contexto. V4 implementó mitigaciones para esos tres: cuota serializada y bytes cifrados, lease webhook fuera de la transacción, y AAD tenant/proyecto/tabla/fila/campo. Las rutas PostgreSQL siguen pendientes; la cuota no incluye el total de mensajes salientes. También se mantienen como límites metadatos en claro, ausencia de antimalware/suppression y revisión adicional de TLS/rate limits HTTP. Las notas `shortcut:` de paginación por timestamp y cuota PostgreSQL concurrente no se aceptan como riesgos aprobados por el propietario.

## Evaluación inicial

El V3 veredicto `NOT_READY` es coherente con lo observado: no hay commit del candidato, la validación PostgreSQL no está disponible, y POSTRY-041/042 permanecen parciales. Los conteos de herramientas de V3 (por ejemplo, cero resultados de Semgrep) no prueban ausencia de defectos.

## Conclusión de V4

El inventario V4 final conserva 81 IDs históricos y agrega tres hallazgos V4: 48 `FIXED_VERIFIED`, 1 `FALSE_POSITIVE_VERIFIED`, 30 `PENDING_EXTERNAL_VALIDATION`, 1 `PENDING_LEGAL_APPROVAL` y 4 `NOT_FIXED`. Los gates de arquitectura, documentación, advertencias SAST y validación PostgreSQL mantienen `NOT_READY`. POSTRY-030 sí se revalidó con smoke de SDK/CLI del tarball; la instalación npm limpia sigue pendiente. La cuota, el dispatcher webhook y AAD contextual `pe2` tienen correcciones y pruebas preparadas; sus rutas PostgreSQL no se pudieron ejecutar. Ver `MASTER_FINDINGS_STATUS.json`, `REMEDIATION_REPORT.md` y `RELEASE_VERDICT.md`.
