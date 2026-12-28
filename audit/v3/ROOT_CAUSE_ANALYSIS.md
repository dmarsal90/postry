# Análisis de causa raíz

| Causa | Hallazgos | Corrección estructural | Prevención |
|---|---|---|---|
| Protocolo validado solo contra la propia implementación: ambos lados compartían el error | V3-001, 002, 004, 021, V2-016 | Canonicalización reescrita según RFC 6376 | dkim.audit cruza con mailauth y Nodemailer |
| Regex con dos tramos abiertos sobre entrada remota | V3-003, 017, V2-002 | Recorrido lineal / comprobación por líneas | fuzz.audit con cronómetro y latido del bucle de eventos |
| Lógica de entrega duplicada por backend y modo | 007, 016, 029, V3-008, 009, 012, 013 | `src/delivery.js` único; cada backend solo persiste | delivery.audit corre en SQLite y PostgreSQL |
| Pruebas que se saltan en silencio | 045, V3-011 | Guardia de CI | test/ci-environment.test.js |
| Límites y ciclo de vida sin diseñar | 023, 026, 028, 032, V3-014, 015 | `src/access.js`: permisos, límites, instantes en UTC | access.audit y gaps.audit |
| Atajos de desarrollo activos en producción | V3-006, 016 | Opt-in explícito (`allowPrivateMx`); `.test` solo sin transporte | mutaciones smtp-private-default y access-test-bypass-with-transport |
| Ejemplo y contrato nunca ejecutados de extremo a extremo | 030, 031, V3-018, 019 | Entrega local de capturas; YAML corregido | capture.audit, gaps.audit, quickstart desde tarball |
