# Resumen ejecutivo — segunda auditoría

**NOT_READY.** Las cifras de Codex se reproducen (28/28 sumando host, 37/37, 0 avisos de npm audit, sin secretos), pero no demuestran que el producto esté listo.

1. **DKIM no funciona con nadie más que Postry** (V2-016). Ya estaba en el commit base y la primera auditoría no lo vio.
2. **Un mensaje entrante de 150 kB congela el proceso 16 s** (V2-002). También preexistente y no detectado antes.
3. **Cualquier tenant puede reservar el dominio de otro sin demostrar nada** (V2-001), introducido por la corrección.
4. **El modo local por CLI quedó inutilizable** (V2-018), regresión de la corrección.
5. **De los 21 "FIXED_VERIFIED" de Codex, 9 no lo están del todo:** 002, 003, 005, 007, 008, 016, 020, 024, 030.
6. **Los tres bloqueantes funcionales siguen abiertos:** reintentos (51,5–63,5 h, no 72), estado incierto (4 copias), límites de abuso (300/300 aceptados; un cliente ocupa las 20 conexiones).

## Comparativa

| | 1ª auditoría | Remediación de Codex | 2ª auditoría |
|---|---|---|---|
| Código evaluado | commit 334964d | árbol sin commit | el mismo árbol, huella da7776e67456 |
| Suite original | 25 | 28/28 | 28: 27 + 1 omitida (contenedor); STARTTLS pasa en host |
| Pruebas de auditoría | 37: 5 pasan, 32 fallan | 37/37 (3 archivos modificados) | 37/37 reproducido; originales sin modificar: 18/37; nuevas: 51, 14 pasan y 37 fallan |
| Hallazgos anteriores | 46 abiertos | 21 verificados, 11 pendientes de validar, 12 sin corregir, 1 externo, 1 falso positivo | 12 corregidos · 1 corregidos con regresión · 18 parciales · 12 sin corregir · 2 pendientes externos · 1 no verificado |
| Hallazgos nuevos | - | - | 13 (4 HIGH, 5 MEDIUM, 4 LOW) |
| Bloqueantes | 17 | 5 | 18 (13 anteriores + 5 nuevos) |
| Semgrep | 1 | 0 (2 rulesets, 81 archivos) | 1 (6 rulesets, 119 archivos; .npmrc) |
| ESLint Security | 33 complejidad (config. propia) | 0 errores, 42 avisos | 42 reproducidos: 0 vulnerabilidades, 4 riesgos |
| Veredicto | NOT_READY | NOT_READY | NOT_READY |

## Por qué las 37 pasan con tres bloqueantes abiertos
- **029:** ninguna de las 37 lo prueba.
- **046:** la prueba espera 10 s reales; con un backoff de 30 s no puede ver un rebote. Sigue en verde con solo 2 intentos (mutación M2).
- **023:** solo comprueba el tope de destinatarios, no tasa ni conexiones.
- **005:** prueba un dominio sin reclamar, no uno verificado por otro tenant; sigue en verde si se elimina el filtro por tenant (mutación M3).

Las pruebas 046, 023 y 005 las escribí yo en la primera auditoría y eran débiles.
