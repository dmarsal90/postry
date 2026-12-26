# Inventario de dependencias y licencias

Actualizado: 2026-12-26 · fuente: `package-lock.json` exacto. Este inventario describe metadatos y avisos declarados por paquetes; no es una opinión legal. La comprobación automatizada del repositorio recorrió 111 paquetes y `npm run licenses:check` pasó.

## Dependencias directas

| Clase | Paquete | Versión fijada | Licencia declarada |
|---|---|---:|---|
| Runtime | `mailparser` | 3.15.12 | MIT |
| Runtime | `pg` | 8.23.1 | MIT |
| Runtime | `smtp-server` | 3.23.2 | MIT-0 |
| Runtime | `tldts` | 7.6.10 | MIT |
| Desarrollo | `eslint` | 10.17.0 | MIT |
| Desarrollo | `eslint-plugin-security` | 4.2.1 | Apache-2.0 |

Las versiones son exactas y el lockfile es obligatorio. `nodemailer@11.2.0` es transitivo: `mailparser` y `smtp-server` comparten una instalación deduplicada. El propietario autorizó explícitamente Nodemailer directo o transitivo en producción, sujeto a verificación de versión, licencia y seguridad. Postry continúa usando `src/smtp-transport.js` como transporte SMTP propio; Nodemailer no es un proveedor ni un transporte obligatorio del motor.

`npm ls --all --depth=0` y `npm ls nodemailer --all` mostraron las dependencias anteriores y Nodemailer 11.2.0. `npm audit --audit-level=low` devolvió cero advisories.

## Resumen del lockfile

111 paquetes inventariados. Expresiones de licencia por cantidad de paquete: MIT 81; Apache-2.0 13; ISC 6; BSD-2-Clause 5; MIT-0 2; BlueOak-1.0.0 2; BSD-3-Clause 1; y `(MIT OR EUPL-1.1+)` 1. Los textos de terceros y referencias de versión están en [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).

El script revisa la lista completa contra los metadatos declarados. Las expresiones SPDX o archivos upstream no equivalen por sí solos a una conclusión legal de compatibilidad.

## Evaluación de `mailparser` y alternativa PostalMime

La documentación upstream de `mailparser` lo declara en maintenance mode, con actualizaciones de seguridad y correcciones críticas, y recomienda PostalMime para proyectos nuevos ([README oficial](https://github.com/nodemailer/mailparser)). PostalMime soporta Node.js 20+, publica tipos TypeScript y declara cero dependencias ([repositorio oficial](https://github.com/postalsys/postal-mime)).

PostalMime no se añadió en esta remediación. Una migración necesita adaptar y probar de forma explícita el shape de From/recipients, headers duplicados y plegados, referencias de threading, errores MIME, cuerpos 8-bit originales, límites de memoria y comportamiento con mensajes malformados. La suite de 37 pruebas independientes no es una suite de compatibilidad PostalMime y no se debe usar para justificar un cambio ciego.

La alternativa tiene además un hallazgo de seguridad reciente: GitHub Advisory Database marca como HIGH las versiones PostalMime `>=3.0.0 <4.0.8` por consumo cuadrático al unir encoded-words y lista `4.0.8` como primera versión corregida ([GHSA-f2hq-32vh-53cc](https://github.com/advisories/GHSA-f2hq-32vh-53cc)). Toda prueba de migración debe fijar una versión corregida y auditar su lockfile. La recomendación es preparar una rama de compatibilidad controlada y comparar las regresiones antes de reemplazar `mailparser`; no se cambió la dependencia actual sin evidencia de paridad.

## Licencia propia de Postry

Postry conserva `private: true` y `UNLICENSED`. El borrador propietario no es una licencia vigente; titular, jurisdicción, contacto y aprobación legal están pendientes. No publicar ni redistribuir el paquete hasta recibir aprobación del propietario/legal. La decisión no afecta a licencias de terceros.

## Evidencia reproducible

- `npm run licenses:check` → pasa con 111 paquetes y notices concordantes.
- `npm audit --audit-level=low` → 0 vulnerabilidades reportadas.
- `npm sbom --package-lock-only --sbom-format=cyclonedx` → CycloneDX 1.5, 111 componentes; véase [`SBOM.cdx.json`](remediation/SBOM.cdx.json).
- Postry no empaqueta `node_modules`; el paquete mantiene allowlist explícita y excluye evidencia interna de `docs/remediation/`.
