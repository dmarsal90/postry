# Inventario de dependencias y licencias

Actualizado: 2026-12-27 · fuente: `package-lock.json` exacto. Este inventario describe metadatos y avisos declarados por paquetes; no es una opinión legal. La comprobación automatizada del lockfile recorrió 144 paquetes y `npm run licenses:check` pasó.

## Dependencias directas

| Clase | Paquete | Versión fijada | Licencia declarada |
|---|---|---:|---|
| Runtime | `mailparser` | 3.15.12 | MIT |
| Runtime | `pg` | 8.23.1 | MIT |
| Runtime | `smtp-server` | 3.23.2 | MIT-0 |
| Runtime | `tldts` | 7.6.10 | MIT |
| Desarrollo | `eslint` | 10.17.0 | MIT |
| Desarrollo | `eslint-plugin-security` | 4.2.1 | Apache-2.0 |
| Desarrollo | `mailauth` | 8.2.3 | MIT |
| Desarrollo | `typescript` | 5.9.3 | Apache-2.0 |
| Desarrollo | `@types/node` | 22.13.17 | MIT |

Las versiones directas están fijadas y el lockfile es obligatorio. Postry no declara Nodemailer directamente. `mailparser@3.15.12` y `smtp-server@3.23.2` incluyen transitivamente `nodemailer@11.2.0`; la dependencia de desarrollo `mailauth@8.2.3` incluye `nodemailer@11.0.1`. El motor no importa Nodemailer como transporte; `src/smtp-transport.js` implementa el cliente SMTP de Postry. El paquete Node instalado en producción sí recibe los transitivos de mailparser/smtp-server.

V5 ejecutó `npm ls --omit=dev --all` y una consulta `npm audit` fresca (0 vulnerabilidades); ver `audit/v5/evidence/`. No se adoptaron `mailparser@3.15.14` ni `smtp-server@3.23.4` porque arrastran `nodemailer@11.4.0`, publicado el día anterior, por debajo de la antigüedad mínima que protege `pnpm-workspace.yaml`. Reevaluar en la siguiente actualización.

## Resumen del lockfile

144 paquetes inventariados por `scripts/license-audit.js`; el conteo por expresión se mantiene en `THIRD_PARTY_NOTICES.md` generado y contrastado con el lockfile. Los textos de terceros y referencias de versión están en [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).

El script revisa la lista completa contra los metadatos declarados. Las expresiones SPDX o archivos upstream no equivalen por sí solos a una conclusión legal de compatibilidad.

## Evaluación de `mailparser` y alternativa PostalMime

La información comparativa upstream de `mailparser`/PostalMime citada anteriormente no se volvió a verificar durante V4. No se usa como requisito de remediación ni como conclusión actual de mantenimiento.

PostalMime no se añadió en esta remediación. Una migración necesita adaptar y probar de forma explícita el shape de From/recipients, headers duplicados y plegados, referencias de threading, errores MIME, cuerpos 8-bit originales, límites de memoria y comportamiento con mensajes malformados. La suite de 37 pruebas independientes no es una suite de compatibilidad PostalMime y no se debe usar para justificar un cambio ciego.

No se hizo una migración a PostalMime. Una evaluación nueva debe consultar sus avisos y releases actuales, fijar versión y licencia y demostrar paridad MIME con pruebas de cuerpos 8-bit, cabeceras repetidas, referencias, contenido malformado y límites. No se cambió la dependencia actual.

## Licencia propia de Postry

Postry conserva `private: true` y `UNLICENSED`. El borrador propietario no es una licencia vigente; titular, jurisdicción, contacto y aprobación legal están pendientes. No publicar ni redistribuir el paquete hasta recibir aprobación del propietario/legal. La decisión no afecta a licencias de terceros.

## Evidencia reproducible

- `npm run licenses:check`, `npm audit` y `npm sbom --sbom-format=cyclonedx`: resultados en [`audit/v5/evidence/`](../audit/v5/evidence/).
- Instalación limpia del tarball: `audit/v5/evidence/clean-install.log`. Postry permanece `UNLICENSED` y `private: true`.
