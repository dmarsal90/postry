# Inventario de dependencias y licencias

Inventario reproducido de `package-lock.json` el 2026-12-25. Resume metadatos declarados por npm; no es una opinión legal ni una validación de cumplimiento.

## Dependencias directas de runtime

| Paquete | Versión fijada | Licencia declarada |
|---|---:|---|
| `mailparser` | 3.15.12 | MIT |
| `pg` | 8.23.1 | MIT |
| `smtp-server` | 3.23.2 | MIT-0 |

## Hallazgos transitivos

- `@zone-eu/mailsplit@5.4.33` declara `(MIT OR EUPL-1.1+)`. El propietario debe decidir qué opción aplica a la distribución del producto y confirmar sus condiciones antes de publicar.
- `nodemailer@11.2.0` declara MIT-0 y aparece como dependencia transitiva de `smtp-server` y `mailparser`. El código de Postry no lo importa como transporte saliente: `src/smtp-transport.js` implementa el transporte propio. La presencia transitiva sigue requiriendo revisión del propietario frente a la política del proyecto.
- El resto de licencias presentes en el lockfile son MIT, MIT-0 o ISC.

El workflow CI ejecuta `npm audit --audit-level=high` y genera un SBOM CycloneDX en cada runtime. No hay herramienta SAST instalada en el entorno local; la revisión SAST queda pendiente. El lockfile contiene 29 paquetes de terceros resueltos; la raíz `postry` declara `UNLICENSED`.

## Cierre

La política npm del paquete permanece `private: true` y `UNLICENSED`. El propietario debe elegir la licencia del producto, revisar la expresión dual y aprobar la política para dependencias transitivas. No se debe publicar hasta cerrar esa decisión.
