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

La preferencia expresada por el propietario es una licencia propietaria con fuente visible para inspección y sin permiso general para copiar, redistribuir o crear derivados del código. La restricción de uso comercial no debe formularse como una prohibición absoluta; falta concretar si el uso comercial requiere autorización o licencia aparte. La idea de prohibir que terceros «repliquen» Postry también requiere una definición legal precisa.

Mientras no exista un texto de licencia revisado, el paquete permanece `private: true` y `UNLICENSED`. Antes de distribuirlo se debe concretar el permiso de uso, redactar/revisar la licencia y resolver la expresión dual y las licencias transitivas. La definición OSI de open source exige no restringir el uso en un campo de actividad y conservar derechos de redistribución; por tanto, esta preferencia no debe anunciarse como open source ([Open Source Initiative](https://opensource.org/definition-annotated)).
