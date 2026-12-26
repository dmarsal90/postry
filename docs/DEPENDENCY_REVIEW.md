# Inventario de dependencias y licencias

Inventario reproducido de `package-lock.json` el 2026-12-26. Resume metadatos declarados por npm; no es una opinión legal ni una validación de cumplimiento.

## Dependencias directas de runtime

| Paquete | Versión fijada | Licencia declarada |
|---|---:|---|
| `mailparser` | 3.15.12 | MIT |
| `pg` | 8.23.1 | MIT |
| `smtp-server` | 3.23.2 | MIT-0 |

## Inventario completo del lockfile

Se contrastaron los campos `license` fijados en `package-lock.json` con los textos de licencia disponibles en cada paquete instalado. `pg-types` y `pgpass` no traen archivo `LICENSE`, pero sus README incluyen el texto MIT completo. En los demás paquetes se encontró un archivo de licencia. No se identificaron licencias declaradas fuera de MIT, MIT-0 e ISC, salvo la alternativa dual de `@zone-eu/mailsplit`.

| Paquete | Versión | Expresión declarada |
|---|---:|---|
| `@zone-eu/mailsplit` | 5.4.33 | (MIT OR EUPL-1.1+) |
| `encoding-japanese` | 2.5.0 | MIT |
| `he` | 1.2.0 | MIT |
| `iconv-lite` | 0.7.3 | MIT |
| `libbase64` | 1.4.1 | MIT |
| `libmime` | 5.6.5 | MIT |
| `libqp` | 3.0.2 | MIT |
| `linkify-it` | 6.1.2 | MIT |
| `mailparser` | 3.15.12 | MIT |
| `nodemailer` | 11.2.0 | MIT-0 |
| `pg` | 8.23.1 | MIT |
| `pg-cloudflare` | 1.4.1 | MIT |
| `pg-connection-string` | 2.14.1 | MIT |
| `pg-int8` | 1.0.1 | ISC |
| `pg-pool` | 3.14.0 | MIT |
| `pg-protocol` | 1.16.1 | MIT |
| `pg-types` | 2.2.0 | MIT |
| `pgpass` | 1.0.5 | MIT |
| `postgres-array` | 2.0.0 | MIT |
| `postgres-bytea` | 1.0.1 | MIT |
| `postgres-date` | 1.0.7 | MIT |
| `postgres-interval` | 1.2.0 | MIT |
| `punycode.js` | 2.3.1 | MIT |
| `safer-buffer` | 2.1.2 | MIT |
| `smtp-server` | 3.23.2 | MIT-0 |
| `split2` | 4.2.0 | ISC |
| `tlds` | 1.261.0 | MIT |
| `uc.micro` | 3.0.0 | MIT |
| `xtend` | 4.0.2 | MIT |

## Hallazgos transitivos

- `@zone-eu/mailsplit@5.4.33` declara `(MIT OR EUPL-1.1+)` y contiene textos para ambas alternativas (el archivo EUPL es versión 1.2, que encaja en `1.1+`). Para la integración de Postry se usa la alternativa MIT; esto no cambia la licencia del paquete upstream.
- `nodemailer@11.2.0` declara MIT-0. Aunque Postry implementa su transporte saliente en `src/smtp-transport.js`, `smtp-server` importa `nodemailer/lib/shared` y `mailparser` importa `nodemailer/lib/addressparser` en tiempo de ejecución. Nodemailer forma parte del árbol de runtime, no solo de pruebas. Sus términos permiten uso, copia y distribución con el aviso correspondiente; esta dependencia técnica contradice la intención de `AGENTS.md` de mantener Nodemailer solo en desarrollo y queda como decisión de arquitectura, no como incompatibilidad de licencia.
- El resto de licencias presentes en el lockfile son MIT, MIT-0 o ISC.

El workflow CI ejecuta `npm audit --audit-level=high` y genera un SBOM CycloneDX en cada runtime. No hay herramienta SAST instalada en el entorno local; la revisión SAST queda pendiente. El lockfile contiene 29 paquetes de terceros resueltos; la raíz `postry` declara `UNLICENSED`.

## Cierre

La preferencia del propietario está redactada como borrador en [LICENCIA_PROPIETARIA_BORRADOR.md](LICENCIA_PROPIETARIA_BORRADOR.md): fuente visible para inspección, sin permiso general para copiar, redistribuir o crear derivados, y autorización previa para uso comercial. Prohibir una réplica funcional independiente requiere revisión legal porque el alcance de los derechos de autor depende de la jurisdicción.

La revisión técnica del inventario de 29 componentes está completa. Antes de distribuir se debe revisar legalmente el borrador y conservar avisos de terceros en cualquier distribución que incluya sus archivos. El paquete Postry no empaqueta `node_modules`; sus dependencias se instalan por separado bajo sus propias licencias. Esta preferencia no debe anunciarse como open source: la definición OSI protege el uso en distintos campos y la redistribución ([Open Source Initiative](https://opensource.org/definition-annotated)).
