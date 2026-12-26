# Postry

Postry es un motor de correo para Node.js con almacenamiento SQLite local o adaptador PostgreSQL, cola persistente, API HTTP autenticada y servidor SMTP propio. Los listeners de este paquete se limitan a loopback por defecto. La interoperabilidad pública y la entregabilidad real siguen pendientes de staging.

## Requisitos

- Node.js 22.13 o posterior. Node 22 muestra una advertencia porque `node:sqlite` sigue siendo experimental en esa línea.
- Node.js incluye SQLite. El modo SQLite no necesita servicios externos; el backend PostgreSQL usa `pg` y requiere un servidor PostgreSQL.

## Inicio rápido

```js
import { Postry } from 'postry';

const mail = await Postry.create({ mode: 'local', dataDir: './postry-data' });
const project = mail.createProject({ tenantId: 'local', name: 'Demo' });
const key = mail.createApiKey({ tenantId: 'local', projectId: project.id, name: 'demo' });
const message = mail.send({
  tenantId: 'local', projectId: project.id, apiKey: key.secret,
  from: 'hello@local.test', to: ['inbox@local.test'], subject: 'Primera captura', text: 'Guardado localmente.'
});
const capture = mail.processNext();
console.log(message.id, capture.status);
await mail.close();
```

`createApiKey` devuelve el secreto una sola vez. Guárdalo de forma segura. La captura local almacena mensajes acotados de texto/HTML en SQLite. El listener SMTP público requiere habilitación explícita, TLS y validación SPF/DMARC. El transporte propio resuelve MX y firma DKIM cuando se configura. No se ha validado interoperabilidad pública ni entregabilidad real.

`postry start` inicia la API REST en `127.0.0.1:3000`, el receptor SMTP local en `127.0.0.1:2525` y el worker. El receptor acepta solo buzones configurados con dirección globalmente única y persiste MIME antes de responder `250`. Para enlazar SMTP públicamente se requieren habilitación explícita, TLS y configuración de validación SPF/DMARC.

Abre `http://127.0.0.1:3000/dashboard` para usar el dashboard local opcional. La API key se conserva en memoria de la página y se borra al desconectar o cerrar la pestaña. El cliente SDK está en `PostryClient`; consulta el [contrato OpenAPI](docs/openapi.yaml) y el [ejemplo de buzón local](examples/local-mailbox.mjs).

`postry domain-check ejemplo.com --dkim-selector mail` consulta MX, SPF, DMARC y los selectores DKIM indicados cuando se ejecuta de forma explícita. La recepción SMTP puede validar SPF, DKIM y DMARC; el envío SMTP directo firma con DKIM cuando se configura.

Consulta los criterios separados de aceptación en [el plan de implementación](docs/IMPLEMENTATION_PLAN.md) y la [guía de staging SMTP](docs/SMTP_STAGING.md).

## Desarrollo

```sh
npm test
npm run check
npm run pack:check
```

Consulta [el estado de implementación](docs/STATUS.md) para ver el alcance y la evidencia verificada.
