# Postry

Postry es un motor de correo local para Node.js. Este incremento ofrece almacenamiento SQLite embebido, una cola persistente con leases, captura local, API HTTP autenticada en loopback y un receptor SMTP limitado a loopback para buzones configurados. No entrega correo a Internet.

## Requisitos

- Node.js 22.13 o posterior. Node 22 muestra una advertencia porque `node:sqlite` sigue siendo experimental en esa línea.
- Sin servicios externos ni dependencias npm de ejecución.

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

`createApiKey` devuelve el secreto una sola vez. Guárdalo de forma segura. La captura local almacena mensajes acotados de texto/HTML en SQLite; adjuntos, SMTP público, autenticación multiusuario y cifrado de claves para producción aún no están implementados.

`postry start` inicia la API REST en `127.0.0.1:3000`, el receptor SMTP local en `127.0.0.1:2525` y el worker. El receptor acepta solo buzones configurados con dirección globalmente única y persiste MIME antes de responder `250`. No tiene modo de listener público.

## Desarrollo

```sh
npm test
npm run check
npm run pack:check
```

Consulta [el estado de implementación](docs/STATUS.md) para ver el alcance y la evidencia verificada.
