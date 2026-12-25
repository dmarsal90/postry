# Postry

Postry is a local-first mail engine for Node.js. The first increment provides an embedded SQLite store, local message capture, an authenticated loopback HTTP API, and a small HTTP client. It does not deliver mail to the public Internet.

## Requirements

- Node.js 22.13 or newer. Node 22 emits an experimental warning for `node:sqlite`.
- No external service or npm runtime dependency.

## Quick start

```js
import { Postry } from 'postry';

const mail = await Postry.create({ mode: 'local', dataDir: './postry-data' });
const project = mail.createProject({ tenantId: 'local', name: 'Demo' });
const key = mail.createApiKey({ tenantId: 'local', projectId: project.id, name: 'demo' });
const message = mail.send({
  tenantId: 'local', projectId: project.id, apiKey: key.secret,
  from: 'hello@local.test', to: ['inbox@local.test'], subject: 'First capture', text: 'Stored locally.'
});
console.log(message.id, message.status);
await mail.close();
```

`createApiKey` returns the secret once. Store it securely. The current local capture API stores a bounded plain-text/HTML message in SQLite; attachments, public SMTP, multi-user auth, and production key encryption are not implemented.

## Development

```sh
npm test
npm run check
npm run pack:check
```

Read [README.es.md](README.es.md) and the [implementation status](docs/STATUS.md) for Spanish project documentation and verified scope.
