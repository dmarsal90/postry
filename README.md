# Postry

Postry is a local-first mail engine for Node.js. It implements its own SMTP receiver and direct-MX SMTP transport, with a durable queue, STARTTLS, DKIM signing/verification, SPF/DMARC checks, bounce/retry state, and scoped delivery events. SMTP binds to loopback by default. Public SMTP interoperability and real-world deliverability remain unverified until staging infrastructure is available.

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
const capture = mail.processNext();
console.log(message.id, capture.status);
await mail.close();
```

`createApiKey` returns the secret once. Store it securely. The current local capture API stores a bounded plain-text/HTML message in SQLite; attachments, public SMTP, multi-user auth, and production key encryption are not implemented.

`postry start` runs the REST API on `127.0.0.1:3000`, the local SMTP receiver on `127.0.0.1:2525`, and the queue worker. The SMTP receiver accepts only globally unique configured mailbox addresses and stores MIME before replying `250`. It has no public-listener mode.

## Development

```sh
npm test
npm run check
npm run pack:check
```

Read [README.es.md](README.es.md) and the [implementation status](docs/STATUS.md) for Spanish project documentation and verified scope.
