# Postry

Postry is a local-first mail engine for Node.js. It implements its own SMTP receiver and direct-MX SMTP transport, with a durable queue, STARTTLS, DKIM signing/verification, SPF/DMARC checks, bounce/retry state, and scoped delivery events. SMTP binds to loopback by default. Public SMTP interoperability and real-world deliverability remain unverified until staging infrastructure is available.

The current candidate is `NOT_READY` for release: public SMTP, third-party providers, remote CI, licence approval and independent human review are pending. See [`audit/v5/RELEASE_VERDICT.md`](audit/v5/RELEASE_VERDICT.md). TypeScript declarations ship with the package.

## Requirements

- Node.js 22.13 or newer. Node 22 emits an experimental warning for `node:sqlite`.
- SQLite mode needs no external service. PostgreSQL mode requires a PostgreSQL server.

## Quick start

```js
import { Postry } from 'postry';

const verificationTxt = new Map();
const mail = await Postry.create({
  mode: 'local', dataDir: './postry-data',
  domainResolver: { resolveTxt: async (name) => [[verificationTxt.get(name)]] },
});
const tenant = mail.createTenant({ name: 'Demo' });
const project = mail.createProject({ tenantId: tenant.id, name: 'Demo' });
const key = mail.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'demo' });
const domain = mail.createDomain({ apiKey: key.secret, domain: 'local.test' });
verificationTxt.set(domain.verificationRecord.name, domain.verificationRecord.value);
await mail.verifyDomain({ apiKey: key.secret, domain: domain.domain });
mail.createMailbox({ apiKey: key.secret, address: 'inbox@local.test' });
const message = mail.send({
  apiKey: key.secret,
  from: 'hello@local.test', to: ['inbox@local.test'], subject: 'First capture', text: 'Stored locally.'
});
const capture = mail.processNext();
console.log(message.id, capture.status);
await mail.close();
```

`createApiKey` returns the secret once. Store it securely. Before creating a mailbox or sending, register and verify the domain with a DNS TXT challenge. The injected resolver above is only for this synthetic `.test` quick start; with a real domain, publish the returned record at `_postry-verification.<domain>` and use the default DNS resolver. The current local capture API stores a bounded plain-text/HTML message in SQLite; multi-user auth is not implemented. Attachments, cc/bcc, scheduling, a suppression list and template versions are described in [docs/API.md](docs/API.md). Body encryption at rest is optional and uses keys you manage.

`postry start --config postry.json` can deliver through a relay or directly (see `docs/OPERATIONS.md`); `postry stop`, `health`, `config validate`, `migrate`, `backup`, `restore`, `domains`, `mailboxes` and `queue` are also available. Without a delivery section, `postry start` runs the REST API on `127.0.0.1:3000`, the local SMTP receiver on `127.0.0.1:2525`, and the queue worker. The SMTP receiver accepts only globally unique configured mailbox addresses and stores MIME before replying `250`. Public SMTP binding requires explicit opt-in, TLS material, and SPF/DMARC verification configuration.

Open `http://127.0.0.1:3000/dashboard` for the optional local mailbox dashboard. The API key stays in page memory and is cleared when you disconnect or close the page. See [the OpenAPI contract](docs/openapi.yaml) and [local mailbox example](examples/local-mailbox.mjs).

See [API.md](docs/API.md) (Spanish) for key scopes, project limits, deletion and retention, encryption at rest, uncertain deliveries and webhook verification.

## Capabilities

| Capability | Status |
|---|---|
| SMTP in/out, STARTTLS, DKIM, SPF, DMARC, DSN | Implemented; not validated against public providers |
| Mailboxes, aliases, threads, drafts, templates, retention | Implemented (SQLite and PostgreSQL) |
| Body encryption at rest, scoped keys, webhooks (loopback) | Implemented |
| Attachments, cc/bcc, scheduling and cancellation, suppression list, replay, template versions ([API](docs/API.md)) | Implemented; not validated against public providers |
| IMAP, authenticated submission, ARC, attachments in drafts | Not implemented |
| Google / Microsoft account authorization (OAuth2 + PKCE, [API](docs/API.md)) | Implemented; tested against a simulator only |
| Sending through a connected account (Gmail API, Microsoft Graph; opt-in) | Implemented; tested against a simulator only |
| Sending through your own SMTP server (app password or OAuth2, verified TLS; opt-in) | Implemented; tested against a local server only |
| IMAP receiving with manual, deduplicated sync (opt-in) | Implemented; tested against a simulator and a local Dovecot |
| Gmail / Microsoft Graph mailbox sync, Redis | Not implemented (`provider-adapters` only checks method names) |
| S3/R2 | Standalone `S3ObjectStore`, not wired into the engine |
| Anti-spam/anti-phishing, antivirus scanning of attachments, ARF complaint processing | Not implemented |

## Development

```sh
npm test
npm run check
npm run pack:check
```

Read [README.es.md](README.es.md) and the [implementation status](docs/STATUS.md) for Spanish project documentation and verified scope.
