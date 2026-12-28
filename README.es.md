# Postry

Postry es un motor de correo para Node.js con almacenamiento SQLite local o adaptador PostgreSQL, cola persistente, API HTTP autenticada y servidor SMTP propio. Los listeners de este paquete se limitan a loopback por defecto. La interoperabilidad pública y la entregabilidad real siguen pendientes de staging.

El candidato actual es `NOT_READY` para release: faltan SMTP público, proveedores reales, CI remoto, licencia y revisión humana. Consulta [`audit/v5/RELEASE_VERDICT.md`](audit/v5/RELEASE_VERDICT.md). El paquete incluye declaraciones TypeScript.

## Requisitos

- Node.js 22.13 o posterior. Node 22 muestra una advertencia porque `node:sqlite` sigue siendo experimental en esa línea.
- Node.js incluye SQLite. El modo SQLite no necesita servicios externos; el backend PostgreSQL usa `pg` y requiere un servidor PostgreSQL.

## Inicio rápido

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
  from: 'hello@local.test', to: ['inbox@local.test'], subject: 'Primera captura', text: 'Guardado localmente.'
});
const capture = mail.processNext();
console.log(message.id, capture.status);
await mail.close();
```

`createApiKey` devuelve el secreto una sola vez. Guárdalo de forma segura. Antes de crear buzones o enviar, registra y verifica el dominio con un desafío DNS TXT. El resolver inyectado de arriba solo sirve para este ejemplo sintético `.test`; con un dominio real, publica el TXT devuelto en `_postry-verification.<dominio>` y usa el resolver DNS predeterminado. La captura local almacena mensajes acotados de texto/HTML en SQLite. El listener SMTP público requiere habilitación explícita, TLS y validación SPF/DMARC. El transporte propio resuelve MX y firma DKIM cuando se configura. No se ha validado interoperabilidad pública ni entregabilidad real.

`postry start` inicia la API REST en `127.0.0.1:3000`, el receptor SMTP local en `127.0.0.1:2525` y el worker. El receptor acepta solo buzones configurados con dirección globalmente única y persiste MIME antes de responder `250`. Para enlazar SMTP públicamente se requieren habilitación explícita, TLS y configuración de validación SPF/DMARC.

Abre `http://127.0.0.1:3000/dashboard` para usar el dashboard local opcional. La API key se conserva en memoria de la página y se borra al desconectar o cerrar la pestaña. El cliente SDK está en `PostryClient`; consulta el [contrato OpenAPI](docs/openapi.yaml) y el [ejemplo de buzón local](examples/local-mailbox.mjs).

`postry domain-check ejemplo.com --dkim-selector mail` consulta MX, SPF, DMARC y los selectores DKIM indicados cuando se ejecuta de forma explícita. La recepción SMTP puede validar SPF, DKIM y DMARC; el envío SMTP directo firma con DKIM cuando se configura.

Consulta los criterios separados de aceptación en [el plan de implementación](docs/IMPLEMENTATION_PLAN.md) y la [guía de staging SMTP](docs/SMTP_STAGING.md).

Los permisos de claves, límites, borrado y retención, cifrado en reposo, entregas inciertas y verificación de webhooks están en [API.md](docs/API.md).

## Capacidades

| Capacidad | Estado |
|---|---|
| SMTP entrante/saliente, STARTTLS, DKIM, SPF, DMARC, DSN | Implementado; sin validar contra proveedores públicos |
| Buzones, alias, hilos, drafts, plantillas, retención | Implementado (SQLite y PostgreSQL) |
| Cifrado de cuerpos en reposo, claves con permisos, webhooks (loopback) | Implementado |
| Adjuntos, cc/bcc, envío programado y cancelación, lista de supresión, replay, plantillas versionadas ([API.md](docs/API.md)) | Implementado; sin validar contra proveedores públicos |
| IMAP, envío autenticado (submission), ARC, adjuntos en drafts | No implementado |
| Autorización de cuentas Google / Microsoft (OAuth2 + PKCE, [API.md](docs/API.md)) | Implementado; probado solo contra un simulador |
| Envío por la cuenta conectada (Gmail API, Microsoft Graph; opcional) | Implementado; probado solo contra un simulador |
| Envío por tu propio servidor SMTP (contraseña de aplicación u OAuth2, TLS verificado; opcional) | Implementado; probado solo contra un servidor local |
| Recepción por IMAP con sincronización manual sin duplicados (opcional) | Implementado; probado con un simulador y con Dovecot local |
| Sincronización de buzón Gmail / Microsoft Graph, Redis | No implementado (`provider-adapters` solo comprueba nombres de métodos) |
| S3/R2 | `S3ObjectStore` independiente, no integrado en el motor |
| Supresión automática a partir de quejas ARF, anti-spam/anti-phishing, análisis antivirus de adjuntos | No implementado |

## Desarrollo

```sh
npm test
npm run check
npm run pack:check
```

Consulta [el estado de implementación](docs/STATUS.md) para ver el alcance y la evidencia verificada.
