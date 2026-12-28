// Compiled (never run) under strict settings: what an integrator's code sees.
import { Postry, type MailStore, type SendResult } from 'postry';
import { PostryClient } from 'postry/client';
import { createDkimSigner } from 'postry/dkim';
import { PostgresStore } from 'postry/postgres-store';
import { verifyWebhookSignature } from 'postry/webhook';

export async function use(): Promise<SendResult> {
  const local = await Postry.create({ dataDir: './data' });
  const sqlite: MailStore = local;
  const postgres: MailStore = new PostgresStore({ connectionString: 'postgres://localhost/db' });
  await postgres.send({ apiKey: 'k', from: 'a@a.test', to: ['b@b.test'], subject: 's', text: 't' });
  // @ts-expect-error `to` is required
  await sqlite.send({ apiKey: 'k', from: 'a@a.test', subject: 's' });
  // @ts-expect-error unknown resolution
  await sqlite.resolveDelivery({ apiKey: 'k', id: '1', action: 'forget' });
  void new PostryClient({ apiKey: 'k' });
  void createDkimSigner({ domain: 'a.test', selector: 's', privateKey: 'pem' });
  void verifyWebhookSignature({ secret: 's', timestamp: '0', body: '{}', signature: 'x' });
  return local.send({ apiKey: 'k', from: 'a@a.test', to: ['b@b.test'], subject: 's', text: 't' });
}
