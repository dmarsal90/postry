import { PostryClient } from 'postry/client';

const baseUrl = process.env.POSTRY_API_URL ?? 'http://127.0.0.1:3000';
const hostname = new URL(baseUrl).hostname;
if (!['127.0.0.1', '::1', 'localhost'].includes(hostname)) {
  throw new Error('This example is restricted to a loopback Postry instance.');
}
const apiKey = process.env.POSTRY_API_KEY;
if (!apiKey) throw new Error('Set POSTRY_API_KEY to a project key from `postry init`.');

const client = new PostryClient({ baseUrl, apiKey });
const mailboxes = await client.listMailboxes();
const mailbox = mailboxes.data[0] ?? await client.createMailbox('demo-inbox@local.test');
const sent = await client.send({
  from: 'demo-sender@local.test',
  to: [mailbox.address],
  subject: 'Postry local mailbox example',
  text: 'This message stays in the local Postry queue.',
}, { idempotencyKey: 'postry-local-mailbox-example-v1' });

console.log(`Queued ${sent.id} for ${mailbox.address}; status: ${sent.status}`);
console.log((await client.listMailboxMessages(mailbox.id)).data);
