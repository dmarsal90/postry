import { PostryClient } from 'postry/client';

const baseUrl = process.env.POSTRY_API_URL ?? 'http://127.0.0.1:3000';
const hostname = new URL(baseUrl).hostname;
if (!['127.0.0.1', '::1', 'localhost'].includes(hostname)) {
  throw new Error('This example is restricted to a loopback Postry instance.');
}
const apiKey = process.env.POSTRY_API_KEY;
if (!apiKey) throw new Error('Set POSTRY_API_KEY to a project key from the file written by `postry init --key-file`.');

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
// The queue worker of `postry start` delivers in the background.
let received = [];
for (let attempt = 0; attempt < 50 && !received.length; attempt += 1) {
  await new Promise((resolve) => setTimeout(resolve, 100));
  received = (await client.listMailboxMessages(mailbox.id)).data;
}
if (!received.length) throw new Error('The message did not reach the local mailbox.');
console.log(received.map(({ from, subject, text }) => ({ from, subject, text })));
