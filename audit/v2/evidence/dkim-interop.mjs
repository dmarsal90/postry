import { createRequire } from 'node:module';
import { generateKeyPairSync } from 'node:crypto';
import { createDkimSigner, verifyDkim } from '../src/src/dkim.js';
import { createMimeMessage } from '../src/src/mime.js';
const require = createRequire(import.meta.url);
const { dkimVerify } = require('mailauth/lib/dkim/verify');
const DKIM = require('nodemailer/lib/dkim');
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048, privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'der' } });
const record = `v=DKIM1; k=rsa; p=${publicKey.toString('base64')}`;
const resolveTxt = async () => [[record]];
const message = createMimeMessage({ from: 'x@a.test', to: ['r@b.test'], subject: 'interop', text: 'hello' });
const mailauth = async (raw) => (await dkimVerify(raw, { resolver: async () => [[record]] })).results[0].status.result;

const bySelf = createDkimSigner({ domain: 'a.test', selector: 's', privateKey }).sign(message);
console.log('postry signs  -> postry verifies  :', (await verifyDkim(bySelf, { resolveTxt })).status);
console.log('postry signs  -> mailauth verifies:', await mailauth(bySelf));

const stream = new DKIM({ domainName: 'a.test', keySelector: 's', privateKey }).sign(message);
let byNodemailer = ''; for await (const chunk of stream) byNodemailer += chunk;
console.log('nodemailer signs -> mailauth verifies:', await mailauth(byNodemailer));
const result = await verifyDkim(byNodemailer, { resolveTxt });
console.log('nodemailer signs -> postry verifies  :', result.status, result.reason);
