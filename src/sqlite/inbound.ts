// SQLite: the SMTP receiver and inbound storage.
import { assertSmtpOptions, startInboundSmtp } from '../inbound-smtp.js';
import { MAX_MESSAGE_BYTES } from '../rules.js';
import type { SmtpListenOptions } from '../../types/common.js';
import type { InboundDelivery } from '../inbound-smtp.js';
import { assertOpen, recordEvent, transaction } from './context.js';
import { insertInbound } from './inbound-store.js';
import { applyDsn } from './delivery.js';
import type { Postry } from '../index.js';

export function listenSmtp(store: Postry, { host = '127.0.0.1', port = 0, maxMessageBytes = MAX_MESSAGE_BYTES, maxMessagesPerMinutePerIp = 100, maxConnectionsPerIp = 25, key, cert, requireTls = false, domainAuth = {}, onError }: SmtpListenOptions = {}) {
  assertOpen(store);
  const loopback = ['127.0.0.1', '::1', 'localhost'].includes(host);
  if (!loopback && !store.allowPublicSmtp) throw new Error('public SMTP listener requires allowPublicSmtp: true');
  if (!loopback && (!key || !cert || !domainAuth.verifySpf || !domainAuth.verifyDmarc)) {
    throw new Error('public SMTP listener requires TLS and SPF/DMARC validation');
  }
  assertSmtpOptions({ maxMessageBytes, maxMessagesPerMinutePerIp, key, cert });
  return startInboundSmtp({ host, port, key, cert, requireTls, maxMessageBytes, maxMessagesPerMinutePerIp, maxConnectionsPerIp, domainAuth, onError,
    allowRemote: store.allowPublicSmtp, listeners: store.listeners,
    findRecipient: (address) => store.db.prepare(`SELECT id FROM mailboxes WHERE lower(address)=?
      UNION ALL SELECT mailbox_id AS id FROM mailbox_aliases WHERE lower(address)=? LIMIT 2`).all(address, address).length,
    countMessage: (ip) => countSmtpMessage(store, ip),
    store: (delivery) => storeInbound(store, delivery),
  });
}

export function countSmtpMessage(store: Postry, scope: string): number {
  const time = Date.now();
  return transaction(store, () => {
    const previous = store.db.prepare('SELECT window_start,count FROM smtp_rate_limits WHERE scope=?').get(scope);
    const windowStart = previous && time - previous.window_start < 60_000 ? previous.window_start : time;
    const count = windowStart === previous?.window_start ? previous.count + 1 : 1;
    store.db.prepare(`INSERT INTO smtp_rate_limits(scope,window_start,count) VALUES(?,?,?)
      ON CONFLICT(scope) DO UPDATE SET window_start=excluded.window_start,count=excluded.count`).run(scope, windowStart, count);
    if (count === 1) store.db.prepare('DELETE FROM smtp_rate_limits WHERE window_start<?').run(time - 60_000);
    return count;
  });
}

// All recipients of one SMTP transaction are stored together or not at all.
export function storeInbound(store: Postry, { raw, content, envelopeFrom, recipients, status, authResults, report }: InboundDelivery): void {
  transaction(store, () => {
    for (const recipient of recipients) {
      const mailbox = store.db.prepare(`SELECT id,tenant_id,project_id FROM mailboxes WHERE lower(address)=?
        UNION ALL SELECT m.id,m.tenant_id,m.project_id FROM mailbox_aliases a JOIN mailboxes m ON m.id=a.mailbox_id AND m.tenant_id=a.tenant_id AND m.project_id=a.project_id WHERE lower(a.address)=? LIMIT 1`)
        .get(recipient, recipient);
      if (!mailbox) throw Object.assign(new Error('recipient no longer exists'), { responseCode: 451 });
      const owner = { tenantId: mailbox.tenant_id, projectId: mailbox.project_id };
      if (!insertInbound(store, owner, mailbox.id, { raw, content, envelopeFrom, status, authResults })) {
        throw Object.assign(new Error('mailbox storage is full'), { responseCode: 452 });
      }
      applyDsn(store, report, owner.tenantId, owner.projectId);
      recordEvent(store, { ...owner, type: 'inbound.received', data: { mailboxId: mailbox.id, recipient, status, authResults } });
    }
  });
}
