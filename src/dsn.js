export function parseDeliveryStatusReport(raw) {
  if (typeof raw !== 'string') return null;
  const unfolded = raw.replace(/\r?\n[ \t]+/g, ' ');
  if (!/^Content-Type:[^\r\n]*multipart\/report[^\r\n]*report-type=delivery-status/im.test(unfolded)) return null;
  const messageId = unfolded.match(/^Original-Envelope-Id:\s*([a-f0-9-]{36})\s*$/im)?.[1]
    ?? unfolded.match(/^Original-Message-ID:\s*<?([a-f0-9-]{36})@postry\.local>?\s*$/im)?.[1]
    ?? unfolded.match(/^X-Postry-Message-ID:\s*([a-f0-9-]{36})\s*$/im)?.[1];
  const recipient = unfolded.match(/^(?:Final|Original)-Recipient:\s*rfc822;\s*([^\s;]+)\s*$/im)?.[1]?.toLowerCase();
  const action = unfolded.match(/^Action:\s*(failed|delayed|delivered|relayed|expanded)\s*$/im)?.[1]?.toLowerCase();
  const status = unfolded.match(/^Status:\s*([245]\.\d\.\d+)\s*$/im)?.[1];
  const diagnostic = unfolded.match(/^Diagnostic-Code:\s*smtp;\s*([245]\d\d)\b/im)?.[1];
  if (!messageId || !recipient || !action) return null;
  return { messageId, recipient, action, status: status ?? null, responseCode: diagnostic ? Number(diagnostic) : null };
}
