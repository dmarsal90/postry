export function parseDeliveryStatusReport(raw) {
  if (typeof raw !== 'string' || !/^Content-Type:[^\r\n]*multipart\/report[^\r\n]*report-type=delivery-status/im.test(raw)) return null;
  const messageId = raw.match(/^Original-Envelope-Id:\s*([a-f0-9-]{36})\s*$/im)?.[1]
    ?? raw.match(/^Original-Message-ID:\s*<?([a-f0-9-]{36})@postry\.local>?\s*$/im)?.[1]
    ?? raw.match(/^X-Postry-Message-ID:\s*([a-f0-9-]{36})\s*$/im)?.[1];
  const recipient = raw.match(/^(?:Final|Original)-Recipient:\s*rfc822;\s*([^\s;]+)\s*$/im)?.[1]?.toLowerCase();
  const action = raw.match(/^Action:\s*(failed|delayed|delivered|relayed|expanded)\s*$/im)?.[1]?.toLowerCase();
  const status = raw.match(/^Status:\s*([245]\.\d\.\d+)\s*$/im)?.[1];
  const diagnostic = raw.match(/^Diagnostic-Code:\s*smtp;\s*([245]\d\d)\b/im)?.[1];
  if (!messageId || !recipient || !action) return null;
  return { messageId, recipient, action, status: status ?? null, responseCode: diagnostic ? Number(diagnostic) : null };
}
