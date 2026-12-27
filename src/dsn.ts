export interface DeliveryStatusReport {
  messageId: string; token: string | undefined; recipient: string; action: string; status: string | null; responseCode: number | null;
}

export function parseDeliveryStatusReport(raw: unknown): DeliveryStatusReport | null {
  if (typeof raw !== 'string') return null;
  const unfolded = raw.replace(/\r?\n[ \t]+/g, ' ');
  // Checked line by line: one regex with two open-ended gaps is quadratic on a hostile header.
  const isReport = unfolded.split(/[\r\n]+/).some((line) => {
    const lower = line.toLowerCase();
    const type = lower.startsWith('content-type:') ? lower.indexOf('multipart/report') : -1;
    return type >= 0 && lower.includes('report-type=delivery-status', type);
  });
  if (!isReport) return null;
  // The reference is "<uuid>.<token>"; prefer a candidate that carries the token.
  const candidates = [...unfolded.matchAll(/^(?:Original-Envelope-Id:\s*|X-Postry-Message-ID:\s*|(?:Original-)?Message-ID:\s*<?(?=[a-f0-9.-]+@postry\.local))([a-f0-9-]{36})(?:\.([a-f0-9]{32}))?/gim)];
  const chosen = candidates.find((match) => match[2]) ?? candidates[0];
  const messageId = chosen?.[1];
  const token = chosen?.[2];
  const recipient = unfolded.match(/^(?:Final|Original)-Recipient:\s*rfc822;\s*([^\s;]+)\s*$/im)?.[1]?.toLowerCase();
  const action = unfolded.match(/^Action:\s*(failed|delayed|delivered|relayed|expanded)\s*$/im)?.[1]?.toLowerCase();
  const status = unfolded.match(/^Status:\s*([245]\.\d\.\d+)\s*$/im)?.[1];
  const diagnostic = unfolded.match(/^Diagnostic-Code:\s*smtp;\s*([245]\d\d)\b/im)?.[1];
  if (!messageId || !recipient || !action) return null;
  return { messageId, token, recipient, action, status: status ?? null, responseCode: diagnostic ? Number(diagnostic) : null };
}
