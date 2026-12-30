// A project export: one JSON record per line, written privately and published only when complete.
import { closeSync, existsSync, linkSync, mkdirSync, mkdtempSync, openSync, rmSync, writeSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import type { Attachment } from './attachment-rules.js';

export type ExportRecord = { type: 'message' | 'inbound' | 'event' } & Record<string, unknown>;

export function exportedAttachments(attachments: Attachment[]) {
  return attachments.map(({ content, ...attachment }) => ({ ...attachment, content: content?.toString('base64') ?? null }));
}

type Emit = (record: ExportRecord) => void;

export async function writeExport(destination: unknown, fill: (emit: Emit) => void | Promise<void>) {
  if (typeof destination !== 'string' || !destination) throw new TypeError('export destination is required');
  const target = resolve(destination);
  const exists = () => Object.assign(new Error('export destination already exists'), { code: 'EEXIST' });
  if (existsSync(target)) throw exists();
  mkdirSync(dirname(target), { recursive: true, mode: 0o700 });
  const staging = mkdtempSync(join(dirname(target), '.export-'));
  const counts = { message: 0, inbound: 0, event: 0 };
  let unavailableAttachments = 0;
  try {
    const partial = join(staging, 'export.ndjson');
    const file = openSync(partial, 'wx', 0o600);
    try {
      await fill((record) => {
        const line = Buffer.from(`${JSON.stringify(record)}\n`);
        for (let done = 0; done < line.length;) done += writeSync(file, line, done);
        counts[record.type] += 1;
        const attached = (record.attachments ?? []) as Array<{ content: unknown }>;
        unavailableAttachments += attached.filter((item) => item.content === null).length;
      });
    } finally { closeSync(file); }
    linkSync(partial, target);
  } finally { rmSync(staging, { recursive: true, force: true }); }
  return { path: target, messages: counts.message, inbound: counts.inbound, events: counts.event, unavailableAttachments };
}
