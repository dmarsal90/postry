// The local attachment file store and the reading of inbound MIME. Bytes live outside the database.
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { simpleParser } from 'mailparser';
import type { BlobRef } from '../types/common.js';
import { sha256, type Attachment } from './attachment-rules.js';

export async function inboundAttachments(rawMime: Buffer): Promise<Attachment[]> {
  const parsed = await simpleParser(rawMime);
  return parsed.attachments.map((item, index) => ({ filename: item.filename ?? `attachment-${index + 1}`, contentType: item.contentType,
    content: item.content, size: item.content.length, sha256: sha256(item.content) }));
}

// The default store: one file per attachment under a private directory, addressed by hashed ids only.
export class LocalBlobStore {
  constructor(readonly root: string) {}

  #path({ tenantId, projectId, key }: BlobRef): string {
    if (!/^[A-Za-z0-9-]{1,64}$/.test(key)) throw new TypeError('object key is invalid');
    return join(this.root, sha256(Buffer.from(tenantId)).slice(0, 32), sha256(Buffer.from(projectId)).slice(0, 32), key);
  }

  put(object: BlobRef, body: Buffer): void {
    const path = this.#path(object);
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    writeFileSync(`${path}.tmp`, body, { mode: 0o600 });
    renameSync(`${path}.tmp`, path);
  }

  get(object: BlobRef): { body: Buffer } {
    return { body: readFileSync(this.#path(object)) };
  }

  delete(object: BlobRef): void {
    rmSync(this.#path(object), { force: true });
  }
}
