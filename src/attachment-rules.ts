// Attachment validation. Pure: no storage, no network.
import { createHash } from 'node:crypto';

export const MAX_ATTACHMENTS = 10;
export const MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024;
export const MAX_ATTACHMENTS_BYTES = 10 * 1024 * 1024;

export interface Attachment { filename: string; contentType: string; content: Buffer; size: number; sha256: string; unreachable?: boolean }

const failure = (message: string, statusCode = 400) => Object.assign(new Error(message), { statusCode });
export const sha256 = (bytes: Buffer): string => createHash('sha256').update(bytes).digest('hex');

function decodeContent(content: unknown): Buffer {
  if (content instanceof Uint8Array) return Buffer.from(content);
  if (typeof content !== 'string' || content.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(content)) throw failure('attachment content must be bytes or base64');
  return Buffer.from(content, 'base64');
}

function validateOne(input: any): Attachment {
  const { filename, contentType = 'application/octet-stream' } = input ?? {};
  // A bare file name: nothing a recipient could mistake for a path.
  if (typeof filename !== 'string' || !filename || Buffer.byteLength(filename) > 100 || /[\\/\u0000-\u001f\u007f]/.test(filename) || filename === '.' || filename === '..') {
    throw failure('attachment filename is invalid');
  }
  if (typeof contentType !== 'string' || contentType.length > 100 || !/^(?!multipart\/|message\/)[\w.+-]+\/[\w.+-]+$/i.test(contentType)) throw failure('attachment contentType is invalid');
  const content = decodeContent(input.content);
  if (content.length > MAX_ATTACHMENT_BYTES) throw failure('an attachment exceeds 5 MiB', 413);
  return { filename, contentType, content, size: content.length, sha256: sha256(content) };
}

export function validateAttachments(input: unknown): Attachment[] | undefined {
  if (input === undefined || input === null) return undefined;
  if (!Array.isArray(input) || input.length > MAX_ATTACHMENTS) throw failure(`attachments must be an array of at most ${MAX_ATTACHMENTS} files`);
  const attachments = input.map(validateOne);
  if (attachments.reduce((total, { size }) => total + size, 0) > MAX_ATTACHMENTS_BYTES) throw failure('attachments exceed 10 MiB', 413);
  return attachments.length ? attachments : undefined;
}
