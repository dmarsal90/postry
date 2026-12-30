import { createHash, createHmac } from 'node:crypto';
import type { BlobRef } from '../types/common.js';

interface S3Options { endpoint?: string; region?: string; bucket?: string; accessKeyId?: string; secretAccessKey?: string; fetchImpl?: typeof fetch; clock?: () => Date }

const sha256 = (value: string | Buffer) => createHash('sha256').update(value).digest('hex');
const hmac = (key: string | Buffer, value: string) => createHmac('sha256', key).update(value).digest();
const encodePart = (value: string) => encodeURIComponent(value).replace(/[!'()*]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`);

function scopedKey({ tenantId, projectId, key }: Partial<BlobRef> = {}): string {
  for (const [name, value] of [['tenantId', tenantId], ['projectId', projectId]]) {
    if (typeof value !== 'string' || !/^[a-zA-Z0-9_-]{1,128}$/.test(value)) throw new TypeError(`${name} is invalid`);
  }
  if (typeof key !== 'string' || !key || key.length > 900 || key.startsWith('/') || key.split('/').some((part) => !part || part === '.' || part === '..')) {
    throw new TypeError('object key is invalid');
  }
  return `${tenantId}/${projectId}/${key}`;
}

function signingKey(secret: string, date: string, region: string): Buffer {
  const dateKey = hmac(`AWS4${secret}`, date);
  const regionKey = hmac(dateKey, region);
  const serviceKey = hmac(regionKey, 's3');
  return hmac(serviceKey, 'aws4_request');
}

// The status of the store is not the answer to our caller: its 403 or 404 is our failure, not theirs.
const upstream = (method: string, status: number) =>
  Object.assign(new Error(`S3 ${method} failed with status ${status}`), { statusCode: 502, upstreamStatus: status });

function parseEndpoint(endpoint: unknown): URL {
  let url;
  try { url = new URL(endpoint as string); } catch { throw new TypeError('endpoint must be a valid URL'); }
  const loopback = ['127.0.0.1', '::1', 'localhost'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) throw new TypeError('S3 endpoint must use HTTPS except for loopback tests');
  if (url.username || url.password || url.search || url.hash) throw new TypeError('endpoint must not contain credentials, query, or fragment');
  return url;
}

export class S3ObjectStore {
  endpoint: URL;
  region: string;
  bucket: string;
  accessKeyId: string;
  secretAccessKey: string;
  fetchImpl: typeof fetch;
  clock: () => Date;

  constructor({ endpoint, region = 'us-east-1', bucket, accessKeyId, secretAccessKey, fetchImpl = fetch, clock = () => new Date() }: S3Options = {}) {
    const url = parseEndpoint(endpoint);
    if (typeof region !== 'string' || !/^[a-z0-9-]{1,40}$/.test(region)) throw new TypeError('region is invalid');
    if (typeof bucket !== 'string' || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket)) throw new TypeError('bucket is invalid');
    if (typeof accessKeyId !== 'string' || !accessKeyId || typeof secretAccessKey !== 'string' || !secretAccessKey) throw new TypeError('S3 credentials are required');
    this.endpoint = url;
    this.region = region;
    this.bucket = bucket;
    this.accessKeyId = accessKeyId;
    this.secretAccessKey = secretAccessKey;
    this.fetchImpl = fetchImpl;
    this.clock = clock;
  }

  #request(method: string, key: string, body?: Buffer | string, contentType = 'application/octet-stream'): Promise<Response> {
    if (typeof key !== 'string' || !key || key.length > 1024 || key.startsWith('/') || key.split('/').some((part) => !part || part === '.' || part === '..')) {
      throw new TypeError('object key is invalid');
    }
    const path = `${this.endpoint.pathname.replace(/\/$/, '')}/${encodePart(this.bucket)}/${key.split('/').map(encodePart).join('/')}`;
    const url = new URL(path || '/', this.endpoint.origin);
    const payload = body === undefined ? Buffer.alloc(0) : Buffer.from(body as Uint8Array);
    const payloadHash = sha256(payload);
    const dateTime = this.clock().toISOString().replace(/[:-]|\.\d{3}/g, '');
    const date = dateTime.slice(0, 8);
    const headers: Record<string, string> = {
      'content-type': contentType,
      'host': url.host,
      'x-amz-content-sha256': payloadHash,
      'x-amz-date': dateTime,
    };
    const signedHeaders = 'content-type;host;x-amz-content-sha256;x-amz-date';
    const canonicalHeaders = `content-type:${headers['content-type']}\nhost:${headers.host}\nx-amz-content-sha256:${payloadHash}\nx-amz-date:${dateTime}\n`;
    const canonicalRequest = [method, url.pathname, '', canonicalHeaders, signedHeaders, payloadHash].join('\n');
    const scope = `${date}/${this.region}/s3/aws4_request`;
    const toSign = `AWS4-HMAC-SHA256\n${dateTime}\n${scope}\n${sha256(canonicalRequest)}`;
    const signature = createHmac('sha256', signingKey(this.secretAccessKey, date, this.region)).update(toSign).digest('hex');
    headers.authorization = `AWS4-HMAC-SHA256 Credential=${this.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
    return this.fetchImpl(url, { method, headers, body: method === 'GET' || method === 'DELETE' ? undefined : payload as Uint8Array<ArrayBuffer>, redirect: 'error',
      // Without a limit a stuck server would hold the send or the purge for ever.
      signal: AbortSignal.timeout(30_000) });
  }

  async put(object: BlobRef, body: Buffer | string, { contentType = 'application/octet-stream' }: { contentType?: string } = {}) {
    const key = scopedKey(object);
    const response = await this.#request('PUT', key, body, contentType);
    if (!response.ok) throw upstream('PUT', response.status);
    return { key: object.key, etag: response.headers.get('etag') };
  }

  async get(object: BlobRef) {
    const key = scopedKey(object);
    const response = await this.#request('GET', key);
    if (!response.ok) throw upstream('GET', response.status);
    return { key: object.key, body: Buffer.from(await response.arrayBuffer()), contentType: response.headers.get('content-type') };
  }

  async delete(object: BlobRef) {
    const key = scopedKey(object);
    const response = await this.#request('DELETE', key);
    if (!response.ok) throw upstream('DELETE', response.status);
    return true;
  }
}
