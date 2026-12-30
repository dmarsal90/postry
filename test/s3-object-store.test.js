import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import { S3ObjectStore } from '../src/s3-object-store.js';

test('S3-compatible object store signs requests and round-trips objects against a loopback fixture', async (t) => {
  const objects = new Map();
  const server = createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    const signature = request.headers.authorization ?? '';
    assert.match(signature, /^AWS4-HMAC-SHA256 Credential=local-access\/\d{8}\/us-east-1\/s3\/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature=[a-f0-9]{64}$/);
    assert.equal(request.headers['x-amz-content-sha256'], createHash('sha256').update(body).digest('hex'));
    if (request.method === 'PUT') {
      objects.set(request.url, { body, contentType: request.headers['content-type'] });
      response.writeHead(200, { etag: '"local-etag"' }).end();
    } else if (request.method === 'GET' && objects.has(request.url)) {
      const object = objects.get(request.url);
      response.writeHead(200, { 'content-type': object.contentType }).end(object.body);
    } else if (request.method === 'DELETE') {
      objects.delete(request.url);
      response.writeHead(204).end();
    } else response.writeHead(404).end();
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const store = new S3ObjectStore({ endpoint: `http://127.0.0.1:${server.address().port}`, bucket: 'postry-test',
    accessKeyId: 'local-access', secretAccessKey: 'local-secret', clock: () => new Date('2026-12-25T12:34:56.789Z') });
  const body = Buffer.from('message body');
  const object = { tenantId: 'tenant-a', projectId: 'project-a', key: 'messages/1.txt' };
  assert.deepEqual(await store.put(object, body, { contentType: 'text/plain' }), { key: object.key, etag: '"local-etag"' });
  assert.equal(objects.has('/postry-test/tenant-a/project-a/messages/1.txt'), true);
  const found = await store.get(object);
  assert.equal(found.contentType, 'text/plain');
  assert.deepEqual(found.body, body);
  assert.equal(await store.delete(object), true);
  await assert.rejects(store.get(object), { statusCode: 502, upstreamStatus: 404 });
  assert.throws(() => new S3ObjectStore({ endpoint: 'http://storage.example.test', bucket: 'postry-test', accessKeyId: 'a', secretAccessKey: 'b' }), /HTTPS/);
  await assert.rejects(store.put({ ...object, key: '../outside' }, body), /object key is invalid/);
});
