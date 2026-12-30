// How `postry stop` reaches a running `postry start`: a local socket beside the data, not a process id that may have been reused.
import { createHash } from 'node:crypto';
import { lstatSync, mkdirSync, unlinkSync } from 'node:fs';
import { connect, createServer } from 'node:net';
import { join, resolve } from 'node:path';

export function controlPath(dataDir) {
  if (process.platform === 'win32') return `\\\\.\\pipe\\postry-${createHash('sha256').update(resolve(dataDir)).digest('hex').slice(0, 32)}`;
  const path = join(resolve(dataDir), 'postry.sock');
  // The operating system cuts longer socket names short.
  if (Buffer.byteLength(path) > 100) throw new Error('the data directory path is too long for the control socket; use a shorter --data-dir');
  return path;
}

// Resolves with the reply, or null when nothing is listening.
function ask(path, command) {
  return new Promise((done, reject) => {
    let reply = '';
    const socket = connect(path, () => { if (command) socket.write(`${command}\n`); else socket.end(); });
    socket.setEncoding('utf8');
    socket.on('data', (chunk) => { reply += chunk; });
    socket.on('end', () => done(reply.trim()));
    socket.on('error', (/** @type {NodeJS.ErrnoException} */ error) => (['ENOENT', 'ECONNREFUSED'].includes(error.code ?? '') ? done(null) : reject(error)));
  });
}

// `onStop` must finish the shutdown; the caller of `stop` hears back only after it has.
export async function listenControl(dataDir, onStop) {
  const path = controlPath(dataDir);
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  if (await ask(path) !== null) throw new Error('Postry is already running on this data directory');
  // Left behind by a process that was killed.
  if (process.platform !== 'win32' && lstatSync(path, { throwIfNoEntry: false })?.isSocket()) unlinkSync(path);
  let waiting;
  const open = new Set();
  const server = createServer((socket) => {
    open.add(socket);
    socket.on('close', () => open.delete(socket));
    socket.on('error', () => {});
    socket.once('data', (data) => {
      if (String(data).trim() !== 'stop') return socket.end();
      waiting = socket;
      onStop();
    });
  });
  await new Promise((done, reject) => {
    server.once('error', reject);
    // The socket is created by this call: the mask keeps it closed to other users from its first instant.
    const mask = process.umask(0o177);
    try { server.listen(path, () => done(undefined)); } finally { process.umask(mask); }
  });
  return { close: (reply = 'stopped') => {
    server.close();
    // A client that just stays connected must not keep the process alive.
    for (const socket of open) if (socket !== waiting) socket.destroy();
    waiting?.end(reply, () => waiting.destroy());
  } };
}

export async function requestStop(dataDir) {
  const reply = await ask(controlPath(dataDir), 'stop');
  if (reply === null) throw new Error('Postry is not running on this data directory');
  if (reply !== 'stopped') throw new Error('Postry did not confirm that it stopped');
}
