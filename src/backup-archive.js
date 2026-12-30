// Encrypted backup: one file holding the database and the attachment files, sealed with AES-256-GCM.
// Layout: magic | salt(16) | iv(12) | ciphertext | tag(16). Plaintext: (nameLength u16 | name | size u48 | bytes)* | u16 0.
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { closeSync, fstatSync, mkdirSync, openSync, readSync, writeSync } from 'node:fs';
import { dirname, join } from 'node:path';
const MAGIC = Buffer.from('POSTRYB1');
const HEADER = MAGIC.length + 28;
const TAG = 16;
const CHUNK = 1 << 20;
// Names are read before the file is authenticated, so only these can ever be written.
const NAME = /^(database|attachments\/[0-9a-f]{32}\/[0-9a-f]{32}\/[A-Za-z0-9-]{1,64})$/;
export function assertBackupKey(key) {
    if (!Buffer.isBuffer(key) || key.length !== 32)
        throw new TypeError('encryptionKey must be a 32-byte Buffer');
}
const derive = (key, salt) => Buffer.from(hkdfSync('sha256', key, salt, 'postry-backup', 32));
function writeAll(file, bytes) {
    for (let done = 0; done < bytes.length;)
        done += writeSync(file, bytes, done);
}
function readExact(file, length) {
    const bytes = Buffer.alloc(length);
    for (let done = 0; done < length;) {
        const read = readSync(file, bytes, done, length - done, null);
        if (!read)
            throw new Error('file is shorter than expected');
        done += read;
    }
    return bytes;
}
// shortcut: GCM allows 64 GiB under one key and nonce; split into segments before a backup gets near it.
export function sealArchive(entries, destination, key) {
    const salt = randomBytes(16);
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', derive(key, salt), iv);
    cipher.setAAD(Buffer.concat([MAGIC, salt]));
    const target = openSync(destination, 'wx', 0o600);
    const push = (bytes) => writeAll(target, cipher.update(bytes));
    try {
        writeAll(target, Buffer.concat([MAGIC, salt, iv]));
        for (const { name, path } of entries) {
            const source = openSync(path, 'r');
            try {
                const { size } = fstatSync(source);
                const head = Buffer.alloc(2 + name.length + 6);
                head.writeUInt16BE(name.length);
                head.write(name, 2, 'ascii');
                head.writeUIntBE(size, 2 + name.length, 6);
                push(head);
                for (let left = size; left > 0; left -= CHUNK)
                    push(readExact(source, Math.min(left, CHUNK)));
            }
            finally {
                closeSync(source);
            }
        }
        push(Buffer.alloc(2));
        writeAll(target, Buffer.concat([cipher.final(), cipher.getAuthTag()]));
    }
    finally {
        closeSync(target);
    }
}
export function isArchive(path) {
    const file = openSync(path, 'r');
    try {
        const start = Buffer.alloc(MAGIC.length);
        readSync(file, start, 0, MAGIC.length, 0);
        return start.equals(MAGIC);
    }
    finally {
        closeSync(file);
    }
}
function extract(next, directory) {
    for (let length = next(2).readUInt16BE(); length; length = next(2).readUInt16BE()) {
        const name = next(length).toString('ascii');
        if (!NAME.test(name))
            throw new Error('unexpected entry');
        const path = join(directory, name);
        mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
        const target = openSync(path, 'wx', 0o600);
        try {
            for (let left = next(6).readUIntBE(0, 6); left > 0; left -= CHUNK)
                writeAll(target, next(Math.min(left, CHUNK)));
        }
        finally {
            closeSync(target);
        }
    }
}
// Writes the entries under an empty directory. Nothing in it may be used unless this returns.
export function openArchive(source, directory, key) {
    const file = openSync(source, 'r');
    try {
        let left = fstatSync(file).size - HEADER - TAG;
        if (left < 2)
            throw new Error('file is too short');
        const header = readExact(file, HEADER);
        const salt = header.subarray(MAGIC.length, MAGIC.length + 16);
        const decipher = createDecipheriv('aes-256-gcm', derive(key, salt), header.subarray(MAGIC.length + 16));
        decipher.setAAD(Buffer.concat([MAGIC, salt]));
        const tag = Buffer.alloc(TAG);
        readSync(file, tag, 0, TAG, HEADER + left);
        decipher.setAuthTag(tag);
        extract((length) => {
            if (length > left)
                throw new Error('entry runs past the end');
            left -= length;
            return decipher.update(readExact(file, length));
        }, directory);
        if (left)
            throw new Error('unexpected trailing data');
        decipher.final();
    }
    catch (error) {
        // A full disk or a permission problem is not a bad key.
        if (error.syscall)
            throw error;
        throw new Error('backup cannot be decrypted: wrong key or altered file', { cause: error });
    }
    finally {
        closeSync(file);
    }
}
