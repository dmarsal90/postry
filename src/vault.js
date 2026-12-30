// Optional AES-256-GCM sealing of message bodies at rest. Keys stay with the integrator.
// Addresses, subjects and metadata are not sealed.
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
const PREFIX = '\u0001pe1:';
const CONTEXT_PREFIX = '\u0001pe2:';
// Without a key, content that looks sealed (anyone can mail us those bytes) is stored behind this marker.
const LITERAL_PREFIX = '\u0001p00:';
const looksStored = (text) => [PREFIX, CONTEXT_PREFIX, LITERAL_PREFIX].some((prefix) => text.startsWith(prefix));
export const SEALED_COLUMNS = [['drafts', ['text_body', 'html_body']], ['templates', ['text_body', 'html_body']], ['template_versions', ['text_body', 'html_body']],
    ['messages', ['text_body', 'html_body']], ['provider_connections', ['secret']], ['webhooks', ['secret']], ['inbound_messages', ['text_body', 'html_body', 'raw_mime']]];
const SEALED_SHAPE = /^\u0001pe[12]:[A-Za-z0-9_-]{1,32}:[A-Za-z0-9+/]{38,}={0,2}$/;
// Upgrade from databases written before LITERAL_PREFIX existed: a row is really sealed only when every column is,
// because one configuration wrote them together (and received MIME always has line breaks, ciphertext never).
// Returns the columns of an unsealed row that only look sealed, already marked as literal text.
export function markLookalikes(row, columns) {
    const stored = columns.map((column) => [column, Buffer.isBuffer(row[column]) ? row[column].toString('latin1') : String(row[column])]);
    if (stored.every(([, value]) => SEALED_SHAPE.test(value)))
        return [];
    return stored.filter(([, value]) => value.startsWith(PREFIX) || value.startsWith(CONTEXT_PREFIX))
        .map(([column]) => [column, Buffer.isBuffer(row[column]) ? Buffer.concat([Buffer.from(LITERAL_PREFIX, 'latin1'), row[column]]) : `${LITERAL_PREFIX}${row[column]}`]);
}
export function createVault(encryption) {
    let config = null;
    const use = (next) => {
        if (next === undefined || next === null) {
            config = null;
            return;
        }
        const { activeKey, keys } = next;
        if (typeof activeKey !== 'string' || !/^[A-Za-z0-9_-]{1,32}$/.test(activeKey) || !keys || !Object.hasOwn(keys, activeKey))
            throw new TypeError('encryption.activeKey must name a key in encryption.keys');
        for (const [id, key] of Object.entries(keys)) {
            if (!/^[A-Za-z0-9_-]{1,32}$/.test(id) || !Buffer.isBuffer(key) || key.length !== 32)
                throw new TypeError('encryption keys must be 32-byte Buffers');
        }
        config = { activeKey, keys };
    };
    use(encryption);
    const encrypt = (plain, context) => {
        if (typeof context !== 'string' || !context || context.length > 512)
            throw new TypeError('encryption context is required');
        const iv = randomBytes(12);
        const { activeKey, keys } = config;
        const cipher = createCipheriv('aes-256-gcm', keys[activeKey], iv);
        cipher.setAAD(Buffer.from(`${activeKey}\0${context}`));
        const body = Buffer.concat([cipher.update(plain), cipher.final()]);
        return `${CONTEXT_PREFIX}${activeKey}:${Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64')}`;
    };
    const decrypt = (sealed, context) => {
        const version = sealed.startsWith(CONTEXT_PREFIX) ? CONTEXT_PREFIX : PREFIX;
        const [id = '', data = ''] = sealed.slice(version.length).split(':', 2);
        if (!config || !Object.hasOwn(config.keys, id))
            throw Object.assign(new Error('encryption key is not available'), { code: 'ENCRYPTION_KEY_MISSING' });
        const bytes = Buffer.from(data, 'base64');
        if (bytes.length < 28)
            throw new Error('encrypted value is malformed');
        const decipher = createDecipheriv('aes-256-gcm', config.keys[id], bytes.subarray(0, 12));
        if (version === CONTEXT_PREFIX) {
            if (typeof context !== 'string' || !context || context.length > 512)
                throw new TypeError('encryption context is required');
            decipher.setAAD(Buffer.from(`${id}\0${context}`));
        }
        else {
            // pe1 values remain readable for compatibility; reencrypt() upgrades them to pe2.
            decipher.setAAD(Buffer.from(id));
        }
        decipher.setAuthTag(bytes.subarray(12, 28));
        return Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]);
    };
    return {
        use,
        get enabled() { return config !== null; },
        seal: (text, context) => {
            if (config)
                return encrypt(Buffer.from(text, 'utf8'), context);
            return looksStored(text) ? `${LITERAL_PREFIX}${text}` : text;
        },
        sealBytes: (bytes, context) => {
            if (config)
                return Buffer.from(encrypt(bytes, context), 'latin1');
            return looksStored(bytes.subarray(0, 8).toString('latin1')) ? Buffer.concat([Buffer.from(LITERAL_PREFIX, 'latin1'), bytes]) : bytes;
        },
        open: (value, context) => {
            if (typeof value !== 'string')
                return value;
            if (value.startsWith(LITERAL_PREFIX))
                return value.slice(LITERAL_PREFIX.length);
            return value.startsWith(PREFIX) || value.startsWith(CONTEXT_PREFIX) ? decrypt(value, context).toString('utf8') : value;
        },
        openBytes: (value, context) => {
            const bytes = Buffer.from(value);
            const stored = bytes.toString('latin1');
            if (stored.startsWith(LITERAL_PREFIX))
                return bytes.subarray(LITERAL_PREFIX.length);
            return stored.startsWith(PREFIX) || stored.startsWith(CONTEXT_PREFIX) ? decrypt(stored, context) : bytes;
        },
        // True when a stored value must be rewritten to use the active key.
        stale: (value) => {
            if (!config)
                return false;
            const encoded = Buffer.from(value).toString('latin1');
            return !encoded.startsWith(`${CONTEXT_PREFIX}${config.activeKey}:`);
        },
    };
}
export const encryptionContext = (table, id, column, tenantId, projectId) => {
    if (typeof table !== 'string' || !/^[a-z_]{1,64}$/.test(table) || typeof id !== 'string' || !id || id.length > 10_000 ||
        typeof column !== 'string' || !/^[a-z_]{1,64}$/.test(column) || typeof tenantId !== 'string' || !tenantId || tenantId.length > 10_000 ||
        typeof projectId !== 'string' || !projectId || projectId.length > 10_000)
        throw new TypeError('encryption context parts are invalid');
    const scope = JSON.stringify([tenantId, projectId, table, id, column]);
    return `postry:${createHash('sha256').update(scope).digest('hex')}`;
};
