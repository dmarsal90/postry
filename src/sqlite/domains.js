// SQLite: domain ownership.
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { REVALIDATE_AFTER_MS, REVALIDATE_MISSES } from '../access.js';
import { normalizeMailDomain, domainVerificationRecord } from '../domain-verification.js';
import { now, digest, assertOpen, authenticate, assertRoom, deleteOne } from './context.js';
export function createDomain(store, { apiKey, domain }) {
    assertOpen(store);
    const owner = authenticate(store, apiKey, 'manage');
    if (!owner)
        throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    const normalized = normalizeMailDomain(domain);
    if (!store.smtpTransport && owner.tenant_id === 'local' && normalized.endsWith('.test')) {
        return { domain: normalized, verified: true, localOnly: true };
    }
    assertRoom(store, 'verified_domains', 'domains', owner);
    const token = randomBytes(32).toString('base64url');
    try {
        store.db.prepare('INSERT INTO verified_domains(domain,tenant_id,project_id,verification_digest,created_at) VALUES(?,?,?,?,?)')
            .run(normalized, owner.tenant_id, owner.project_id, digest(token), now());
    }
    catch (error) {
        if (error.code === 'ERR_SQLITE_ERROR' && /UNIQUE constraint failed/.test(error.message))
            throw Object.assign(new Error('domain verification is already pending for this project'), { statusCode: 409 });
        throw error;
    }
    return { domain: normalized, verified: false, verificationRecord: domainVerificationRecord(normalized, token) };
}
export async function verifyDomain(store, { apiKey, domain, resolver = store.domainResolver }) {
    assertOpen(store);
    const owner = authenticate(store, apiKey, 'manage');
    if (!owner)
        throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    const normalized = normalizeMailDomain(domain);
    const record = store.db.prepare('SELECT verification_digest,verified_at FROM verified_domains WHERE domain=? AND tenant_id=? AND project_id=?')
        .get(normalized, owner.tenant_id, owner.project_id);
    if (!record)
        throw Object.assign(new Error('domain not found'), { statusCode: 404 });
    if (record.verified_at)
        return { domain: normalized, verified: true, verifiedAt: record.verified_at };
    let txt;
    try {
        txt = await resolver.resolveTxt(`_postry-verification.${normalized}`);
    }
    catch (error) {
        if (['ENODATA', 'ENOTFOUND'].includes(error.code))
            throw Object.assign(new Error('domain verification TXT record not found'), { statusCode: 403 });
        throw Object.assign(new Error('domain verification DNS lookup failed'), { statusCode: 503 });
    }
    const values = txt.map((parts) => Array.isArray(parts) ? parts.join('') : String(parts));
    const match = values.find((value) => value.startsWith('postry-verification='));
    const supplied = match ? digest(match.slice('postry-verification='.length)) : null;
    if (!supplied || supplied.length !== record.verification_digest.length || !timingSafeEqual(supplied, record.verification_digest)) {
        throw Object.assign(new Error('domain verification TXT value does not match'), { statusCode: 403 });
    }
    const verifiedAt = now();
    store.db.exec('BEGIN IMMEDIATE');
    try {
        const competitor = store.db.prepare('SELECT tenant_id,project_id FROM verified_domains WHERE domain=? AND verified_at IS NOT NULL AND (tenant_id<>? OR project_id<>?)')
            .get(normalized, owner.tenant_id, owner.project_id);
        if (competitor)
            throw Object.assign(new Error('domain is already verified by another project'), { statusCode: 409 });
        const update = store.db.prepare('UPDATE verified_domains SET verified_at=? WHERE domain=? AND tenant_id=? AND project_id=? AND verified_at IS NULL')
            .run(verifiedAt, normalized, owner.tenant_id, owner.project_id);
        if (!update.changes) {
            const current = store.db.prepare('SELECT verified_at FROM verified_domains WHERE domain=? AND tenant_id=? AND project_id=?').get(normalized, owner.tenant_id, owner.project_id);
            if (!current)
                throw Object.assign(new Error('domain not found'), { statusCode: 404 });
            store.db.exec('COMMIT');
            return { domain: normalized, verified: true, verifiedAt: current.verified_at };
        }
        store.db.exec('COMMIT');
        return { domain: normalized, verified: true, verifiedAt };
    }
    catch (error) {
        store.db.exec('ROLLBACK');
        throw error;
    }
}
export function listDomains(store, { apiKey } = {}) {
    const owner = authenticate(store, apiKey, 'read');
    if (!owner)
        throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    return store.db.prepare('SELECT domain,verified_at AS verifiedAt FROM verified_domains WHERE tenant_id=? AND project_id=? ORDER BY domain')
        .all(owner.tenant_id, owner.project_id).map((row) => ({ ...row, verified: Boolean(row.verifiedAt) }));
}
export function deleteDomain(store, { apiKey, domain } = {}) {
    return deleteOne(store, apiKey, 'manage', 'DELETE FROM verified_domains WHERE tenant_id=? AND project_id=? AND domain=?', normalizeMailDomain(domain), 'domain');
}
// Ownership is not permanent: a domain whose proof stays absent is unverified.
export async function revalidateDomains(store, { resolver = store.domainResolver, now: at = new Date(), limit = 20 } = {}) {
    assertOpen(store);
    const due = new Date(at.getTime() - REVALIDATE_AFTER_MS).toISOString();
    const domains = store.db.prepare(`SELECT domain,tenant_id,project_id,verification_digest,misses FROM verified_domains
    WHERE verified_at IS NOT NULL AND coalesce(checked_at,verified_at)<=? ORDER BY coalesce(checked_at,verified_at) LIMIT ?`).all(due, limit);
    let revoked = 0;
    for (const row of domains) {
        let proven = false;
        try {
            const txt = await resolver.resolveTxt(`_postry-verification.${row.domain}`);
            proven = txt.map((parts) => (Array.isArray(parts) ? parts.join('') : String(parts)))
                .some((value) => value.startsWith('postry-verification=') && digest(value.slice('postry-verification='.length)).equals(row.verification_digest));
        }
        catch (error) {
            if (!['ENODATA', 'ENOTFOUND'].includes(error.code))
                continue; // a DNS outage is not evidence
        }
        if (store.closed)
            break;
        const misses = proven ? 0 : row.misses + 1;
        const revoke = misses >= REVALIDATE_MISSES;
        if (revoke)
            revoked += 1;
        store.db.prepare(`UPDATE verified_domains SET checked_at=?,misses=?,verified_at=CASE WHEN ? THEN NULL ELSE verified_at END
      WHERE domain=? AND tenant_id=? AND project_id=?`).run(at.toISOString(), revoke ? 0 : misses, revoke ? 1 : 0, row.domain, row.tenant_id, row.project_id);
    }
    return { checked: domains.length, revoked };
}
