// PostgreSQL: domain ownership.
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { REVALIDATE_AFTER_MS, REVALIDATE_MISSES } from '../access.js';
import { normalizeMailDomain, domainVerificationRecord } from '../domain-verification.js';
import { httpError } from '../rules.js';
import { keyDigest, requireOwner, transaction, assertRoom, deleteOne } from './context.js';
export async function deleteDomain(store, { apiKey, domain } = {}) {
    return deleteOne(store, apiKey, 'manage', 'DELETE FROM postry_verified_domains WHERE tenant_id=$1 AND project_id=$2 AND domain=$3', normalizeMailDomain(domain), 'domain');
}
// Ownership is not permanent: a domain whose proof stays absent is unverified.
export async function revalidateDomains(store, { resolver = store.domainResolver, now: at = new Date(), limit = 20 } = {}) {
    const due = new Date(at.getTime() - REVALIDATE_AFTER_MS).toISOString();
    const { rows: domains } = await store.pool.query(`SELECT domain,tenant_id AS "tenantId",project_id AS "projectId",verification_digest AS digest,misses
    FROM postry_verified_domains WHERE verified_at IS NOT NULL AND coalesce(checked_at,verified_at)<=$1
    ORDER BY coalesce(checked_at,verified_at) LIMIT $2`, [due, limit]);
    let revoked = 0;
    for (const row of domains) {
        let proven = false;
        try {
            const txt = await resolver.resolveTxt(`_postry-verification.${row.domain}`);
            proven = txt.map((parts) => (Array.isArray(parts) ? parts.join('') : String(parts)))
                .some((value) => value.startsWith('postry-verification=') && keyDigest(value.slice('postry-verification='.length)) === row.digest);
        }
        catch (error) {
            if (!['ENODATA', 'ENOTFOUND'].includes(error.code))
                continue; // a DNS outage is not evidence
        }
        const misses = proven ? 0 : row.misses + 1;
        const revoke = misses >= REVALIDATE_MISSES;
        if (revoke)
            revoked += 1;
        await store.pool.query(`UPDATE postry_verified_domains SET checked_at=$1,misses=$2,verified_at=CASE WHEN $3 THEN NULL ELSE verified_at END
      WHERE domain=$4 AND tenant_id=$5 AND project_id=$6`, [at.toISOString(), revoke ? 0 : misses, revoke, row.domain, row.tenantId, row.projectId]);
    }
    return { checked: domains.length, revoked };
}
export async function createDomain(store, { apiKey, domain }) {
    const owner = await requireOwner(store, apiKey, 'manage');
    const normalized = normalizeMailDomain(domain);
    const token = randomBytes(32).toString('base64url');
    try {
        await transaction(store, async (client) => {
            await assertRoom(store, client, 'postry_verified_domains', 'domains', owner);
            await client.query(`INSERT INTO postry_verified_domains(domain,tenant_id,project_id,verification_digest)
        VALUES($1,$2,$3,$4)`, [normalized, owner.tenantId, owner.projectId, keyDigest(token)]);
        });
    }
    catch (error) {
        if (error.code === '23505')
            throw httpError('domain verification is already pending for this project', 409);
        throw error;
    }
    return { domain: normalized, verified: false, verificationRecord: domainVerificationRecord(normalized, token) };
}
export async function verifyDomain(store, { apiKey, domain, resolver = store.domainResolver }) {
    const owner = await requireOwner(store, apiKey, 'manage');
    const normalized = normalizeMailDomain(domain);
    const result = await store.pool.query(`SELECT verification_digest,verified_at AS "verifiedAt" FROM postry_verified_domains
    WHERE domain=$1 AND tenant_id=$2 AND project_id=$3`, [normalized, owner.tenantId, owner.projectId]);
    if (!result.rowCount)
        throw httpError('domain not found', 404);
    if (result.rows[0].verifiedAt)
        return { domain: normalized, verified: true, verifiedAt: result.rows[0].verifiedAt };
    let txt;
    try {
        txt = await resolver.resolveTxt(`_postry-verification.${normalized}`);
    }
    catch (error) {
        if (['ENODATA', 'ENOTFOUND'].includes(error.code))
            throw httpError('domain verification TXT record not found', 403);
        throw httpError('domain verification DNS lookup failed', 503);
    }
    const values = txt.map((parts) => Array.isArray(parts) ? parts.join('') : String(parts));
    const match = values.find((value) => value.startsWith('postry-verification='));
    const supplied = match ? keyDigest(match.slice('postry-verification='.length)) : null;
    const expected = result.rows[0].verification_digest;
    if (!supplied || supplied.length !== expected.length || !timingSafeEqual(Buffer.from(supplied), Buffer.from(expected))) {
        throw httpError('domain verification TXT value does not match', 403);
    }
    const client = await store.pool.connect();
    try {
        await client.query('BEGIN');
        const locked = await client.query(`SELECT verified_at AS "verifiedAt" FROM postry_verified_domains
      WHERE domain=$1 AND tenant_id=$2 AND project_id=$3 FOR UPDATE`, [normalized, owner.tenantId, owner.projectId]);
        if (!locked.rowCount)
            throw httpError('domain not found', 404);
        if (locked.rows[0].verifiedAt) {
            await client.query('COMMIT');
            return { domain: normalized, verified: true, verifiedAt: locked.rows[0].verifiedAt };
        }
        const competitor = await client.query(`SELECT 1 FROM postry_verified_domains WHERE domain=$1 AND verified_at IS NOT NULL
      AND (tenant_id<>$2 OR project_id<>$3)`, [normalized, owner.tenantId, owner.projectId]);
        if (competitor.rowCount)
            throw httpError('domain is already verified by another project', 409);
        const verified = await client.query(`UPDATE postry_verified_domains SET verified_at=clock_timestamp()
      WHERE domain=$1 AND tenant_id=$2 AND project_id=$3 AND verified_at IS NULL RETURNING verified_at AS "verifiedAt"`, [normalized, owner.tenantId, owner.projectId]);
        await client.query('COMMIT');
        return { domain: normalized, verified: true, verifiedAt: verified.rows[0].verifiedAt };
    }
    catch (error) {
        await client.query('ROLLBACK');
        if (error.code === '23505')
            throw httpError('domain is already verified by another project', 409);
        throw error;
    }
    finally {
        client.release();
    }
}
export async function listDomains(store, { apiKey } = {}) {
    const owner = await requireOwner(store, apiKey, 'read');
    const result = await store.pool.query(`SELECT domain,verified_at AS "verifiedAt" FROM postry_verified_domains
    WHERE tenant_id=$1 AND project_id=$2 ORDER BY domain`, [owner.tenantId, owner.projectId]);
    return result.rows.map((row) => ({ ...row, verified: Boolean(row.verifiedAt) }));
}
