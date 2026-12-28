const TIMEOUT_MS = 30_000;
const MAX_RETRY_AFTER_MS = 6 * 60 * 60 * 1000;
// Network failures that happen before a single byte of the request can have left.
const NEVER_SENT = ['ENOTFOUND', 'EAI_AGAIN', 'ECONNREFUSED'];
const ENDPOINTS = {
    google: (raw) => ({ url: 'https://gmail.googleapis.com/upload/gmail/v1/users/me/messages/send?uploadType=media', contentType: 'message/rfc822', body: raw }),
    microsoft: (raw) => ({ url: 'https://graph.microsoft.com/v1.0/me/sendMail', contentType: 'text/plain', body: Buffer.from(raw).toString('base64') }),
};
async function classify(response) {
    const { status } = response;
    if (status >= 200 && status < 300)
        return { kind: 'accepted' };
    const reason = `provider_http_${status}`;
    const seconds = Number(response.headers.get('retry-after'));
    const retryAfterMs = seconds > 0 ? Math.min(seconds * 1000, MAX_RETRY_AFTER_MS) : undefined;
    // Gmail reports its rate limits as 403 too.
    const limited = status === 403 && /rateLimitExceeded|userRateLimitExceeded|dailyLimitExceeded/i.test(await response.text().catch(() => ''));
    if (limited || [401, 408, 429, 503].includes(status))
        return { kind: 'deferred', reason, ...(retryAfterMs ? { retryAfterMs } : {}) };
    // Any other server error may come from a gateway after the message was already taken.
    return { kind: status >= 500 ? 'uncertain' : 'rejected', reason };
}
export async function sendRaw(fetchImpl, provider, accessToken, raw) {
    const { url, contentType, body } = ENDPOINTS[provider](raw);
    try {
        return await classify(await fetchImpl(url, { method: 'POST', headers: { authorization: `Bearer ${accessToken}`, 'content-type': contentType }, body,
            redirect: 'error', signal: AbortSignal.timeout(TIMEOUT_MS) }));
    }
    catch (error) {
        const code = error.cause?.code;
        return NEVER_SENT.includes(code) ? { kind: 'deferred', reason: 'provider_unreachable' } : { kind: 'uncertain', reason: 'provider_no_answer' };
    }
}
