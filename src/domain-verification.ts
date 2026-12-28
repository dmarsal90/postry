import { isIP } from 'node:net';
import { domainToASCII } from 'node:url';

export function normalizeMailDomain(value: unknown): string {
  if (typeof value !== 'string' || value.length > 253 || Array.from(value).some((char) => char.trim() === '' || '/@<>\0'.includes(char))) {
    throw Object.assign(new TypeError('domain must be a DNS hostname'), { statusCode: 400 });
  }
  const ascii = domainToASCII(value.replace(/\.$/, '').toLowerCase());
  if (!ascii || ascii.length > 253 || isIP(ascii) || !ascii.includes('.') ||
      ascii.split('.').some((label) => !label || label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label))) {
    throw Object.assign(new TypeError('domain must be a valid fully qualified DNS hostname'), { statusCode: 400 });
  }
  return ascii;
}

export function domainOfAddress(value: unknown): string {
  if (typeof value !== 'string') return '';
  return value.slice(value.lastIndexOf('@') + 1).toLowerCase();
}

export function domainVerificationRecord(domain: string, token: string) {
  return { name: `_postry-verification.${domain}`, value: `postry-verification=${token}` };
}
