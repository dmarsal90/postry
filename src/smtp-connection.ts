// A user's own SMTP server: what may be asked for and how to reach it safely.
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { httpError, validateAddress } from './rules.js';
import { blockedAddress } from './smtp-transport.js';
import type { ProviderName, SmtpAuth, SmtpConnectionOptions, SmtpTransport } from '../types/common.js';

// Submission ports only, so that a connection cannot be pointed at arbitrary services.
const PORTS = [25, 465, 587, 2525];

export interface SmtpSettings { host: string; port: number; secure: 'tls' | 'required-starttls'; username: string }
export type SmtpLogin = { password: string } | { oauthProvider: ProviderName; refreshToken: string };

export function validateSmtpOptions(input: unknown): SmtpConnectionOptions {
  if (input === undefined || input === null) return {};
  if (typeof input !== 'object' || Array.isArray(input)) throw new TypeError('smtpConnections must be an object');
  const unknown = Object.keys(input).find((key) => !['allowPrivateHosts', 'ca'].includes(key));
  if (unknown) throw new TypeError(`unknown smtpConnections option: ${unknown}`);
  const { allowPrivateHosts } = input as SmtpConnectionOptions;
  if (allowPrivateHosts !== undefined && typeof allowPrivateHosts !== 'boolean') throw new TypeError('smtpConnections.allowPrivateHosts must be a boolean');
  return input as SmtpConnectionOptions;
}

export const secret = (value: unknown, max: number): value is string => typeof value === 'string' && value.length > 0 && value.length <= max && !/[\0\r\n]/.test(value);

export function login(password: unknown, oauth2: any): SmtpLogin {
  if ((password === undefined) === (oauth2 === undefined)) throw httpError('exactly one of password or oauth2 is required');
  if (password !== undefined) {
    if (!secret(password, 1024)) throw httpError('password is invalid');
    return { password };
  }
  if (!['google', 'microsoft'].includes(oauth2?.provider) || !secret(oauth2?.refreshToken, 4096)) throw httpError('oauth2 needs a provider (google or microsoft) and a refreshToken');
  return { oauthProvider: oauth2.provider, refreshToken: oauth2.refreshToken };
}

export function validateSmtpConnection(input: any, { allowPrivateHosts }: SmtpConnectionOptions): { address: string; settings: SmtpSettings; login: SmtpLogin } {
  const address = validateAddress(input?.address, 'address').toLowerCase();
  const { host, port = 587, username = address } = input;
  const secure = input.secure ?? (port === 465 ? 'tls' : 'required-starttls');
  if (typeof host !== 'string' || !/^[A-Za-z0-9.:-]{1,253}$/.test(host)) throw httpError('host is invalid');
  if (!Number.isInteger(port) || port < 1 || port > 65535 || (!allowPrivateHosts && !PORTS.includes(port))) throw httpError(`port must be one of ${PORTS.join(', ')}`);
  if (secure !== 'tls' && secure !== 'required-starttls') throw httpError('secure must be tls or required-starttls');
  if (!secret(username, 320)) throw httpError('username is invalid');
  return { address, settings: { host, port, secure, username }, login: login(input.password, input.oauth2) };
}

// Resolves the host now and hands back the checked address, so that DNS cannot change in between.
export async function pinnedHost(host: string, { allowPrivateHosts }: SmtpConnectionOptions, protocol: 'SMTP' | 'IMAP'): Promise<{ address: string; servername?: string }> {
  const addresses = isIP(host) ? [{ address: host, family: isIP(host) }] : await lookup(host, { all: true, verbatim: true });
  if (!addresses.length || (!allowPrivateHosts && addresses.some(({ address }) => blockedAddress(address)))) {
    throw Object.assign(new Error(`private or non-public ${protocol} address is blocked`), { code: `${protocol}_PRIVATE_HOST_BLOCKED` });
  }
  const { address } = addresses.find(({ family }) => family === 4) ?? addresses[0]!;
  return { address, ...(isIP(host) ? {} : { servername: host }) };
}

export async function smtpTransportFor({ host, port, secure }: SmtpSettings, auth: SmtpAuth, options: SmtpConnectionOptions): Promise<SmtpTransport> {
  const { address, ...name } = await pinnedHost(host, options, 'SMTP');
  return { host: address, port, secure, auth, rejectUnauthorized: true, ...name, ...(options.ca ? { ca: options.ca } : {}) };
}
