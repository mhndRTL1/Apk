import crypto from 'node:crypto';
import type { AgentPlatform } from '../src/types/studio.ts';

export interface NormalizedPuppeteerCookie {
  name: string;
  value: string;
  domain: string;
  path: string;
  expires?: number;
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: 'Strict' | 'Lax' | 'None';
}

export interface ParsedCookiesSummary {
  cookies: NormalizedPuppeteerCookie[];
  formatDetected: 'json' | 'netscape' | 'header';
  domains: string[];
  hasAuthTokens: boolean;
  authCookieNames: string[];
}

const YOUTUBE_AUTH_KEYS = new Set([
  'SID',
  'HSID',
  'SSID',
  'APISID',
  'SAPISID',
  '__Secure-1PSID',
  '__Secure-3PSID',
  '__Secure-1PAPISID',
  '__Secure-3PAPISID',
  'LOGIN_INFO',
]);

const TIKTOK_AUTH_KEYS = new Set([
  'sessionid',
  'sessionid_ss',
  'sid_tt',
  'uid_tt',
  'uid_tt_ss',
  'sid_guard',
  'ttwid',
  'passport_csrf_token',
]);

function normalizeSameSite(raw?: string): 'Strict' | 'Lax' | 'None' | undefined {
  if (!raw || typeof raw !== 'string') return undefined;
  const v = raw.trim().toLowerCase();
  if (v === 'strict') return 'Strict';
  if (v === 'lax') return 'Lax';
  if (v === 'none' || v === 'no_restriction') return 'None';
  return 'Lax';
}

function normalizeExpires(raw: unknown): number | undefined {
  if (typeof raw !== 'number' || !Number.isFinite(raw) || raw <= 0) return undefined;
  // Convert millisecond timestamps if someone exported ms instead of seconds
  const sec = raw > 9_999_999_999 ? Math.floor(raw / 1000) : Math.floor(raw);
  return sec > 0 ? sec : undefined;
}

function defaultDomainForPlatform(platform: AgentPlatform): string {
  return platform === 'youtube' ? '.youtube.com' : '.tiktok.com';
}

export function parseRawCookies(
  rawInput: string,
  platform: AgentPlatform
): ParsedCookiesSummary {
  const trimmed = (rawInput || '').trim();
  if (!trimmed) {
    throw new Error('يرجى لصق بيانات الكوكيز أولاً.');
  }

  let parsed: NormalizedPuppeteerCookie[] = [];
  let formatDetected: 'json' | 'netscape' | 'header' = 'header';

  // 1) Try JSON Array, concatenated JSON arrays, or { cookies: [...] }
  if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
    const jsonBlocks: unknown[] = [];
    try {
      jsonBlocks.push(JSON.parse(trimmed) as unknown);
    } catch {
      // Support pasting two JSON arrays back-to-back (e.g. youtube.com + accounts.google.com)
      const splitParts = trimmed.split(/\]\s*\[/);
      if (splitParts.length > 1) {
        for (let i = 0; i < splitParts.length; i++) {
          const piece = `${i === 0 ? '' : '['}${splitParts[i]}${i === splitParts.length - 1 ? '' : ']'}`;
          try {
            jsonBlocks.push(JSON.parse(piece) as unknown);
          } catch {
            // ignore invalid fragment
          }
        }
      }
    }

    const combinedItems: unknown[] = [];
    for (const obj of jsonBlocks) {
      if (Array.isArray(obj)) {
        combinedItems.push(...obj);
      } else if (
        obj &&
        typeof obj === 'object' &&
        Array.isArray((obj as { cookies?: unknown[] }).cookies)
      ) {
        combinedItems.push(...(obj as { cookies: unknown[] }).cookies);
      }
    }

    if (combinedItems.length > 0) {
      formatDetected = 'json';
      for (const item of combinedItems) {
        if (!item || typeof item !== 'object') continue;
        const rec = item as Record<string, unknown>;
        const name = String(rec.name ?? '').trim();
        const value = String(rec.value ?? '');
        if (!name) continue;
        const domain =
          typeof rec.domain === 'string' && rec.domain.trim()
            ? rec.domain.trim()
            : defaultDomainForPlatform(platform);
        const cookiePath =
          typeof rec.path === 'string' && rec.path.trim() ? rec.path.trim() : '/';
        const sameSite = normalizeSameSite(
          typeof rec.sameSite === 'string' ? rec.sameSite : undefined
        );
        const secure =
          typeof rec.secure === 'boolean'
            ? rec.secure
            : sameSite === 'None' || name.startsWith('__Secure-') || name.startsWith('__Host-');
        const httpOnly = typeof rec.httpOnly === 'boolean' ? rec.httpOnly : undefined;
        const expires = normalizeExpires(rec.expirationDate ?? rec.expires);

        parsed.push({
          name,
          value,
          domain,
          path: cookiePath,
          ...(expires ? { expires } : {}),
          ...(httpOnly !== undefined ? { httpOnly } : {}),
          ...(secure !== undefined ? { secure } : {}),
          ...(sameSite ? { sameSite } : {}),
        });
      }
    }
  }

  // 2) Try Netscape cookies.txt format
  if (parsed.length === 0 && trimmed.includes('\t')) {
    const lines = trimmed.split(/\r?\n/);
    const netscapeRows: NormalizedPuppeteerCookie[] = [];
    for (const line of lines) {
      const clean = line.trim();
      if (!clean || (clean.startsWith('#') && !clean.startsWith('#HttpOnly_'))) continue;
      const isHttpOnlyPrefix = clean.startsWith('#HttpOnly_');
      const normalizedLine = isHttpOnlyPrefix ? clean.slice('#HttpOnly_'.length) : clean;
      const cols = normalizedLine.split('\t');
      if (cols.length >= 7) {
        const domain = cols[0].trim() || defaultDomainForPlatform(platform);
        const cookiePath = cols[2].trim() || '/';
        const secure = cols[3].trim().toUpperCase() === 'TRUE';
        const expNum = Number(cols[4]);
        const name = cols[5].trim();
        const value = cols.slice(6).join('\t');
        if (!name) continue;
        netscapeRows.push({
          name,
          value,
          domain,
          path: cookiePath,
          ...(Number.isFinite(expNum) && expNum > 0 ? { expires: Math.floor(expNum) } : {}),
          ...(isHttpOnlyPrefix ? { httpOnly: true } : {}),
          secure,
        });
      }
    }
    if (netscapeRows.length > 0) {
      formatDetected = 'netscape';
      parsed = netscapeRows;
    }
  }

  // 3) Fallback: HTTP Cookie header string "key1=val1; key2=val2" (or Cookie: key1=val1; ...)
  if (parsed.length === 0) {
    formatDetected = 'header';
    const stripped = trimmed.replace(/^cookie:\s*/i, '');
    const pairs = stripped.split(/;\s*/);
    const defaultDom = defaultDomainForPlatform(platform);
    for (const pair of pairs) {
      const eqIdx = pair.indexOf('=');
      if (eqIdx <= 0) continue;
      const name = pair.slice(0, eqIdx).trim();
      const value = pair.slice(eqIdx + 1).trim();
      if (!name) continue;
      parsed.push({
        name,
        value,
        domain: defaultDom,
        path: '/',
        secure: true,
      });
      // For YouTube, Google auth cookies are often needed on .google.com as well
      if (platform === 'youtube' && YOUTUBE_AUTH_KEYS.has(name)) {
        parsed.push({
          name,
          value,
          domain: '.google.com',
          path: '/',
          secure: true,
        });
      }
    }
  }

  if (parsed.length === 0) {
    throw new Error(
      'تعذر قراءة صيغة الكوكيز. يرجى لصق JSON من إضافة Cookie-Editor أو نص cookies.txt أو سطر Cookie.'
    );
  }

  return summarizeCookies(parsed, platform, formatDetected);
}

export function summarizeCookies(
  cookies: NormalizedPuppeteerCookie[],
  platform: AgentPlatform,
  formatDetected: 'json' | 'netscape' | 'header' = 'json'
): ParsedCookiesSummary {
  const dedup = new Map<string, NormalizedPuppeteerCookie>();
  for (const c of cookies) {
    dedup.set(`${c.domain}|${c.path}|${c.name}`, c);
  }
  const finalList = Array.from(dedup.values());

  const domainSet = new Set<string>();
  const authNames = new Set<string>();
  const targetKeys = platform === 'youtube' ? YOUTUBE_AUTH_KEYS : TIKTOK_AUTH_KEYS;

  for (const c of finalList) {
    domainSet.add(c.domain);
    if (targetKeys.has(c.name)) {
      authNames.add(c.name);
    }
  }

  return {
    cookies: finalList,
    formatDetected,
    domains: Array.from(domainSet).slice(0, 12),
    hasAuthTokens: authNames.size > 0,
    authCookieNames: Array.from(authNames),
  };
}

export function mergeNormalizedCookies(
  existing: NormalizedPuppeteerCookie[],
  incoming: NormalizedPuppeteerCookie[],
  platform: AgentPlatform,
  formatDetected: 'json' | 'netscape' | 'header' = 'json'
): ParsedCookiesSummary {
  return summarizeCookies([...existing, ...incoming], platform, formatDetected);
}

function deriveAesKey(secret: string): Buffer {
  return crypto.createHash('sha256').update(`nashr-cookie-vault:${secret}`).digest();
}

export function encryptCookiesPayload(
  cookies: NormalizedPuppeteerCookie[],
  secret: string
): string {
  const key = deriveAesKey(secret);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plaintext = JSON.stringify(cookies);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${encrypted.toString('base64url')}`;
}

export function decryptCookiesPayload(
  ciphertext: string,
  secret: string
): NormalizedPuppeteerCookie[] {
  const parts = (ciphertext || '').split('.');
  if (parts.length !== 3) return [];
  try {
    const [ivB64, tagB64, dataB64] = parts;
    const key = deriveAesKey(secret);
    const iv = Buffer.from(ivB64, 'base64url');
    const tag = Buffer.from(tagB64, 'base64url');
    const data = Buffer.from(dataB64, 'base64url');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    const decrypted = Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
    const parsed = JSON.parse(decrypted) as NormalizedPuppeteerCookie[];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}
