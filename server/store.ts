import { Redis } from '@upstash/redis';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type {
  AgentJobRecord,
  AgentPlatform,
  CloudDraftData,
  CookiePlatformStatus,
  CreatorTemplate,
  PlatformId,
  PublishJob,
  TikTokProfile,
  YouTubeChannel,
} from '../src/types/studio.ts';

export interface StoredYouTubeAuth {
  accessToken: string;
  refreshToken?: string;
  expiresAt: number;
  channel: YouTubeChannel;
}

export interface StoredTikTokAuth {
  accessToken: string;
  refreshToken?: string;
  expiresAt: number;
  profile: TikTokProfile;
}

export interface SessionData {
  id: string;
  youtubeAccounts: StoredYouTubeAuth[];
  tiktokAccounts: StoredTikTokAuth[];
  activeYoutubeId?: string;
  activeTiktokId?: string;
  // Legacy single-account fields kept optional for smooth migration of older records
  youtube?: StoredYouTubeAuth;
  tiktok?: StoredTikTokAuth;
  updatedAt: number;
}

export interface OAuthPendingState {
  platform: PlatformId;
  sessionId: string;
  redirectUri: string;
  returnOrigin: string;
  mode: 'redirect' | 'popup';
  createdAt: number;
}

const SESSION_TTL_SEC = 30 * 24 * 60 * 60; // 30 days
const STATE_TTL_SEC = 15 * 60; // 15 minutes
const PHOTO_TTL_SEC = 15 * 60; // 15 minutes
const DATA_TTL_SEC = 90 * 24 * 60 * 60; // 90 days

const IS_VERCEL = Boolean(process.env.VERCEL);
const DATA_DIR = IS_VERCEL
  ? path.join(os.tmpdir(), 'nashr-studio-data')
  : path.resolve(process.cwd(), '.data');

const SESSIONS_FILE = path.resolve(DATA_DIR, 'sessions.json');
const JOBS_FILE = path.resolve(DATA_DIR, 'jobs.json');
const TEMPLATES_FILE = path.resolve(DATA_DIR, 'templates.json');
const DRAFTS_FILE = path.resolve(DATA_DIR, 'drafts.json');
const OAUTH_STATES_FILE = path.resolve(DATA_DIR, 'oauth_states.json');
const SIGNING_SECRET_FILE = path.resolve(DATA_DIR, 'session_secret.key');
const STAGED_PHOTOS_DIR = path.resolve(DATA_DIR, 'staged_photos');
const AGENT_VAULT_FILE = path.resolve(DATA_DIR, 'agent_vault.json');
const AGENT_JOBS_FILE = path.resolve(DATA_DIR, 'agent_jobs.json');
const AGENT_UPLOADS_DIR = path.resolve(DATA_DIR, 'agent_uploads');

function cleanEnv(val?: string): string {
  return (val || '').trim().replace(/^["']|["']$/g, '');
}

const REDIS_URL =
  cleanEnv(process.env.KV_REST_API_URL) || cleanEnv(process.env.UPSTASH_REDIS_REST_URL);
const REDIS_TOKEN =
  cleanEnv(process.env.KV_REST_API_TOKEN) || cleanEnv(process.env.UPSTASH_REDIS_REST_TOKEN);

const redisClient =
  REDIS_URL && REDIS_TOKEN ? new Redis({ url: REDIS_URL, token: REDIS_TOKEN }) : null;

export const STORAGE_BACKEND: 'upstash-redis' | 'local-file' = redisClient
  ? 'upstash-redis'
  : 'local-file';

// Serialize in-process session/local-file mutations to prevent read-modify-write races
let mutationQueue: Promise<unknown> = Promise.resolve();
function runSerialized<T>(task: () => Promise<T>): Promise<T> {
  const next = mutationQueue.then(task, task);
  mutationQueue = next.catch(() => {});
  return next;
}

function readLocalJson<T>(filePath: string, fallback: T): T {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    return JSON.parse(fs.readFileSync(filePath, 'utf8')) as T;
  } catch {
    return fallback;
  }
}

function writeLocalJson(filePath: string, data: unknown): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmp, filePath);
}

// Persistent server-side HMAC key so Vercel serverless cold starts never invalidate session cookies
let cachedSigningSecret: string | null = null;

export async function getSessionSigningSecret(): Promise<string> {
  const envSecret = cleanEnv(process.env.SESSION_SECRET);
  if (envSecret) {
    cachedSigningSecret = envSecret;
    return envSecret;
  }
  if (cachedSigningSecret) {
    return cachedSigningSecret;
  }

  if (redisClient) {
    const key = 'nashr:internal:session_secret';
    const existing = await redisClient.get<string>(key);
    if (existing && typeof existing === 'string') {
      cachedSigningSecret = existing;
      return existing;
    }
    const generated = crypto.randomBytes(32).toString('hex');
    await redisClient.set(key, generated, { nx: true });
    const confirmed = await redisClient.get<string>(key);
    cachedSigningSecret = confirmed || generated;
    return cachedSigningSecret;
  }

  return runSerialized(async () => {
    if (cachedSigningSecret) return cachedSigningSecret;
    try {
      if (fs.existsSync(SIGNING_SECRET_FILE)) {
        const stored = fs.readFileSync(SIGNING_SECRET_FILE, 'utf8').trim();
        if (stored.length >= 32) {
          cachedSigningSecret = stored;
          return stored;
        }
      }
    } catch {
      // fall through to generate
    }
    const generated = crypto.randomBytes(32).toString('hex');
    try {
      fs.mkdirSync(path.dirname(SIGNING_SECRET_FILE), { recursive: true });
      fs.writeFileSync(SIGNING_SECRET_FILE, generated, { encoding: 'utf8', mode: 0o600 });
    } catch {
      // ignore if filesystem is read-only
    }
    cachedSigningSecret = generated;
    return generated;
  });
}

export function normalizeSession(raw: SessionData): SessionData {
  const youtubeAccounts = Array.isArray(raw.youtubeAccounts) ? [...raw.youtubeAccounts] : [];
  const tiktokAccounts = Array.isArray(raw.tiktokAccounts) ? [...raw.tiktokAccounts] : [];

  if (raw.youtube && !youtubeAccounts.some((a) => a.channel.id === raw.youtube?.channel.id)) {
    youtubeAccounts.push(raw.youtube);
  }
  if (raw.tiktok && !tiktokAccounts.some((a) => a.profile.openId === raw.tiktok?.profile.openId)) {
    tiktokAccounts.push(raw.tiktok);
  }

  const activeYoutubeId =
    raw.activeYoutubeId && youtubeAccounts.some((a) => a.channel.id === raw.activeYoutubeId)
      ? raw.activeYoutubeId
      : youtubeAccounts[0]?.channel.id;

  const activeTiktokId =
    raw.activeTiktokId && tiktokAccounts.some((a) => a.profile.openId === raw.activeTiktokId)
      ? raw.activeTiktokId
      : tiktokAccounts[0]?.profile.openId;

  return {
    id: raw.id,
    youtubeAccounts,
    tiktokAccounts,
    activeYoutubeId,
    activeTiktokId,
    updatedAt: raw.updatedAt || Date.now(),
  };
}

export function mergeSessionRecords(primary: SessionData, secondary: SessionData): SessionData {
  const a = normalizeSession(primary);
  const b = normalizeSession(secondary);

  const ytMap = new Map<string, StoredYouTubeAuth>();
  for (const item of a.youtubeAccounts) ytMap.set(item.channel.id, item);
  for (const item of b.youtubeAccounts) {
    const prev = ytMap.get(item.channel.id);
    if (!prev) {
      ytMap.set(item.channel.id, item);
    } else {
      const newer = item.expiresAt >= prev.expiresAt ? item : prev;
      ytMap.set(item.channel.id, {
        ...newer,
        refreshToken: newer.refreshToken || prev.refreshToken || item.refreshToken,
      });
    }
  }

  const ttMap = new Map<string, StoredTikTokAuth>();
  for (const item of a.tiktokAccounts) ttMap.set(item.profile.openId, item);
  for (const item of b.tiktokAccounts) {
    const prev = ttMap.get(item.profile.openId);
    if (!prev) {
      ttMap.set(item.profile.openId, item);
    } else {
      const newer = item.expiresAt >= prev.expiresAt ? item : prev;
      ttMap.set(item.profile.openId, {
        ...newer,
        refreshToken: newer.refreshToken || prev.refreshToken || item.refreshToken,
      });
    }
  }

  return normalizeSession({
    id: a.id,
    youtubeAccounts: Array.from(ytMap.values()),
    tiktokAccounts: Array.from(ttMap.values()),
    activeYoutubeId: a.activeYoutubeId || b.activeYoutubeId,
    activeTiktokId: a.activeTiktokId || b.activeTiktokId,
    updatedAt: Date.now(),
  });
}

export function getActiveYouTubeAuth(session: SessionData): StoredYouTubeAuth | undefined {
  if (!session.youtubeAccounts.length) return undefined;
  return (
    session.youtubeAccounts.find((a) => a.channel.id === session.activeYoutubeId) ||
    session.youtubeAccounts[0]
  );
}

export function getActiveTikTokAuth(session: SessionData): StoredTikTokAuth | undefined {
  if (!session.tiktokAccounts.length) return undefined;
  return (
    session.tiktokAccounts.find((a) => a.profile.openId === session.activeTiktokId) ||
    session.tiktokAccounts[0]
  );
}

// ---------- Sessions ----------
export async function getSessionById(sessionId: string): Promise<SessionData | null> {
  if (redisClient) {
    const raw = await redisClient.get<SessionData>(`nashr:session:${sessionId}`);
    return raw ? normalizeSession(raw) : null;
  }
  const all = readLocalJson<Record<string, SessionData>>(SESSIONS_FILE, {});
  const found = all[sessionId];
  return found ? normalizeSession(found) : null;
}

export async function saveSession(session: SessionData): Promise<void> {
  return runSerialized(async () => {
    const normalized = normalizeSession(session);
    normalized.updatedAt = Date.now();
    if (redisClient) {
      await redisClient.set(`nashr:session:${normalized.id}`, normalized, { ex: SESSION_TTL_SEC });
      return;
    }
    const all = readLocalJson<Record<string, SessionData>>(SESSIONS_FILE, {});
    all[normalized.id] = normalized;
    writeLocalJson(SESSIONS_FILE, all);
  });
}

/**
 * Atomic read-merge-write for OAuth callbacks so linking one platform NEVER overwrites the other.
 */
export async function upsertYouTubeAccount(
  sessionId: string,
  entry: StoredYouTubeAuth,
  secondarySessionId?: string
): Promise<SessionData> {
  return runSerialized(async () => {
    const base =
      (await getSessionById(sessionId)) || {
        id: sessionId,
        youtubeAccounts: [],
        tiktokAccounts: [],
        updatedAt: Date.now(),
      };

    let merged = base;
    if (secondarySessionId && secondarySessionId !== sessionId) {
      const secondary = await getSessionById(secondarySessionId);
      if (secondary) {
        merged = mergeSessionRecords(base, secondary);
      }
    }

    const idx = merged.youtubeAccounts.findIndex((a) => a.channel.id === entry.channel.id);
    const updatedEntry: StoredYouTubeAuth = {
      ...entry,
      refreshToken:
        entry.refreshToken || (idx >= 0 ? merged.youtubeAccounts[idx].refreshToken : undefined),
    };
    if (idx >= 0) {
      merged.youtubeAccounts[idx] = updatedEntry;
    } else {
      merged.youtubeAccounts.push(updatedEntry);
    }
    merged.activeYoutubeId = entry.channel.id;
    merged.updatedAt = Date.now();

    const finalSession = normalizeSession(merged);
    if (redisClient) {
      await redisClient.set(`nashr:session:${finalSession.id}`, finalSession, { ex: SESSION_TTL_SEC });
    } else {
      const all = readLocalJson<Record<string, SessionData>>(SESSIONS_FILE, {});
      all[finalSession.id] = finalSession;
      writeLocalJson(SESSIONS_FILE, all);
    }
    return finalSession;
  });
}

export async function upsertTikTokAccount(
  sessionId: string,
  entry: StoredTikTokAuth,
  secondarySessionId?: string
): Promise<SessionData> {
  return runSerialized(async () => {
    const base =
      (await getSessionById(sessionId)) || {
        id: sessionId,
        youtubeAccounts: [],
        tiktokAccounts: [],
        updatedAt: Date.now(),
      };

    let merged = base;
    if (secondarySessionId && secondarySessionId !== sessionId) {
      const secondary = await getSessionById(secondarySessionId);
      if (secondary) {
        merged = mergeSessionRecords(base, secondary);
      }
    }

    const idx = merged.tiktokAccounts.findIndex((a) => a.profile.openId === entry.profile.openId);
    const updatedEntry: StoredTikTokAuth = {
      ...entry,
      refreshToken:
        entry.refreshToken || (idx >= 0 ? merged.tiktokAccounts[idx].refreshToken : undefined),
    };
    if (idx >= 0) {
      merged.tiktokAccounts[idx] = updatedEntry;
    } else {
      merged.tiktokAccounts.push(updatedEntry);
    }
    merged.activeTiktokId = entry.profile.openId;
    merged.updatedAt = Date.now();

    const finalSession = normalizeSession(merged);
    if (redisClient) {
      await redisClient.set(`nashr:session:${finalSession.id}`, finalSession, { ex: SESSION_TTL_SEC });
    } else {
      const all = readLocalJson<Record<string, SessionData>>(SESSIONS_FILE, {});
      all[finalSession.id] = finalSession;
      writeLocalJson(SESSIONS_FILE, all);
    }
    return finalSession;
  });
}

// ---------- OAuth Pending States ----------
export async function saveOAuthPendingState(state: string, payload: OAuthPendingState): Promise<void> {
  return runSerialized(async () => {
    if (redisClient) {
      await redisClient.set(`nashr:oauth_state:${state}`, payload, { ex: STATE_TTL_SEC });
      return;
    }
    const all = readLocalJson<Record<string, OAuthPendingState>>(OAUTH_STATES_FILE, {});
    all[state] = payload;
    writeLocalJson(OAUTH_STATES_FILE, all);
  });
}

export async function consumeOAuthPendingState(state: string): Promise<OAuthPendingState | null> {
  if (!state) return null;
  return runSerialized(async () => {
    if (redisClient) {
      const key = `nashr:oauth_state:${state}`;
      const item = await redisClient.get<OAuthPendingState>(key);
      if (item) {
        await redisClient.del(key);
      }
      return item || null;
    }
    const all = readLocalJson<Record<string, OAuthPendingState>>(OAUTH_STATES_FILE, {});
    const item = all[state] || null;
    if (item) {
      delete all[state];
      writeLocalJson(OAUTH_STATES_FILE, all);
    }
    if (item && Date.now() - item.createdAt > STATE_TTL_SEC * 1000) {
      return null;
    }
    return item;
  });
}

export async function pruneLocalOAuthStates(): Promise<number> {
  if (redisClient) return 0; // Redis TTL auto-expires states
  return runSerialized(async () => {
    const all = readLocalJson<Record<string, OAuthPendingState>>(OAUTH_STATES_FILE, {});
    const cutoff = Date.now() - STATE_TTL_SEC * 1000;
    let removed = 0;
    for (const [k, v] of Object.entries(all)) {
      if (v.createdAt < cutoff) {
        delete all[k];
        removed++;
      }
    }
    if (removed > 0) writeLocalJson(OAUTH_STATES_FILE, all);
    return removed;
  });
}

// ---------- Publish Jobs ----------
export async function getSessionJobs(sessionId: string): Promise<PublishJob[]> {
  if (redisClient) {
    const jobs = await redisClient.get<PublishJob[]>(`nashr:jobs:${sessionId}`);
    return Array.isArray(jobs) ? jobs : [];
  }
  const all = readLocalJson<Record<string, PublishJob[]>>(JOBS_FILE, {});
  return Array.isArray(all[sessionId]) ? all[sessionId] : [];
}

export async function saveSessionJobs(sessionId: string, jobs: PublishJob[]): Promise<void> {
  return runSerialized(async () => {
    const trimmed = jobs.slice(0, 100);
    if (redisClient) {
      await redisClient.set(`nashr:jobs:${sessionId}`, trimmed, { ex: DATA_TTL_SEC });
      return;
    }
    const all = readLocalJson<Record<string, PublishJob[]>>(JOBS_FILE, {});
    all[sessionId] = trimmed;
    writeLocalJson(JOBS_FILE, all);
  });
}

// ---------- Creator Templates ----------
export async function getSessionTemplates(sessionId: string): Promise<CreatorTemplate[]> {
  if (redisClient) {
    const list = await redisClient.get<CreatorTemplate[]>(`nashr:templates:${sessionId}`);
    return Array.isArray(list) ? list : [];
  }
  const all = readLocalJson<Record<string, CreatorTemplate[]>>(TEMPLATES_FILE, {});
  return Array.isArray(all[sessionId]) ? all[sessionId] : [];
}

export async function saveSessionTemplates(
  sessionId: string,
  templates: CreatorTemplate[]
): Promise<void> {
  return runSerialized(async () => {
    const trimmed = templates.slice(0, 50);
    if (redisClient) {
      await redisClient.set(`nashr:templates:${sessionId}`, trimmed, { ex: DATA_TTL_SEC });
      return;
    }
    const all = readLocalJson<Record<string, CreatorTemplate[]>>(TEMPLATES_FILE, {});
    all[sessionId] = trimmed;
    writeLocalJson(TEMPLATES_FILE, all);
  });
}

// ---------- Cloud Drafts ----------
export async function getSessionDraft(sessionId: string): Promise<CloudDraftData | null> {
  if (redisClient) {
    return (await redisClient.get<CloudDraftData>(`nashr:draft:${sessionId}`)) || null;
  }
  const all = readLocalJson<Record<string, CloudDraftData>>(DRAFTS_FILE, {});
  return all[sessionId] || null;
}

export async function saveSessionDraft(
  sessionId: string,
  draft: CloudDraftData | null
): Promise<void> {
  return runSerialized(async () => {
    if (redisClient) {
      if (!draft) {
        await redisClient.del(`nashr:draft:${sessionId}`);
      } else {
        await redisClient.set(`nashr:draft:${sessionId}`, draft, { ex: SESSION_TTL_SEC });
      }
      return;
    }
    const all = readLocalJson<Record<string, CloudDraftData>>(DRAFTS_FILE, {});
    if (!draft) {
      delete all[sessionId];
    } else {
      all[sessionId] = draft;
    }
    writeLocalJson(DRAFTS_FILE, all);
  });
}

// ---------- Temporary Staged Photos (for TikTok PULL_FROM_URL) ----------
export interface StagedPhotoRecord {
  id: string;
  mimeType: 'image/jpeg' | 'image/webp';
  base64: string;
  expiresAt: number;
}

export async function saveStagedPhoto(
  id: string,
  mimeType: 'image/jpeg' | 'image/webp',
  buffer: Buffer
): Promise<number> {
  const expiresAt = Date.now() + PHOTO_TTL_SEC * 1000;
  const record: StagedPhotoRecord = {
    id,
    mimeType,
    base64: buffer.toString('base64'),
    expiresAt,
  };
  if (redisClient) {
    await redisClient.set(`nashr:photo:${id}`, record, { ex: PHOTO_TTL_SEC });
    return expiresAt;
  }
  await runSerialized(async () => {
    fs.mkdirSync(STAGED_PHOTOS_DIR, { recursive: true });
    // Prune expired local staged photos opportunistically
    try {
      const files = fs.readdirSync(STAGED_PHOTOS_DIR);
      const now = Date.now();
      for (const file of files) {
        if (!file.endsWith('.json')) continue;
        const full = path.join(STAGED_PHOTOS_DIR, file);
        const existing = readLocalJson<StagedPhotoRecord | null>(full, null);
        if (!existing || existing.expiresAt < now) {
          fs.rmSync(full, { force: true });
        }
      }
    } catch {
      // ignore pruning errors
    }
    const target = path.join(STAGED_PHOTOS_DIR, `${id}.json`);
    writeLocalJson(target, record);
  });
  return expiresAt;
}

export async function getStagedPhoto(id: string): Promise<StagedPhotoRecord | null> {
  if (!/^[a-f0-9-]{16,64}$/i.test(id)) return null;
  if (redisClient) {
    const rec = await redisClient.get<StagedPhotoRecord>(`nashr:photo:${id}`);
    if (!rec || rec.expiresAt < Date.now()) return null;
    return rec;
  }
  const target = path.join(STAGED_PHOTOS_DIR, `${id}.json`);
  const rec = readLocalJson<StagedPhotoRecord | null>(target, null);
  if (!rec || rec.expiresAt < Date.now()) {
    try {
      if (fs.existsSync(target)) fs.rmSync(target, { force: true });
    } catch {
      // ignore
    }
    return null;
  }
  return rec;
}

export async function deleteStagedPhoto(id: string): Promise<void> {
  if (!/^[a-f0-9-]{16,64}$/i.test(id)) return;
  if (redisClient) {
    await redisClient.del(`nashr:photo:${id}`);
    return;
  }
  await runSerialized(async () => {
    const target = path.join(STAGED_PHOTOS_DIR, `${id}.json`);
    if (fs.existsSync(target)) {
      fs.rmSync(target, { force: true });
    }
  });
}

// ---------- Smart Agent Encrypted Cookie Vault ----------
export interface StoredCookieEntry {
  encryptedCookies: string;
  cookieCount: number;
  domains: string[];
  hasAuthTokens: boolean;
  authCookieNames: string[];
  formatDetected: string;
  updatedAt: string;
  lastVerifiedAt?: string;
  lastVerifiedOk?: boolean;
  lastVerifiedMessage?: string;
}

export interface AgentCookieVaultRecord {
  youtube?: StoredCookieEntry;
  tiktok?: StoredCookieEntry;
  updatedAt: string;
}

export function toPublicCookieStatus(entry?: StoredCookieEntry): CookiePlatformStatus {
  if (!entry) {
    return {
      connected: false,
      cookieCount: 0,
      domains: [],
      hasAuthTokens: false,
      authCookieNames: [],
    };
  }
  return {
    connected: entry.cookieCount > 0,
    cookieCount: entry.cookieCount,
    domains: entry.domains,
    hasAuthTokens: entry.hasAuthTokens,
    authCookieNames: entry.authCookieNames,
    formatDetected: entry.formatDetected,
    updatedAt: entry.updatedAt,
    lastVerifiedAt: entry.lastVerifiedAt,
    lastVerifiedOk: entry.lastVerifiedOk,
    lastVerifiedMessage: entry.lastVerifiedMessage,
  };
}

export async function getAgentCookieVault(sessionId: string): Promise<AgentCookieVaultRecord> {
  if (redisClient) {
    const rec = await redisClient.get<AgentCookieVaultRecord>(`nashr:agent_vault:${sessionId}`);
    return rec || { updatedAt: new Date().toISOString() };
  }
  const all = readLocalJson<Record<string, AgentCookieVaultRecord>>(AGENT_VAULT_FILE, {});
  return all[sessionId] || { updatedAt: new Date().toISOString() };
}

export async function saveAgentCookiePlatform(
  sessionId: string,
  platform: AgentPlatform,
  entry: StoredCookieEntry | null
): Promise<AgentCookieVaultRecord> {
  return runSerialized(async () => {
    const current = await getAgentCookieVault(sessionId);
    const next: AgentCookieVaultRecord = {
      ...current,
      updatedAt: new Date().toISOString(),
    };
    if (entry === null) {
      delete next[platform];
    } else {
      next[platform] = entry;
    }

    if (redisClient) {
      await redisClient.set(`nashr:agent_vault:${sessionId}`, next, { ex: SESSION_TTL_SEC });
      return next;
    }
    const all = readLocalJson<Record<string, AgentCookieVaultRecord>>(AGENT_VAULT_FILE, {});
    all[sessionId] = next;
    writeLocalJson(AGENT_VAULT_FILE, all);
    return next;
  });
}

export async function updateAgentCookieVerification(
  sessionId: string,
  platform: AgentPlatform,
  ok: boolean,
  message: string
): Promise<AgentCookieVaultRecord> {
  return runSerialized(async () => {
    const current = await getAgentCookieVault(sessionId);
    const existing = current[platform];
    if (!existing) return current;
    const next: AgentCookieVaultRecord = {
      ...current,
      [platform]: {
        ...existing,
        lastVerifiedAt: new Date().toISOString(),
        lastVerifiedOk: ok,
        lastVerifiedMessage: message,
      },
      updatedAt: new Date().toISOString(),
    };
    if (redisClient) {
      await redisClient.set(`nashr:agent_vault:${sessionId}`, next, { ex: SESSION_TTL_SEC });
      return next;
    }
    const all = readLocalJson<Record<string, AgentCookieVaultRecord>>(AGENT_VAULT_FILE, {});
    all[sessionId] = next;
    writeLocalJson(AGENT_VAULT_FILE, all);
    return next;
  });
}

// ---------- Smart Agent Jobs Store ----------
export async function getAgentJobs(sessionId: string): Promise<AgentJobRecord[]> {
  if (redisClient) {
    const jobs = await redisClient.get<AgentJobRecord[]>(`nashr:agent_jobs:${sessionId}`);
    return Array.isArray(jobs) ? jobs : [];
  }
  const all = readLocalJson<Record<string, AgentJobRecord[]>>(AGENT_JOBS_FILE, {});
  return Array.isArray(all[sessionId]) ? all[sessionId] : [];
}

export async function getAgentJobById(
  sessionId: string,
  jobId: string
): Promise<AgentJobRecord | null> {
  const jobs = await getAgentJobs(sessionId);
  return jobs.find((j) => j.id === jobId) || null;
}

export async function upsertAgentJob(sessionId: string, job: AgentJobRecord): Promise<void> {
  return runSerialized(async () => {
    const list = await getAgentJobs(sessionId);
    const idx = list.findIndex((j) => j.id === job.id);
    if (idx >= 0) {
      list[idx] = job;
    } else {
      list.unshift(job);
    }
    const trimmed = list.slice(0, 60);
    if (redisClient) {
      await redisClient.set(`nashr:agent_jobs:${sessionId}`, trimmed, { ex: DATA_TTL_SEC });
      return;
    }
    const all = readLocalJson<Record<string, AgentJobRecord[]>>(AGENT_JOBS_FILE, {});
    all[sessionId] = trimmed;
    writeLocalJson(AGENT_JOBS_FILE, all);
  });
}

export async function deleteAgentJob(sessionId: string, jobId: string): Promise<void> {
  return runSerialized(async () => {
    const list = (await getAgentJobs(sessionId)).filter((j) => j.id !== jobId);
    if (redisClient) {
      await redisClient.set(`nashr:agent_jobs:${sessionId}`, list, { ex: DATA_TTL_SEC });
      return;
    }
    const all = readLocalJson<Record<string, AgentJobRecord[]>>(AGENT_JOBS_FILE, {});
    all[sessionId] = list;
    writeLocalJson(AGENT_JOBS_FILE, all);
  });
}

// ---------- Staged Video Uploads for Puppeteer ----------
function safeUploadId(uploadId: string): string {
  if (!/^[a-zA-Z0-9_-]{8,80}$/.test(uploadId)) {
    throw new Error('معرف ملف الرفع غير صالح.');
  }
  return uploadId;
}

export function getAgentUploadMetaPath(uploadId: string): string {
  const safeId = safeUploadId(uploadId);
  return path.join(AGENT_UPLOADS_DIR, `${safeId}.meta.json`);
}

export interface StagedVideoMeta {
  uploadId: string;
  fileName: string;
  mimeType: string;
  fileSize: number;
  filePath: string;
  createdAt: number;
}

export function saveStagedVideoFile(
  uploadId: string,
  fileName: string,
  mimeType: string,
  buffer: Buffer
): StagedVideoMeta {
  const safeId = safeUploadId(uploadId);
  fs.mkdirSync(AGENT_UPLOADS_DIR, { recursive: true });
  const ext = path.extname(fileName || '.mp4').replace(/[^a-zA-Z0-9.]/g, '') || '.mp4';
  const filePath = path.join(AGENT_UPLOADS_DIR, `${safeId}${ext}`);
  fs.writeFileSync(filePath, buffer);
  const meta: StagedVideoMeta = {
    uploadId: safeId,
    fileName: path.basename(fileName || `video${ext}`),
    mimeType: mimeType || 'video/mp4',
    fileSize: buffer.length,
    filePath,
    createdAt: Date.now(),
  };
  writeLocalJson(getAgentUploadMetaPath(safeId), meta);
  return meta;
}

export function appendStagedVideoChunk(
  uploadId: string,
  fileName: string,
  mimeType: string,
  chunkIndex: number,
  totalChunks: number,
  chunkBuffer: Buffer
): StagedVideoMeta & { completed: boolean } {
  const safeId = safeUploadId(uploadId);
  if (!Number.isInteger(chunkIndex) || !Number.isInteger(totalChunks) || chunkIndex < 0 || totalChunks < 1 || chunkIndex >= totalChunks || totalChunks > 500) {
    throw new Error('ترتيب أجزاء الفيديو غير صالح.');
  }

  fs.mkdirSync(AGENT_UPLOADS_DIR, { recursive: true });
  const ext = path.extname(fileName || '.mp4').replace(/[^a-zA-Z0-9.]/g, '') || '.mp4';
  const partPath = path.join(AGENT_UPLOADS_DIR, `${safeId}.part_${chunkIndex}`);
  fs.writeFileSync(partPath, chunkBuffer);

  let allPresent = true;
  let totalSize = 0;
  for (let i = 0; i < totalChunks; i++) {
    const p = path.join(AGENT_UPLOADS_DIR, `${safeId}.part_${i}`);
    if (!fs.existsSync(p)) {
      allPresent = false;
      break;
    }
    totalSize += fs.statSync(p).size;
  }

  const filePath = path.join(AGENT_UPLOADS_DIR, `${safeId}${ext}`);
  if (allPresent) {
    const fd = fs.openSync(filePath, 'w');
    try {
      for (let i = 0; i < totalChunks; i++) {
        const p = path.join(AGENT_UPLOADS_DIR, `${safeId}.part_${i}`);
        const data = fs.readFileSync(p);
        fs.writeSync(fd, data);
      }
    } finally {
      fs.closeSync(fd);
    }
    for (let i = 0; i < totalChunks; i++) {
      const p = path.join(AGENT_UPLOADS_DIR, `${safeId}.part_${i}`);
      if (fs.existsSync(p)) fs.rmSync(p, { force: true });
    }
  }

  const meta: StagedVideoMeta = {
    uploadId: safeId,
    fileName: path.basename(fileName || `video${ext}`),
    mimeType: mimeType || 'video/mp4',
    fileSize: allPresent ? fs.statSync(filePath).size : totalSize + chunkBuffer.length,
    filePath,
    createdAt: Date.now(),
  };

  if (allPresent) {
    writeLocalJson(getAgentUploadMetaPath(safeId), meta);
  }
  return { ...meta, completed: allPresent };
}

export function getStagedVideoMeta(uploadId: string): StagedVideoMeta | null {
  try {
    const meta = readLocalJson<StagedVideoMeta | null>(getAgentUploadMetaPath(uploadId), null);
    if (!meta || !fs.existsSync(meta.filePath)) return null;
    return meta;
  } catch {
    return null;
  }
}

export function cleanupStagedVideo(uploadId: string): void {
  try {
    const meta = getStagedVideoMeta(uploadId);
    if (meta?.filePath && fs.existsSync(meta.filePath)) {
      fs.rmSync(meta.filePath, { force: true });
    }
    const metaPath = getAgentUploadMetaPath(uploadId);
    if (fs.existsSync(metaPath)) {
      fs.rmSync(metaPath, { force: true });
    }
  } catch {
    // ignore cleanup failures
  }
}
