import 'dotenv/config';
import express from 'express';
import type { Express, Request, Response, NextFunction } from 'express';
import cookieParser from 'cookie-parser';
import multer from 'multer';
import crypto from 'node:crypto';
import { GoogleGenAI, Type } from '@google/genai';
import type {
  AgentJobRecord,
  AgentPlatform,
  AgentVaultStatus,
  AiGeneratedMetadata,
  CloudDraftData,
  ConnectedAccounts,
  CreatorTemplate,
  MediaContentType,
  OAuthDiagnosticEntry,
  PlatformId,
  PlatformJobState,
  PublishJob,
  SystemOverview,
  TikTokProfile,
  TikTokPublishSettings,
  YouTubeChannel,
  YouTubePublishSettings,
} from '../src/types/studio.ts';
import {
  closeInteractiveLoginSession,
  completeInteractiveLoginSession,
  dispatchInteractiveAction,
  executeAgentJobWithStream,
  generatePlatformCopyWithGemini,
  getInteractiveScreen,
  getOrCreateJobStreamController,
  isChromiumReady,
  startInteractiveLoginSession,
  verifyCookiesLiveWithPuppeteer,
} from './agent.ts';
import {
  decryptCookiesPayload,
  encryptCookiesPayload,
  mergeNormalizedCookies,
  parseRawCookies,
} from './cookies.ts';
import {
  appendStagedVideoChunk,
  consumeOAuthPendingState,
  deleteAgentJob,
  deleteStagedPhoto,
  getActiveTikTokAuth,
  getActiveYouTubeAuth,
  getAgentCookieVault,
  getAgentJobById,
  getAgentJobs,
  getSessionById,
  getSessionDraft,
  getSessionJobs,
  getSessionSigningSecret,
  getSessionTemplates,
  getStagedPhoto,
  getStagedVideoMeta,
  mergeSessionRecords,
  pruneLocalOAuthStates,
  saveAgentCookiePlatform,
  saveOAuthPendingState,
  saveSession,
  saveSessionDraft,
  saveSessionJobs,
  saveSessionTemplates,
  saveStagedPhoto,
  STORAGE_BACKEND,
  toPublicCookieStatus,
  upsertAgentJob,
  upsertTikTokAccount,
  upsertYouTubeAccount,
  type SessionData,
} from './store.ts';

const PORT = 3000;
const IS_VERCEL = Boolean(process.env.VERCEL);
const THIRTY_DAYS_SECONDS = 30 * 24 * 60 * 60;

const YOUTUBE_SCOPES = [
  'https://www.googleapis.com/auth/youtube.upload',
  'https://www.googleapis.com/auth/youtube.readonly',
];

// Sandbox-compatible TikTok scopes ONLY (user.info.basic + video.upload)
const TIKTOK_SCOPES = ['user.info.basic', 'video.upload'];

const oauthDiagnostics: OAuthDiagnosticEntry[] = [];

function recordOAuthLog(
  platform: PlatformId,
  step: string,
  level: 'info' | 'error' | 'success',
  message: string,
  details?: Record<string, string | number | boolean | undefined>
): void {
  const entry: OAuthDiagnosticEntry = {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    platform,
    step,
    level,
    message,
    details,
  };
  oauthDiagnostics.unshift(entry);
  if (oauthDiagnostics.length > 50) {
    oauthDiagnostics.length = 50;
  }
  const logLine = `[OAuth:${platform}][${step}] ${message}`;
  if (level === 'error') {
    console.error(logLine, details || {});
  } else {
    console.log(logLine, details || {});
  }
}

function cleanEnvSecret(val?: string): string {
  return (val || '').trim().replace(/^["']|["']$/g, '');
}

function getGoogleCredentials(): { clientId: string; clientSecret: string } {
  return {
    clientId: cleanEnvSecret(process.env.GOOGLE_CLIENT_ID),
    clientSecret: cleanEnvSecret(process.env.GOOGLE_CLIENT_SECRET),
  };
}

function getTikTokCredentials(): { clientKey: string; clientSecret: string } {
  return {
    clientKey: cleanEnvSecret(process.env.TIKTOK_CLIENT_KEY),
    clientSecret: cleanEnvSecret(process.env.TIKTOK_CLIENT_SECRET),
  };
}

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = cleanEnvSecret(process.env.GEMINI_API_KEY);
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') return null;
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

function maskKeyPreview(val: string): string | undefined {
  if (!val) return undefined;
  return val.length > 7 ? `${val.slice(0, 4)}...${val.slice(-3)}` : '***';
}

function sanitizeExternalUrl(raw?: string): string | undefined {
  if (!raw || typeof raw !== 'string') return undefined;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol !== 'https:') return undefined;
    return parsed.toString();
  } catch {
    return undefined;
  }
}

function isAllowedTikTokUploadUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase();
    return (
      host === 'open.tiktokapis.com' ||
      host.endsWith('.tiktokapis.com') ||
      host.endsWith('.tiktokv.com') ||
      host.endsWith('.tiktokcdn.com') ||
      host.endsWith('.tiktokcdn-us.com')
    );
  } catch {
    return false;
  }
}

function detectSafeImageMime(buf: Buffer): 'image/jpeg' | 'image/webp' | null {
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return 'image/jpeg';
  }
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buf.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return 'image/webp';
  }
  return null;
}

function isSafePublicHttpsImageUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase();
    if (!host || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
      return false;
    }
    if (
      /^127\./.test(host) ||
      /^10\./.test(host) ||
      /^192\.168\./.test(host) ||
      /^169\.254\./.test(host) ||
      /^0\./.test(host) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
      host === '::1' ||
      host.startsWith('[::1]') ||
      host.startsWith('fc') ||
      host.startsWith('fd') ||
      host.startsWith('fe80')
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function isAspectOrShortError(message: string): boolean {
  return /aspect|ratio|dimension|resolution|9:16|short|size_check|frame|width|height/i.test(message);
}

async function signPhotoAccess(photoId: string, expiresAt: number): Promise<string> {
  const secret = await getSessionSigningSecret();
  return crypto.createHmac('sha256', secret).update(`photo:${photoId}:${expiresAt}`).digest('base64url');
}

async function verifyPhotoAccess(photoId: string, expiresAt: number, sig: string): Promise<boolean> {
  if (!photoId || !sig || !Number.isFinite(expiresAt) || expiresAt < Date.now()) return false;
  const expected = await signPhotoAccess(photoId, expiresAt);
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function resolveDynamicOrigin(req: Request): string {
  const forwardedHost = (req.headers['x-forwarded-host'] as string)?.split(',')[0]?.trim();
  const hostHeader = req.get('host')?.trim();
  const reqHost = forwardedHost || hostHeader;

  const forwardedProto = (req.headers['x-forwarded-proto'] as string)?.split(',')[0]?.trim();
  const isLocal = reqHost ? /^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(reqHost) : false;
  const proto =
    forwardedProto ||
    (req.secure || (!isLocal && (reqHost?.endsWith('.run.app') || reqHost?.endsWith('.vercel.app')))
      ? 'https'
      : req.protocol || 'http');

  const queryOrigin = typeof req.query.origin === 'string' ? req.query.origin.trim() : '';
  if (queryOrigin) {
    try {
      const parsed = new URL(queryOrigin);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        const matchesHost = reqHost && parsed.host.toLowerCase() === reqHost.toLowerCase();
        const isTrustedPreview =
          parsed.hostname.endsWith('.run.app') ||
          parsed.hostname.endsWith('.vercel.app') ||
          parsed.hostname === 'localhost' ||
          parsed.hostname === '127.0.0.1';
        if (matchesHost || isTrustedPreview) {
          return parsed.origin.replace(/\/+$/, '');
        }
      }
    } catch {
      // ignore invalid origin
    }
  }

  const headerOrigin = req.headers.origin;
  if (headerOrigin && reqHost) {
    try {
      const parsed = new URL(headerOrigin);
      if (parsed.host.toLowerCase() === reqHost.toLowerCase()) {
        return parsed.origin.replace(/\/+$/, '');
      }
    } catch {
      // ignore invalid origin
    }
  }

  if (reqHost) {
    return `${proto}://${reqHost}`.replace(/\/+$/, '');
  }

  if (process.env.VERCEL_URL) {
    return `https://${process.env.VERCEL_URL.replace(/^https?:\/\//, '')}`.replace(/\/+$/, '');
  }

  const envUrl = process.env.APP_URL?.trim();
  if (envUrl && envUrl !== 'MY_APP_URL') {
    return envUrl.replace(/\/+$/, '');
  }

  return `http://localhost:${PORT}`;
}

async function signSessionId(sessionId: string): Promise<string> {
  const secret = await getSessionSigningSecret();
  const sig = crypto.createHmac('sha256', secret).update(sessionId).digest('base64url');
  return `${sessionId}.${sig}`;
}

async function verifySignedSessionId(tokenValue: string | undefined): Promise<string | null> {
  if (!tokenValue || !tokenValue.includes('.')) return null;
  const idx = tokenValue.lastIndexOf('.');
  const sid = tokenValue.slice(0, idx);
  const sig = tokenValue.slice(idx + 1);
  if (!sid || !sig) return null;
  const secret = await getSessionSigningSecret();
  const expected = crypto.createHmac('sha256', secret).update(sid).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return null;
  if (!crypto.timingSafeEqual(a, b)) return null;
  return sid;
}

async function setSessionCookie(req: Request, res: Response, sessionId: string): Promise<void> {
  const signed = await signSessionId(sessionId);
  const origin = resolveDynamicOrigin(req);
  const isHttps =
    req.secure ||
    req.headers['x-forwarded-proto'] === 'https' ||
    origin.startsWith('https://');
  const expiresUtc = new Date(Date.now() + THIRTY_DAYS_SECONDS * 1000).toUTCString();
  const parts = [
    `nashr_sid=${encodeURIComponent(signed)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${THIRTY_DAYS_SECONDS}`,
    `Expires=${expiresUtc}`,
  ];
  if (isHttps) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function extractBearerToken(req: Request): string | undefined {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  const querySid = typeof req.query.sid === 'string' ? req.query.sid.trim() : undefined;
  return querySid;
}

async function getOrCreateSession(req: Request, res: Response): Promise<SessionData> {
  const bearerOrQuery = extractBearerToken(req);
  const rawCookie = req.cookies?.nashr_sid as string | undefined;

  const bearerId = await verifySignedSessionId(bearerOrQuery);
  const cookieId = await verifySignedSessionId(rawCookie);
  const primaryId = bearerId || cookieId;

  if (primaryId) {
    let existing = await getSessionById(primaryId);

    // If cookie and bearer point to different valid sessions, merge their linked accounts
    if (bearerId && cookieId && bearerId !== cookieId) {
      const secondary = await getSessionById(cookieId);
      if (secondary) {
        existing = existing ? mergeSessionRecords(existing, secondary) : { ...secondary, id: bearerId };
        await saveSession(existing);
      }
    }

    if (existing) {
      if (!rawCookie || (bearerId && cookieId && bearerId !== cookieId)) {
        await setSessionCookie(req, res, existing.id);
      }
      return existing;
    }

    const recreated: SessionData = {
      id: primaryId,
      youtubeAccounts: [],
      tiktokAccounts: [],
      updatedAt: Date.now(),
    };
    await saveSession(recreated);
    await setSessionCookie(req, res, primaryId);
    return recreated;
  }

  const newId = crypto.randomUUID();
  const created: SessionData = {
    id: newId,
    youtubeAccounts: [],
    tiktokAccounts: [],
    updatedAt: Date.now(),
  };
  await saveSession(created);
  await setSessionCookie(req, res, newId);
  return created;
}

function escapeHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function verifyMutationOrigin(req: Request, res: Response, next: NextFunction): void {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
    next();
    return;
  }
  const hasCustomHeader = Boolean(req.headers['x-requested-with']);
  const origin = req.headers.origin;
  const host = (req.headers['x-forwarded-host'] as string)?.split(',')[0]?.trim() || req.get('host');
  let originMatches = false;
  if (origin && host) {
    try {
      const parsed = new URL(origin);
      originMatches = parsed.host.toLowerCase() === host.toLowerCase();
    } catch {
      originMatches = false;
    }
  }
  if (!hasCustomHeader && !originMatches) {
    res.status(403).json({ error: 'طلب غير مصرح به (تحقق المصدر).' });
    return;
  }
  next();
}

async function getValidYouTubeToken(session: SessionData): Promise<string> {
  const yt = getActiveYouTubeAuth(session);
  if (!yt) throw new Error('حساب يوتيوب غير متصل.');
  if (Date.now() < yt.expiresAt - 60_000) return yt.accessToken;
  if (!yt.refreshToken) throw new Error('انتهت صلاحية جلسة يوتيوب. يرجى إعادة ربط القناة.');

  const { clientId, clientSecret } = getGoogleCredentials();
  if (!clientId || !clientSecret) throw new Error('إعدادات Google OAuth غير مكتملة على الخادم.');

  const resp = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: clientId,
      client_secret: clientSecret,
      refresh_token: yt.refreshToken,
      grant_type: 'refresh_token',
    }),
  });
  const data = (await resp.json()) as {
    access_token?: string;
    expires_in?: number;
    error_description?: string;
    error?: string;
  };
  if (!resp.ok || !data.access_token) {
    throw new Error(data.error_description || data.error || 'فشل تجديد صلاحية دخول يوتيوب.');
  }
  yt.accessToken = data.access_token;
  yt.expiresAt = Date.now() + (data.expires_in ?? 3600) * 1000;
  await saveSession(session);
  return yt.accessToken;
}

async function getValidTikTokToken(session: SessionData): Promise<string> {
  const tt = getActiveTikTokAuth(session);
  if (!tt) throw new Error('حساب تيك توك غير متصل.');
  if (Date.now() < tt.expiresAt - 60_000) return tt.accessToken;
  if (!tt.refreshToken) throw new Error('انتهت صلاحية جلسة تيك توك. يرجى إعادة ربط الحساب.');

  const { clientKey, clientSecret } = getTikTokCredentials();
  if (!clientKey || !clientSecret) throw new Error('إعدادات TikTok OAuth غير مكتملة على الخادم.');

  const resp = await fetch('https://open.tiktokapis.com/v2/oauth/token/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_key: clientKey,
      client_secret: clientSecret,
      grant_type: 'refresh_token',
      refresh_token: tt.refreshToken,
    }),
  });
  const data = (await resp.json()) as {
    access_token?: string;
    refresh_token?: string;
    expires_in?: number;
    error_description?: string;
    error?: string;
  };
  if (!resp.ok || !data.access_token) {
    throw new Error(data.error_description || data.error || 'فشل تجديد صلاحية دخول تيك توك.');
  }
  tt.accessToken = data.access_token;
  if (data.refresh_token) tt.refreshToken = data.refresh_token;
  tt.expiresAt = Date.now() + (data.expires_in ?? 86400) * 1000;
  await saveSession(session);
  return tt.accessToken;
}

async function fetchYouTubeChannelInfo(accessToken: string): Promise<YouTubeChannel> {
  const resp = await fetch(
    'https://www.googleapis.com/youtube/v3/channels?part=snippet,statistics,contentDetails&mine=true',
    { headers: { Authorization: `Bearer ${accessToken}` } }
  );
  const data = (await resp.json()) as {
    items?: Array<{
      id: string;
      snippet: {
        title: string;
        customUrl?: string;
        thumbnails?: { medium?: { url: string }; default?: { url: string } };
      };
      statistics?: {
        subscriberCount?: string;
        videoCount?: string;
        viewCount?: string;
      };
      contentDetails?: {
        relatedPlaylists?: { uploads?: string };
      };
    }>;
    error?: { code?: number; message?: string; status?: string };
  };
  if (!resp.ok) {
    throw new Error(
      `YouTube API (${resp.status} ${data.error?.status || ''}): ${data.error?.message || 'تعذر جلب بيانات القناة.'}`
    );
  }
  const ch = data.items?.[0];
  if (!ch) {
    throw new Error('لا توجد قناة يوتيوب مرتبطة بهذا الحساب (يرجى إنشاء قناة يوتيوب على الحساب أولاً).');
  }
  return {
    id: ch.id,
    title: ch.snippet.title,
    customUrl: ch.snippet.customUrl,
    thumbnailUrl: ch.snippet.thumbnails?.medium?.url || ch.snippet.thumbnails?.default?.url || '',
    subscriberCount: ch.statistics?.subscriberCount || '0',
    videoCount: ch.statistics?.videoCount || '0',
    viewCount: ch.statistics?.viewCount || '0',
    uploadsPlaylistId: ch.contentDetails?.relatedPlaylists?.uploads,
  };
}

// يطلب فقط الحقول المسموحة ضمن صلاحية user.info.basic لتفادي أخطاء scope في Sandbox
async function fetchTikTokProfile(accessToken: string): Promise<TikTokProfile> {
  const fields = ['open_id', 'avatar_url', 'display_name'].join(',');
  const resp = await fetch(`https://open.tiktokapis.com/v2/user/info/?fields=${encodeURIComponent(fields)}`, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  const json = (await resp.json()) as {
    data?: {
      user?: {
        open_id: string;
        avatar_url?: string;
        display_name?: string;
      };
    };
    error?: { code?: string; message?: string };
  };
  if (!resp.ok || !json.data?.user) {
    throw new Error(json.error?.message || 'تعذر جلب بيانات حساب تيك توك.');
  }
  const u = json.data.user;
  return {
    openId: u.open_id,
    displayName: u.display_name || 'حساب تيك توك',
    avatarUrl: u.avatar_url || '',
    bioDescription: '',
    followerCount: 0,
    followingCount: 0,
    likesCount: 0,
    videoCount: 0,
    creatorInfo: {
      privacyLevelOptions: ['SELF_ONLY', 'PUBLIC_TO_EVERYONE', 'MUTUAL_FOLLOW_FRIENDS'],
      maxVideoPostDurationSec: 600,
      commentDisabled: false,
      duetDisabled: false,
      stitchDisabled: false,
    },
  };
}

async function buildYouTubeAuthUrl(req: Request, res: Response, mode: 'redirect' | 'popup'): Promise<string> {
  const { clientId, clientSecret } = getGoogleCredentials();
  if (!clientId || !clientSecret) {
    throw new Error('لم يتم إضافة GOOGLE_CLIENT_ID و GOOGLE_CLIENT_SECRET في إعدادات البيئة بعد.');
  }

  await pruneLocalOAuthStates();
  const session = await getOrCreateSession(req, res);
  const dynamicOrigin = resolveDynamicOrigin(req);
  const redirectUri = `${dynamicOrigin}/api/auth/youtube/callback`;
  const state = crypto.randomBytes(24).toString('hex');

  await saveOAuthPendingState(state, {
    platform: 'youtube',
    sessionId: session.id,
    redirectUri,
    returnOrigin: dynamicOrigin,
    mode,
    createdAt: Date.now(),
  });

  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    access_type: 'offline',
    prompt: 'select_account consent',
    include_granted_scopes: 'true',
    scope: YOUTUBE_SCOPES.join(' '),
    state,
  });

  recordOAuthLog('youtube', 'init_url', 'info', 'تم توليد رابط مصادقة جوجل بنجاح', {
    mode,
    dynamicOrigin,
    redirectUri,
    clientIdPreview: maskKeyPreview(clientId),
    scopes: YOUTUBE_SCOPES.join(' '),
    statePrefix: state.slice(0, 8),
  });

  return `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`;
}

async function buildTikTokAuthUrl(req: Request, res: Response, mode: 'redirect' | 'popup'): Promise<string> {
  const { clientKey, clientSecret } = getTikTokCredentials();
  if (!clientKey || !clientSecret) {
    throw new Error('لم يتم إضافة TIKTOK_CLIENT_KEY و TIKTOK_CLIENT_SECRET في إعدادات البيئة بعد.');
  }

  await pruneLocalOAuthStates();
  const session = await getOrCreateSession(req, res);
  const dynamicOrigin = resolveDynamicOrigin(req);
  const redirectUri = `${dynamicOrigin}/api/auth/tiktok/callback`;
  const state = crypto.randomBytes(24).toString('hex');

  await saveOAuthPendingState(state, {
    platform: 'tiktok',
    sessionId: session.id,
    redirectUri,
    returnOrigin: dynamicOrigin,
    mode,
    createdAt: Date.now(),
  });

  // يطلب فقط الصلاحيتين المتاحتين في Sandbox: user.info.basic,video.upload
  const params = new URLSearchParams({
    client_key: clientKey,
    scope: TIKTOK_SCOPES.join(','),
    response_type: 'code',
    redirect_uri: redirectUri,
    state,
  });

  recordOAuthLog('tiktok', 'init_url', 'info', 'تم توليد رابط مصادقة تيك توك (Sandbox Scopes) بنجاح', {
    mode,
    dynamicOrigin,
    redirectUri,
    clientKeyPreview: maskKeyPreview(clientKey),
    scopes: TIKTOK_SCOPES.join(','),
    statePrefix: state.slice(0, 8),
  });

  return `https://www.tiktok.com/v2/auth/authorize/?${params.toString()}`;
}

function renderOAuthErrorHtml(title: string, message: string, details?: string): string {
  return `<!doctype html>
<html lang="ar" dir="rtl">
  <head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)}</title></head>
  <body style="background:#090A0F;color:#F8FAFC;font-family:system-ui,sans-serif;padding:24px;margin:0;">
    <div style="max-width:560px;margin:40px auto;background:#11131A;border:1px solid rgba(255,255,255,0.1);border-radius:12px;padding:24px;">
      <h2 style="margin:0 0 12px;color:#FB7185;font-size:18px;">${escapeHtml(title)}</h2>
      <p style="margin:0 0 12px;font-size:14px;line-height:1.6;">${escapeHtml(message)}</p>
      ${details ? `<pre dir="ltr" style="background:#090A0F;padding:12px;border-radius:8px;overflow:auto;font-size:12px;color:#94A3B8;">${escapeHtml(details)}</pre>` : ''}
      <a href="/" style="display:inline-block;margin-top:16px;padding:10px 18px;background:#E11D48;color:#fff;text-decoration:none;border-radius:8px;font-size:13px;font-weight:600;">العودة إلى نشر ستوديو</a>
    </div>
  </body>
</html>`;
}

function buildAccountsResponse(session: SessionData): ConnectedAccounts {
  const activeYt = getActiveYouTubeAuth(session);
  const activeTt = getActiveTikTokAuth(session);
  return {
    youtube: activeYt?.channel || null,
    tiktok: activeTt?.profile || null,
    youtubeAccounts: session.youtubeAccounts.map((a) => a.channel),
    tiktokAccounts: session.tiktokAccounts.map((a) => a.profile),
    activeYoutubeId: activeYt?.channel.id,
    activeTiktokId: activeTt?.profile.openId,
  };
}

export function createApp(): Express {
  const app = express();
  app.set('trust proxy', 1);
  app.use(cookieParser());
  app.use(express.json({ limit: '2mb' }));

  const memoryThumbnailUpload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 3 * 1024 * 1024 },
  });

  const memorySmallTikTokProxyUpload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 4 * 1024 * 1024 },
  });

  const memoryPhotoStageUpload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 3.5 * 1024 * 1024 },
  });

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({
      ok: true,
      runtime: IS_VERCEL ? 'vercel-serverless' : 'node-server',
      storageBackend: STORAGE_BACKEND,
    });
  });

  app.get('/api/session', async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      res.json({ sessionToken: await signSessionId(session.id) });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر تهيئة الجلسة.' });
    }
  });

  app.get('/api/config/status', (req: Request, res: Response) => {
    const origin = resolveDynamicOrigin(req);
    const devUrl = process.env.APP_URL?.trim();
    const ggCreds = getGoogleCredentials();
    const ttCreds = getTikTokCredentials();
    res.json({
      youtubeConfigured: Boolean(ggCreds.clientId && ggCreds.clientSecret),
      tiktokConfigured: Boolean(ttCreds.clientKey && ttCreds.clientSecret),
      geminiConfigured: Boolean(getGeminiClient()),
      storageBackend: STORAGE_BACKEND,
      youtubeRedirectUri: `${origin}/api/auth/youtube/callback`,
      tiktokRedirectUri: `${origin}/api/auth/tiktok/callback`,
      appUrl: origin,
      configuredEnvAppUrl: devUrl && devUrl !== 'MY_APP_URL' ? devUrl : undefined,
      youtubeScopes: YOUTUBE_SCOPES,
      tiktokScopes: TIKTOK_SCOPES,
    });
  });

  app.get('/api/auth/diagnostics', (_req: Request, res: Response) => {
    res.json({ logs: oauthDiagnostics });
  });

  app.delete('/api/auth/diagnostics', verifyMutationOrigin, (_req: Request, res: Response) => {
    oauthDiagnostics.length = 0;
    res.json({ ok: true });
  });

  app.get('/api/system/overview', async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const origin = resolveDynamicOrigin(req);
      const ggCreds = getGoogleCredentials();
      const ttCreds = getTikTokCredentials();
      await pruneLocalOAuthStates();

      const [jobs, templates] = await Promise.all([
        getSessionJobs(session.id),
        getSessionTemplates(session.id),
      ]);

      const overview: SystemOverview = {
        runtime: IS_VERCEL ? 'vercel-serverless' : 'node-server',
        storageBackend: STORAGE_BACKEND,
        uptimeSec: Math.round(process.uptime()),
        youtubeConfigured: Boolean(ggCreds.clientId && ggCreds.clientSecret),
        tiktokConfigured: Boolean(ttCreds.clientKey && ttCreds.clientSecret),
        geminiConfigured: Boolean(getGeminiClient()),
        youtubeKeyPreview: maskKeyPreview(ggCreds.clientId),
        tiktokKeyPreview: maskKeyPreview(ttCreds.clientKey),
        youtubeRedirectUri: `${origin}/api/auth/youtube/callback`,
        tiktokRedirectUri: `${origin}/api/auth/tiktok/callback`,
        youtubeScopes: YOUTUBE_SCOPES,
        tiktokScopes: TIKTOK_SCOPES,
        sessionJobsCount: jobs.length,
        sessionTemplatesCount: templates.length,
        pendingOAuthStatesCount: 0,
        diagnosticsCount: oauthDiagnostics.length,
      };
      res.json(overview);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر تحميل ملخص النظام.' });
    }
  });

  app.post('/api/system/maintenance', verifyMutationOrigin, async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const action = typeof req.body?.action === 'string' ? req.body.action : '';

      if (action === 'clear_diagnostics') {
        oauthDiagnostics.length = 0;
        res.json({ ok: true, message: 'تم مسح سجل تشخيص المصادقة.' });
        return;
      }

      if (action === 'prune_oauth_states') {
        const removed = await pruneLocalOAuthStates();
        res.json({ ok: true, message: `تم تنظيف ${removed} حالة مصادقة منتهية.` });
        return;
      }

      if (action === 'clear_jobs') {
        const existing = await getSessionJobs(session.id);
        await saveSessionJobs(session.id, []);
        res.json({ ok: true, message: `تم حذف ${existing.length} عملية من سجل النشر.` });
        return;
      }

      if (action === 'reset_session') {
        session.youtubeAccounts = [];
        session.tiktokAccounts = [];
        delete session.activeYoutubeId;
        delete session.activeTiktokId;
        await saveSession(session);
        await saveSessionDraft(session.id, null);
        res.json({ ok: true, message: 'تم فصل جميع الحسابات وإعادة تهيئة الجلسة.' });
        return;
      }

      res.status(400).json({ error: 'إجراء الصيانة غير معروف.' });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر تنفيذ الصيانة.' });
    }
  });

  // ---------- Accounts & Multi-Account Switching ----------
  app.get('/api/accounts', async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      res.json(buildAccountsResponse(session));
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر جلب الحسابات.' });
    }
  });

  app.post('/api/accounts/switch', verifyMutationOrigin, async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const platform = req.body?.platform as PlatformId;
      const accountId = typeof req.body?.accountId === 'string' ? req.body.accountId : '';

      if (platform === 'youtube') {
        if (!session.youtubeAccounts.some((a) => a.channel.id === accountId)) {
          res.status(404).json({ error: 'قناة يوتيوب المحددة غير موجودة في الجلسة.' });
          return;
        }
        session.activeYoutubeId = accountId;
      } else if (platform === 'tiktok') {
        if (!session.tiktokAccounts.some((a) => a.profile.openId === accountId)) {
          res.status(404).json({ error: 'حساب تيك توك المحدد غير موجود في الجلسة.' });
          return;
        }
        session.activeTiktokId = accountId;
      } else {
        res.status(400).json({ error: 'المنصة غير صالحة.' });
        return;
      }

      await saveSession(session);
      res.json(buildAccountsResponse(session));
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر التبديل بين الحسابات.' });
    }
  });

  // ---------- Cloud Draft Persistence (Redis / Local) ----------
  app.get('/api/draft', async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const draft = await getSessionDraft(session.id);
      res.json({ draft });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر جلب المسودة.' });
    }
  });

  app.put('/api/draft', verifyMutationOrigin, async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const body = req.body as Partial<CloudDraftData> | null;
      if (!body || !body.youtubeSettings || !body.tiktokSettings) {
        await saveSessionDraft(session.id, null);
        res.json({ ok: true });
        return;
      }
      const cleanDraft: CloudDraftData = {
        mediaType: body.mediaType === 'image' ? 'image' : 'video',
        youtubeSettings: {
          ...body.youtubeSettings,
          title: String(body.youtubeSettings.title || '').slice(0, 100),
          description: String(body.youtubeSettings.description || '').slice(0, 5000),
          tags: Array.isArray(body.youtubeSettings.tags)
            ? body.youtubeSettings.tags.slice(0, 30).map((t) => String(t).slice(0, 60))
            : [],
        },
        tiktokSettings: {
          ...body.tiktokSettings,
          title: String(body.tiktokSettings.title || '').slice(0, 2200),
        },
        platforms: Array.isArray(body.platforms)
          ? body.platforms.filter((p): p is PlatformId => p === 'youtube' || p === 'tiktok')
          : ['youtube', 'tiktok'],
        scheduleAt: typeof body.scheduleAt === 'string' ? body.scheduleAt : null,
        updatedAt: new Date().toISOString(),
      };
      await saveSessionDraft(session.id, cleanDraft);
      res.json({ ok: true, draft: cleanDraft });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر حفظ المسودة.' });
    }
  });

  // ---------- Gemini AI Metadata Generator ----------
  app.post('/api/ai/generate-metadata', verifyMutationOrigin, async (req: Request, res: Response) => {
    const ai = getGeminiClient();
    if (!ai) {
      res.status(400).json({
        error: 'مفتاح GEMINI_API_KEY غير مضاف أو غير صالح في إعدادات Secrets.',
      });
      return;
    }

    const title = typeof req.body?.title === 'string' ? req.body.title.trim().slice(0, 120) : '';
    const tone = typeof req.body?.tone === 'string' ? req.body.tone.trim().slice(0, 40) : 'احترافي وجذاب';
    const isShort = Boolean(req.body?.isShort);
    const currentDescription =
      typeof req.body?.currentDescription === 'string'
        ? req.body.currentDescription.trim().slice(0, 600)
        : '';

    if (!title) {
      res.status(400).json({ error: 'يرجى كتابة عنوان الفيديو أولاً لتوليد الوصف والهاشتاقات.' });
      return;
    }

    try {
      const prompt = [
        `أنت خبير سيو وصناعة محتوى عربي لمنصتي يوتيوب وتيك توك.`,
        `عنوان الفيديو: "${title}"`,
        `نوع الفيديو: ${isShort ? 'فيديو قصير عمودي (Shorts / TikTok)' : 'فيديو قياسي'}`,
        `الأسلوب المطلوب: ${tone}`,
        currentDescription ? `سياق إضافي من الكاتب: "${currentDescription}"` : '',
        `المطلوب إرجاع JSON دقيق يحتوي على:`,
        `1) youtubeDescription: وصف عربي احترافي منسّق لليوتيوب (يتضمن فقرة افتتاحية مشوقة، نقاط سريعة، ودعوة للتفاعل، دون كتابة عبارات حشو).`,
        `2) youtubeTags: مصفوفة من 8 إلى 12 كلمة مفتاحية (Tags) عربية وإنجليزية مناسبة للبحث.`,
        `3) tiktokCaption: وصف قصير وخاطف للانتباه مناسب لتيك توك مع هاشتاقات.`,
        `4) hashtags: مصفوفة من 5 إلى 7 هاشتاقات تبدأ بعلامة #.`,
      ]
        .filter(Boolean)
        .join('\n');

      const modelsToTry = ['gemini-4-hydrogen', 'gemini-4-hydrogen', 'gemini-3.5-flash-lite'] as const;
      let responseText = '';
      for (let attempt = 0; attempt < modelsToTry.length; attempt++) {
        try {
          const response = await ai.models.generateContent({
            model: modelsToTry[attempt],
            contents: prompt,
            config: {
              responseMimeType: 'application/json',
              responseSchema: {
                type: Type.OBJECT,
                properties: {
                  youtubeDescription: { type: Type.STRING },
                  youtubeTags: {
                    type: Type.ARRAY,
                    items: { type: Type.STRING },
                  },
                  tiktokCaption: { type: Type.STRING },
                  hashtags: {
                    type: Type.ARRAY,
                    items: { type: Type.STRING },
                  },
                },
                required: ['youtubeDescription', 'youtubeTags', 'tiktokCaption', 'hashtags'],
              },
            },
          });
          responseText = (response.text ?? '').trim();
          break;
        } catch (modelErr) {
          const msg = modelErr instanceof Error ? modelErr.message : String(modelErr);
          const isTransient = /503|429|UNAVAILABLE|RESOURCE_EXHAUSTED|high demand|overloaded/i.test(msg);
          if (isTransient && attempt < modelsToTry.length - 1) {
            await new Promise((r) => setTimeout(r, 700 * (attempt + 1)));
            continue;
          }
          throw modelErr;
        }
      }

      const rawText = responseText;
      if (!rawText) {
        throw new Error('لم يُرجع نموذج Gemini أي محتوى.');
      }
      const parsed = JSON.parse(rawText) as AiGeneratedMetadata;
      res.json({
        youtubeDescription: String(parsed.youtubeDescription || '').slice(0, 4500),
        youtubeTags: Array.isArray(parsed.youtubeTags)
          ? parsed.youtubeTags.slice(0, 15).map((t) => String(t).trim()).filter(Boolean)
          : [],
        tiktokCaption: String(parsed.tiktokCaption || '').slice(0, 2000),
        hashtags: Array.isArray(parsed.hashtags)
          ? parsed.hashtags
              .slice(0, 10)
              .map((h) => {
                const cleaned = String(h).trim().replace(/^#+|#+$/g, '');
                return cleaned ? `#${cleaned}` : '';
              })
              .filter(Boolean)
          : [],
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'تعذر توليد الوصف بالذكاء الاصطناعي.';
      res.status(500).json({ error: msg });
    }
  });

  // ---------- YouTube OAuth Routes ----------
  app.get('/api/auth/youtube/url', async (req: Request, res: Response) => {
    try {
      const mode = req.query.mode === 'redirect' ? 'redirect' : 'popup';
      const url = await buildYouTubeAuthUrl(req, res, mode);
      res.json({ url });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'تعذر تجهيز رابط يوتيوب.';
      recordOAuthLog('youtube', 'init_url', 'error', msg);
      res.status(400).json({ error: msg });
    }
  });

  app.get('/api/auth/youtube/redirect', async (req: Request, res: Response) => {
    try {
      const mode = req.query.mode === 'popup' ? 'popup' : 'redirect';
      const url = await buildYouTubeAuthUrl(req, res, mode);
      res.redirect(302, url);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'تعذر بدء إعادة التوجيه إلى جوجل.';
      recordOAuthLog('youtube', 'redirect_route', 'error', msg);
      res.status(400).send(renderOAuthErrorHtml('تعذر بدء ربط يوتيوب', msg));
    }
  });

  app.get(['/api/auth/youtube/callback', '/api/auth/youtube/callback/'], async (req: Request, res: Response) => {
    const code = typeof req.query.code === 'string' ? req.query.code : '';
    const state = typeof req.query.state === 'string' ? req.query.state : '';
    const oauthErr = typeof req.query.error === 'string' ? req.query.error : '';
    const oauthErrDesc = typeof req.query.error_description === 'string' ? req.query.error_description : '';
    const oauthErrSub = typeof req.query.error_subtype === 'string' ? req.query.error_subtype : '';
    const currentOrigin = resolveDynamicOrigin(req);

    recordOAuthLog('youtube', 'callback_received', oauthErr ? 'error' : 'info', 'وصل رد مصادقة من Google', {
      hasCode: Boolean(code),
      hasState: Boolean(state),
      oauthErr: oauthErr || undefined,
      currentOrigin,
    });

    const pending = await consumeOAuthPendingState(state);

    if (oauthErr) {
      const fullReason = [oauthErr, oauthErrSub, oauthErrDesc].filter(Boolean).join(' — ');
      recordOAuthLog('youtube', 'google_denied', 'error', `رفضت جوجل الطلب: ${fullReason}`);
      if (pending?.mode === 'redirect') {
        res.redirect(302, `${pending.returnOrigin}/?oauth_status=error&platform=youtube&error=${encodeURIComponent(fullReason)}`);
        return;
      }
      res.status(403).send(
        renderOAuthErrorHtml(
          'رفضت جوجل طلب الربط (403 / access_denied)',
          oauthErr === 'access_denied'
            ? 'تأكد من إضافة بريدك في Test Users داخل OAuth Consent Screen وتطابق رابط Callback.'
            : fullReason,
          `error=${oauthErr}\nredirect_uri=${pending?.redirectUri || `${currentOrigin}/api/auth/youtube/callback`}`
        )
      );
      return;
    }

    if (!pending || pending.platform !== 'youtube' || !code) {
      res.status(400).send(renderOAuthErrorHtml('فشل التحقق من جلسة الربط', 'رمز التفويض أو حالة التحقق غير صالحة أو منتهية.'));
      return;
    }

    try {
      const { clientId, clientSecret } = getGoogleCredentials();
      const redirectUriUsed = pending.redirectUri;

      const tokenResp = await fetch('https://oauth2.googleapis.com/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          code,
          client_id: clientId,
          client_secret: clientSecret,
          redirect_uri: redirectUriUsed,
          grant_type: 'authorization_code',
        }),
      });
      const tokenData = (await tokenResp.json()) as {
        access_token?: string;
        refresh_token?: string;
        expires_in?: number;
        error_description?: string;
        error?: string;
      };

      if (!tokenResp.ok || !tokenData.access_token) {
        throw new Error(tokenData.error_description || tokenData.error || 'فشل تبادل رمز التحقق مع Google.');
      }

      const channel = await fetchYouTubeChannelInfo(tokenData.access_token);
      const cookieSessionId = await verifySignedSessionId(req.cookies?.nashr_sid as string | undefined);

      const session = await upsertYouTubeAccount(
        pending.sessionId,
        {
          accessToken: tokenData.access_token,
          refreshToken: tokenData.refresh_token,
          expiresAt: Date.now() + (tokenData.expires_in ?? 3600) * 1000,
          channel,
        },
        cookieSessionId || undefined
      );

      await setSessionCookie(req, res, session.id);

      const signedSessionToken = await signSessionId(session.id);
      const accountsSnapshot = buildAccountsResponse(session);

      recordOAuthLog('youtube', 'channel_connected', 'success', `تم ربط قناة "${channel.title}" بنجاح`, {
        channelId: channel.id,
        totalChannels: session.youtubeAccounts.length,
        totalTikTok: session.tiktokAccounts.length,
      });

      if (pending.mode === 'redirect') {
        res.redirect(
          302,
          `${pending.returnOrigin}/?oauth_status=success&platform=youtube#nashr_session=${encodeURIComponent(signedSessionToken)}`
        );
        return;
      }

      res.send(`<!doctype html>
<html lang="ar" dir="rtl">
  <head><meta charset="utf-8"><title>تم ربط يوتيوب بنجاح</title></head>
  <body style="background:#090A0F;color:#F8FAFC;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;">
    <div style="text-align:center;">
      <p style="font-size:18px;font-weight:600;">تم ربط قناة يوتيوب بنجاح</p>
      <p style="font-size:14px;color:#94A3B8;">ستغلق هذه النافذة تلقائياً...</p>
    </div>
    <script>
      (function() {
        var sessionToken = ${JSON.stringify(signedSessionToken)};
        var accounts = ${JSON.stringify(accountsSnapshot)};
        var returnOrigin = ${JSON.stringify(pending.returnOrigin)};
        if (window.opener) {
          window.opener.postMessage({ type: 'OAUTH_AUTH_SUCCESS', platform: 'youtube', sessionToken: sessionToken, accounts: accounts }, '*');
          window.close();
        } else {
          window.location.href = returnOrigin + '/?oauth_status=success&platform=youtube#nashr_session=' + encodeURIComponent(sessionToken);
        }
      })();
    </script>
  </body>
</html>`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'حدث خطأ أثناء ربط يوتيوب.';
      recordOAuthLog('youtube', 'callback_exception', 'error', msg);
      if (pending.mode === 'redirect') {
        res.redirect(302, `${pending.returnOrigin}/?oauth_status=error&platform=youtube&error=${encodeURIComponent(msg)}`);
        return;
      }
      res.status(500).send(renderOAuthErrorHtml('تعذر إكمال ربط قناة يوتيوب', msg));
    }
  });

  app.post('/api/auth/youtube/disconnect', verifyMutationOrigin, async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const accountId = typeof req.body?.accountId === 'string' ? req.body.accountId : '';
      if (accountId) {
        session.youtubeAccounts = session.youtubeAccounts.filter((a) => a.channel.id !== accountId);
        if (session.activeYoutubeId === accountId) {
          session.activeYoutubeId = session.youtubeAccounts[0]?.channel.id;
        }
      } else {
        session.youtubeAccounts = [];
        delete session.activeYoutubeId;
      }
      await saveSession(session);
      res.json({ ok: true, accounts: buildAccountsResponse(session) });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر فصل القناة.' });
    }
  });

  // ---------- TikTok OAuth Routes (Sandbox Scopes: user.info.basic,video.upload) ----------
  app.get('/api/auth/tiktok/url', async (req: Request, res: Response) => {
    try {
      const mode = req.query.mode === 'redirect' ? 'redirect' : 'popup';
      const url = await buildTikTokAuthUrl(req, res, mode);
      res.json({ url });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'تعذر تجهيز رابط تيك توك.';
      recordOAuthLog('tiktok', 'init_url', 'error', msg);
      res.status(400).json({ error: msg });
    }
  });

  app.get('/api/auth/tiktok/redirect', async (req: Request, res: Response) => {
    try {
      const mode = req.query.mode === 'popup' ? 'popup' : 'redirect';
      const url = await buildTikTokAuthUrl(req, res, mode);
      res.redirect(302, url);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'تعذر بدء إعادة التوجيه إلى تيك توك.';
      recordOAuthLog('tiktok', 'redirect_route', 'error', msg);
      res.status(400).send(renderOAuthErrorHtml('تعذر بدء ربط تيك توك', msg));
    }
  });

  app.get(['/api/auth/tiktok/callback', '/api/auth/tiktok/callback/'], async (req: Request, res: Response) => {
    const code = typeof req.query.code === 'string' ? req.query.code : '';
    const state = typeof req.query.state === 'string' ? req.query.state : '';
    const oauthErr = typeof req.query.error_description === 'string'
      ? req.query.error_description
      : typeof req.query.error === 'string'
      ? req.query.error
      : '';

    const pending = await consumeOAuthPendingState(state);

    if (oauthErr) {
      recordOAuthLog('tiktok', 'tiktok_denied', 'error', `رفض تيك توك الطلب: ${oauthErr}`);
      if (pending?.mode === 'redirect') {
        res.redirect(302, `${pending.returnOrigin}/?oauth_status=error&platform=tiktok&error=${encodeURIComponent(oauthErr)}`);
        return;
      }
      res.status(400).send(renderOAuthErrorHtml('تم إلغاء ربط تيك توك', oauthErr));
      return;
    }

    if (!pending || pending.platform !== 'tiktok' || !code) {
      recordOAuthLog('tiktok', 'state_validation', 'error', 'انتهت صلاحية طلب المصادقة أو state غير صالح.');
      res.status(400).send(renderOAuthErrorHtml('انتهت صلاحية طلب المصادقة', 'معرّف التحقق غير صالح أو منتهي.'));
      return;
    }

    try {
      const { clientKey, clientSecret } = getTikTokCredentials();
      const redirectUriUsed = pending.redirectUri;

      const tokenResp = await fetch('https://open.tiktokapis.com/v2/oauth/token/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          client_key: clientKey,
          client_secret: clientSecret,
          code,
          grant_type: 'authorization_code',
          redirect_uri: redirectUriUsed,
        }),
      });
      const tokenData = (await tokenResp.json()) as {
        access_token?: string;
        refresh_token?: string;
        expires_in?: number;
        error_description?: string;
        error?: string;
      };
      if (!tokenResp.ok || !tokenData.access_token) {
        throw new Error(tokenData.error_description || tokenData.error || 'فشل تبادل رمز التحقق مع تيك توك.');
      }

      const profile = await fetchTikTokProfile(tokenData.access_token);
      const cookieSessionId = await verifySignedSessionId(req.cookies?.nashr_sid as string | undefined);

      const session = await upsertTikTokAccount(
        pending.sessionId,
        {
          accessToken: tokenData.access_token,
          refreshToken: tokenData.refresh_token,
          expiresAt: Date.now() + (tokenData.expires_in ?? 86400) * 1000,
          profile,
        },
        cookieSessionId || undefined
      );

      await setSessionCookie(req, res, session.id);

      const signedSessionToken = await signSessionId(session.id);
      const accountsSnapshot = buildAccountsResponse(session);

      recordOAuthLog('tiktok', 'profile_connected', 'success', `تم ربط حساب "${profile.displayName}" بنجاح`, {
        openId: profile.openId,
        totalAccounts: session.tiktokAccounts.length,
        totalYouTube: session.youtubeAccounts.length,
      });

      if (pending.mode === 'redirect') {
        res.redirect(
          302,
          `${pending.returnOrigin}/?oauth_status=success&platform=tiktok#nashr_session=${encodeURIComponent(signedSessionToken)}`
        );
        return;
      }

      res.send(`<!doctype html>
<html lang="ar" dir="rtl">
  <head><meta charset="utf-8"><title>تم ربط تيك توك بنجاح</title></head>
  <body style="background:#090A0F;color:#F8FAFC;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;">
    <div style="text-align:center;">
      <p style="font-size:18px;font-weight:600;">تم ربط حساب تيك توك بنجاح</p>
      <p style="font-size:14px;color:#94A3B8;">ستغلق هذه النافذة تلقائياً...</p>
    </div>
    <script>
      (function() {
        var sessionToken = ${JSON.stringify(signedSessionToken)};
        var accounts = ${JSON.stringify(accountsSnapshot)};
        var returnOrigin = ${JSON.stringify(pending.returnOrigin)};
        if (window.opener) {
          window.opener.postMessage({ type: 'OAUTH_AUTH_SUCCESS', platform: 'tiktok', sessionToken: sessionToken, accounts: accounts }, '*');
          window.close();
        } else {
          window.location.href = returnOrigin + '/?oauth_status=success&platform=tiktok#nashr_session=' + encodeURIComponent(sessionToken);
        }
      })();
    </script>
  </body>
</html>`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'حدث خطأ أثناء ربط تيك توك.';
      recordOAuthLog('tiktok', 'callback_exception', 'error', msg);
      if (pending.mode === 'redirect') {
        res.redirect(302, `${pending.returnOrigin}/?oauth_status=error&platform=tiktok&error=${encodeURIComponent(msg)}`);
        return;
      }
      res.status(500).send(renderOAuthErrorHtml('تعذر ربط حساب تيك توك', msg));
    }
  });

  app.post('/api/auth/tiktok/disconnect', verifyMutationOrigin, async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const accountId = typeof req.body?.accountId === 'string' ? req.body.accountId : '';
      if (accountId) {
        session.tiktokAccounts = session.tiktokAccounts.filter((a) => a.profile.openId !== accountId);
        if (session.activeTiktokId === accountId) {
          session.activeTiktokId = session.tiktokAccounts[0]?.profile.openId;
        }
      } else {
        session.tiktokAccounts = [];
        delete session.activeTiktokId;
      }
      await saveSession(session);
      res.json({ ok: true, accounts: buildAccountsResponse(session) });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر فصل الحساب.' });
    }
  });

  // ---------- Real Platform Metadata & Video Lists ----------
  app.get('/api/youtube/metadata', async (req: Request, res: Response) => {
    const session = await getOrCreateSession(req, res);
    const activeYt = getActiveYouTubeAuth(session);
    if (!activeYt) {
      res.json({ categories: [], playlists: [] });
      return;
    }
    try {
      const token = await getValidYouTubeToken(session);
      const [catResp, plResp] = await Promise.all([
        fetch('https://www.googleapis.com/youtube/v3/videoCategories?part=snippet&regionCode=SA&hl=ar', {
          headers: { Authorization: `Bearer ${token}` },
        }),
        fetch('https://www.googleapis.com/youtube/v3/playlists?part=snippet,contentDetails&mine=true&maxResults=50', {
          headers: { Authorization: `Bearer ${token}` },
        }),
      ]);

      const catJson = (await catResp.json()) as {
        items?: Array<{ id: string; snippet: { title: string; assignable?: boolean } }>;
      };
      const plJson = (await plResp.json()) as {
        items?: Array<{
          id: string;
          snippet: { title: string; thumbnails?: { default?: { url: string } } };
          contentDetails?: { itemCount?: number };
        }>;
      };

      const categories = (catJson.items || [])
        .filter((c) => c.snippet.assignable !== false)
        .map((c) => ({ id: c.id, title: c.snippet.title }));
      const playlists = (plJson.items || []).map((p) => ({
        id: p.id,
        title: p.snippet.title,
        itemCount: p.contentDetails?.itemCount ?? 0,
        thumbnailUrl: p.snippet.thumbnails?.default?.url,
      }));

      res.json({ categories, playlists });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر جلب تصنيفات يوتيوب.' });
    }
  });

  app.get('/api/youtube/videos', async (req: Request, res: Response) => {
    const session = await getOrCreateSession(req, res);
    const activeYt = getActiveYouTubeAuth(session);
    if (!activeYt) {
      res.json({ videos: [] });
      return;
    }
    try {
      const token = await getValidYouTubeToken(session);
      let uploadsId = activeYt.channel.uploadsPlaylistId;
      if (!uploadsId) {
        const refreshed = await fetchYouTubeChannelInfo(token);
        activeYt.channel = refreshed;
        uploadsId = refreshed.uploadsPlaylistId;
        await saveSession(session);
      }
      if (!uploadsId) {
        res.json({ videos: [] });
        return;
      }

      const plItemsResp = await fetch(
        `https://www.googleapis.com/youtube/v3/playlistItems?part=contentDetails&playlistId=${encodeURIComponent(uploadsId)}&maxResults=25`,
        { headers: { Authorization: `Bearer ${token}` } }
      );
      const plItemsJson = (await plItemsResp.json()) as {
        items?: Array<{ contentDetails?: { videoId?: string } }>;
      };
      const ids = (plItemsJson.items || [])
        .map((i) => i.contentDetails?.videoId)
        .filter((v): v is string => Boolean(v));
      if (ids.length === 0) {
        res.json({ videos: [] });
        return;
      }

      const vidsResp = await fetch(
        `https://www.googleapis.com/youtube/v3/videos?part=snippet,statistics,status,contentDetails&id=${encodeURIComponent(ids.join(','))}`,
        { headers: { Authorization: `Bearer ${token}` } }
      );
      const vidsJson = (await vidsResp.json()) as {
        items?: Array<{
          id: string;
          snippet: {
            title: string;
            description: string;
            publishedAt: string;
            thumbnails?: { medium?: { url: string }; default?: { url: string } };
          };
          statistics?: { viewCount?: string; likeCount?: string; commentCount?: string };
          status?: { privacyStatus?: string };
          contentDetails?: { duration?: string };
        }>;
      };

      const videos = (vidsJson.items || []).map((v) => ({
        id: v.id,
        title: v.snippet.title,
        description: v.snippet.description,
        thumbnailUrl: v.snippet.thumbnails?.medium?.url || v.snippet.thumbnails?.default?.url || '',
        publishedAt: v.snippet.publishedAt,
        privacyStatus: v.status?.privacyStatus || 'private',
        viewCount: v.statistics?.viewCount || '0',
        likeCount: v.statistics?.likeCount || '0',
        commentCount: v.statistics?.commentCount || '0',
        duration: v.contentDetails?.duration || '',
        watchUrl: `https://www.youtube.com/watch?v=${v.id}`,
        studioUrl: `https://studio.youtube.com/video/${v.id}/edit`,
      }));

      res.json({ videos });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر جلب فيديوهات يوتيوب.' });
    }
  });

  app.get('/api/tiktok/videos', async (req: Request, res: Response) => {
    const session = await getOrCreateSession(req, res);
    const activeTt = getActiveTikTokAuth(session);
    if (!activeTt) {
      res.json({ videos: [] });
      return;
    }
    // Sandbox mode requests only user.info.basic + video.upload (without video.list), so return gracefully if video.list isn't enabled
    try {
      const token = await getValidTikTokToken(session);
      const fields = ['id', 'title', 'video_description', 'duration', 'cover_image_url', 'share_url', 'view_count', 'like_count', 'comment_count', 'share_count', 'create_time'].join(',');
      const resp = await fetch(`https://open.tiktokapis.com/v2/video/list/?fields=${encodeURIComponent(fields)}`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ max_count: 20 }),
      });
      const json = (await resp.json()) as {
        data?: {
          videos?: Array<{
            id: string;
            title?: string;
            video_description?: string;
            cover_image_url?: string;
            share_url?: string;
            duration?: number;
            create_time?: number;
            view_count?: number;
            like_count?: number;
            comment_count?: number;
            share_count?: number;
          }>;
        };
      };
      if (!resp.ok) {
        res.json({ videos: [] });
        return;
      }

      const videos = (json.data?.videos || []).map((v) => ({
        id: v.id,
        title: v.title || v.video_description || 'فيديو تيك توك',
        description: v.video_description || '',
        coverImageUrl: v.cover_image_url || '',
        shareUrl: v.share_url || 'https://www.tiktok.com/',
        duration: v.duration ?? 0,
        createTime: v.create_time ?? 0,
        viewCount: v.view_count ?? 0,
        likeCount: v.like_count ?? 0,
        commentCount: v.comment_count ?? 0,
        shareCount: v.share_count ?? 0,
      }));
      res.json({ videos });
    } catch {
      res.json({ videos: [] });
    }
  });

  // ---------- Direct Client-Side Resumable Upload Sessions ----------
  app.post('/api/youtube/upload-session', verifyMutationOrigin, async (req: Request, res: Response) => {
    const session = await getOrCreateSession(req, res);
    const activeYt = getActiveYouTubeAuth(session);
    if (!activeYt) {
      res.status(401).json({ error: 'يرجى ربط قناة YouTube Studio أولاً قبل النشر على يوتيوب.' });
      return;
    }

    const body = req.body as {
      fileSize?: number;
      mimeType?: string;
      clientOrigin?: string;
      scheduleAt?: string | null;
      allowRegularFallback?: boolean;
      settings?: YouTubePublishSettings;
      youtubeSettings?: YouTubePublishSettings;
    };

    const fileSize = Number(body.fileSize || 0);
    const settings = body.youtubeSettings || body.settings;
    if (!settings?.title?.trim() || !Number.isFinite(fileSize) || fileSize <= 0) {
      res.status(400).json({ error: 'عنوان الفيديو وحجم الملف مطلوبان لبدء جلسة الرفع.' });
      return;
    }

    try {
      const accessToken = await getValidYouTubeToken(session);
      let clientOrigin = resolveDynamicOrigin(req);
      if (typeof body.clientOrigin === 'string') {
        try {
          const parsedOrigin = new URL(body.clientOrigin);
          if (parsedOrigin.protocol === 'https:' || parsedOrigin.protocol === 'http:') {
            clientOrigin = parsedOrigin.origin;
          }
        } catch {
          // keep dynamic origin
        }
      }

      let privacyStatus = settings.privacyStatus;
      let publishAt: string | undefined;
      if (body.scheduleAt) {
        const ts = new Date(body.scheduleAt).getTime();
        if (!Number.isNaN(ts) && ts > Date.now() + 60_000) {
          privacyStatus = 'private';
          publishAt = new Date(ts).toISOString();
        }
      }

      const initUrl = `https://www.googleapis.com/upload/youtube/v3/videos?uploadType=resumable&part=snippet,status&notifySubscribers=${settings.notifySubscribers ? 'true' : 'false'}`;

      const createResumableSession = async (useShortTag: boolean) => {
        const baseTitle = settings.title.trim().replace(/\s*#Shorts\b/gi, '').trim();
        const finalTitle =
          useShortTag && !baseTitle.includes('#Shorts')
            ? `${baseTitle} #Shorts`.slice(0, 100)
            : baseTitle.slice(0, 100);
        const finalDescription = useShortTag
          ? (settings.description || '').slice(0, 5000)
          : (settings.description || '').replace(/\s*#Shorts\b/gi, '').trim().slice(0, 5000);

        const metadataBody = {
          snippet: {
            title: finalTitle,
            description: finalDescription,
            tags: Array.isArray(settings.tags) ? settings.tags.slice(0, 30) : [],
            categoryId: settings.categoryId || '22',
            defaultLanguage: settings.defaultLanguage || 'ar',
          },
          status: {
            privacyStatus,
            selfDeclaredMadeForKids: Boolean(settings.madeForKids),
            ...(publishAt ? { publishAt } : {}),
          },
        };

        return fetch(initUrl, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${accessToken}`,
            'Content-Type': 'application/json; charset=UTF-8',
            'X-Upload-Content-Length': String(fileSize),
            'X-Upload-Content-Type': body.mimeType || 'video/mp4',
            Origin: clientOrigin,
          },
          body: JSON.stringify(metadataBody),
        });
      };

      let fellBackToRegular = false;
      let initResp = await createResumableSession(Boolean(settings.isShort));
      if (!initResp.ok && settings.isShort && body.allowRegularFallback !== false) {
        const errText = await initResp.text();
        if (isAspectOrShortError(errText)) {
          fellBackToRegular = true;
          initResp = await createResumableSession(false);
        } else {
          throw new Error(`رفض يوتيوب إنشاء جلسة الرفع (${initResp.status}): ${errText.slice(0, 260)}`);
        }
      }

      if (!initResp.ok) {
        const errText = await initResp.text();
        throw new Error(`رفض يوتيوب إنشاء جلسة الرفع (${initResp.status}): ${errText.slice(0, 260)}`);
      }

      const uploadUrl = initResp.headers.get('location');
      if (!uploadUrl) {
        throw new Error('لم يُرجع YouTube API رابط uploadUrl في ترويسة Location.');
      }

      res.json({ uploadUrl, scheduledPublishAt: publishAt || null, fellBackToRegular });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'تعذر إنشاء جلسة الرفع على يوتيوب.',
      });
    }
  });

  app.post(
    '/api/youtube/videos/:videoId/thumbnail',
    verifyMutationOrigin,
    memoryThumbnailUpload.single('thumbnail'),
    async (req: Request, res: Response) => {
      const session = await getOrCreateSession(req, res);
      if (!getActiveYouTubeAuth(session)) {
        res.status(401).json({ error: 'قناة يوتيوب غير متصلة.' });
        return;
      }
      const videoId = String(req.params.videoId).replace(/[^a-zA-Z0-9_-]/g, '');
      const file = req.file;
      if (!videoId || !file) {
        res.status(400).json({ error: 'معرف الفيديو والصورة المصغرة مطلوبان.' });
        return;
      }
      try {
        const accessToken = await getValidYouTubeToken(session);
        const resp = await fetch(
          `https://www.googleapis.com/upload/youtube/v3/thumbnails/set?videoId=${encodeURIComponent(videoId)}`,
          {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${accessToken}`,
              'Content-Type': file.mimetype || 'image/jpeg',
            },
            body: new Uint8Array(file.buffer),
          }
        );
        if (!resp.ok) {
          const txt = await resp.text();
          res.status(resp.status).json({ error: `تعذر تعيين الصورة المصغرة: ${txt.slice(0, 200)}` });
          return;
        }
        res.json({ ok: true });
      } catch (err) {
        res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر رفع الصورة المصغرة.' });
      }
    }
  );

  app.post('/api/youtube/videos/:videoId/playlist', verifyMutationOrigin, async (req: Request, res: Response) => {
    const session = await getOrCreateSession(req, res);
    if (!getActiveYouTubeAuth(session)) {
      res.status(401).json({ error: 'قناة يوتيوب غير متصلة.' });
      return;
    }
    const videoId = String(req.params.videoId).replace(/[^a-zA-Z0-9_-]/g, '');
    const playlistId = typeof req.body?.playlistId === 'string' ? req.body.playlistId.trim() : '';
    if (!videoId || !playlistId) {
      res.status(400).json({ error: 'معرف الفيديو وقائمة التشغيل مطلوبان.' });
      return;
    }
    try {
      const accessToken = await getValidYouTubeToken(session);
      const resp = await fetch('https://www.googleapis.com/youtube/v3/playlistItems?part=snippet', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          snippet: {
            playlistId,
            resourceId: { kind: 'youtube#video', videoId },
          },
        }),
      });
      if (!resp.ok) {
        const txt = await resp.text();
        res.status(resp.status).json({ error: `تعذر إضافة الفيديو للقائمة: ${txt.slice(0, 200)}` });
        return;
      }
      res.json({ ok: true });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر الإضافة لقائمة التشغيل.' });
    }
  });

  // يستخدم نقطة inbox/video/init المتوافقة كلياً مع صلاحية video.upload في Sandbox
  app.post('/api/tiktok/upload-session', verifyMutationOrigin, async (req: Request, res: Response) => {
    const session = await getOrCreateSession(req, res);
    if (!getActiveTikTokAuth(session)) {
      res.status(401).json({ error: 'يرجى ربط حساب TikTok أولاً قبل النشر على تيك توك.' });
      return;
    }

    const body = req.body as {
      fileSize?: number;
      videoSize?: number;
      aspectRatio?: string;
      contentMode?: 'short' | 'regular';
      allowRegularFallback?: boolean;
      settings?: TikTokPublishSettings;
    };
    const videoSize = Number(body.videoSize || body.fileSize || 0);
    if (!Number.isFinite(videoSize) || videoSize <= 0) {
      res.status(400).json({ error: 'حجم ملف الفيديو مطلوب لبدء جلسة الرفع.' });
      return;
    }

    try {
      const accessToken = await getValidTikTokToken(session);
      const TWENTY_MB = 20 * 1024 * 1024;
      const TEN_MB = 10 * 1024 * 1024;
      const chunkSize = videoSize <= TWENTY_MB ? videoSize : TEN_MB;
      const totalChunkCount = videoSize <= TWENTY_MB ? 1 : Math.floor(videoSize / chunkSize);

      const initUpload = async () =>
        fetch('https://open.tiktokapis.com/v2/post/publish/inbox/video/init/', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${accessToken}`,
            'Content-Type': 'application/json; charset=UTF-8',
          },
          body: JSON.stringify({
            source_info: {
              source: 'FILE_UPLOAD',
              video_size: videoSize,
              chunk_size: chunkSize,
              total_chunk_count: totalChunkCount,
            },
          }),
        });

      const initResp = await initUpload();
      const initJson = (await initResp.json()) as {
        data?: { publish_id?: string; upload_url?: string };
        error?: { code?: string; message?: string };
      };

      if (!initResp.ok || !initJson.data?.upload_url || !initJson.data?.publish_id) {
        const errMsg =
          initJson.error?.message ||
          `رفض تيك توك بدء الرفع (${initJson.error?.code || initResp.status}).`;
        const aspectRejected = isAspectOrShortError(`${initJson.error?.code || ''} ${errMsg}`);
        res.status(aspectRejected ? 422 : 500).json({
          error: errMsg,
          aspectRatioRejected: aspectRejected,
        });
        return;
      }

      const fellBackToRegular =
        body.contentMode === 'short' &&
        typeof body.aspectRatio === 'string' &&
        !body.aspectRatio.includes('9:16');

      res.json({
        publishId: initJson.data.publish_id,
        uploadUrl: initJson.data.upload_url,
        chunkSize,
        totalChunkCount,
        fellBackToRegular,
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر بدء جلسة الرفع على تيك توك.' });
    }
  });

  // ---------- TikTok Photo Posts (Content Posting API: media_type = PHOTO) ----------
  app.post(
    '/api/tiktok/photo-stage',
    verifyMutationOrigin,
    memoryPhotoStageUpload.single('photo'),
    async (req: Request, res: Response) => {
      const session = await getOrCreateSession(req, res);
      if (!getActiveTikTokAuth(session)) {
        res.status(401).json({ error: 'يرجى ربط حساب TikTok أولاً قبل رفع الصور.' });
        return;
      }

      const file = req.file;
      if (!file || !file.buffer || file.buffer.length === 0) {
        res.status(400).json({ error: 'ملف الصورة مطلوب.' });
        return;
      }

      const detectedMime = detectSafeImageMime(file.buffer);
      if (!detectedMime) {
        res.status(400).json({
          error: 'صيغة الصورة غير مدعومة لدى تيك توك. يُسمح فقط بصور JPG أو WebP.',
        });
        return;
      }

      try {
        const photoId = crypto.randomUUID();
        const expiresAt = await saveStagedPhoto(photoId, detectedMime, file.buffer);
        const sig = await signPhotoAccess(photoId, expiresAt);
        const ext = detectedMime === 'image/webp' ? 'webp' : 'jpg';
        const origin = resolveDynamicOrigin(req);
        const url = `${origin}/api/media/photo/${photoId}.${ext}?exp=${expiresAt}&sig=${encodeURIComponent(sig)}`;

        res.json({
          photoId,
          url,
          mimeType: detectedMime,
          expiresAt,
        });
      } catch (err) {
        res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر تجهيز الصورة المؤقتة.' });
      }
    }
  );

  app.get('/api/media/photo/:fileName', async (req: Request, res: Response) => {
    const rawParam = String(req.params.fileName || '');
    const photoId = rawParam.replace(/\.(jpg|jpeg|webp)$/i, '');
    const exp = Number(req.query.exp || 0);
    const sig = typeof req.query.sig === 'string' ? req.query.sig : '';

    if (!(await verifyPhotoAccess(photoId, exp, sig))) {
      res.status(403).send('Forbidden');
      return;
    }

    const record = await getStagedPhoto(photoId);
    if (!record) {
      res.status(404).send('Not found');
      return;
    }

    const buf = Buffer.from(record.base64, 'base64');
    res.setHeader('Content-Type', record.mimeType);
    res.setHeader('Content-Length', String(buf.length));
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store');
    res.send(buf);
  });

  app.post('/api/tiktok/photo-init', verifyMutationOrigin, async (req: Request, res: Response) => {
    const session = await getOrCreateSession(req, res);
    if (!getActiveTikTokAuth(session)) {
      res.status(401).json({ error: 'يرجى ربط حساب TikTok أولاً قبل نشر الصور.' });
      return;
    }

    const body = req.body as {
      photoUrls?: unknown;
      coverIndex?: number;
      title?: string;
      description?: string;
      disableComment?: boolean;
      autoAddMusic?: boolean;
    };

    const rawUrls = Array.isArray(body.photoUrls) ? body.photoUrls : [];
    const origin = resolveDynamicOrigin(req);
    const validatedUrls: string[] = [];

    for (const item of rawUrls.slice(0, 35)) {
      if (typeof item !== 'string') continue;
      const trimmed = item.trim();
      const isLocalStaged =
        trimmed.startsWith(`${origin}/api/media/photo/`) ||
        (trimmed.startsWith('http://') && trimmed.includes('/api/media/photo/'));
      if (isLocalStaged || isSafePublicHttpsImageUrl(trimmed)) {
        validatedUrls.push(trimmed);
      }
    }

    if (validatedUrls.length === 0) {
      res.status(400).json({
        error: 'أضف صورة واحدة على الأقل بصيغة JPG أو WebP (أو رابط HTTPS صالح).',
      });
      return;
    }

    const coverIndex = Math.max(
      0,
      Math.min(validatedUrls.length - 1, Number.isFinite(Number(body.coverIndex)) ? Math.floor(Number(body.coverIndex)) : 0)
    );
    const title = String(body.title || '').trim().slice(0, 90);
    const description = String(body.description || body.title || '').trim().slice(0, 4000);

    try {
      const accessToken = await getValidTikTokToken(session);

      const sendInit = async (minimalPostInfo: boolean) => {
        const postInfo = minimalPostInfo
          ? { title, description }
          : {
              title,
              description,
              disable_comment: Boolean(body.disableComment),
              auto_add_music: body.autoAddMusic !== false,
            };

        return fetch('https://open.tiktokapis.com/v2/post/publish/content/init/', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${accessToken}`,
            'Content-Type': 'application/json; charset=UTF-8',
          },
          body: JSON.stringify({
            post_info: postInfo,
            source_info: {
              source: 'PULL_FROM_URL',
              photo_cover_index: coverIndex,
              photo_images: validatedUrls,
            },
            post_mode: 'MEDIA_UPLOAD',
            media_type: 'PHOTO',
          }),
        });
      };

      let initResp = await sendInit(false);
      let initJson = (await initResp.json()) as {
        data?: { publish_id?: string };
        error?: { code?: string; message?: string };
      };

      if (
        (!initResp.ok || !initJson.data?.publish_id) &&
        /post_info|invalid_param|auto_add_music|disable_comment/i.test(
          `${initJson.error?.code || ''} ${initJson.error?.message || ''}`
        )
      ) {
        initResp = await sendInit(true);
        initJson = (await initResp.json()) as {
          data?: { publish_id?: string };
          error?: { code?: string; message?: string };
        };
      }

      if (!initResp.ok || !initJson.data?.publish_id) {
        const code = initJson.error?.code || String(initResp.status);
        const rawMsg = initJson.error?.message || `رفض تيك توك نشر الصور (${code}).`;
        if (code === 'url_ownership_unverified' || /url_ownership_unverified|domain|verified/i.test(rawMsg)) {
          throw new Error(
            'يتطلب تيك توك التحقق من ملكية النطاق (URL Ownership Verification) في لوحة مطوري TikTok لسحب الصور عبر PULL_FROM_URL. أضف نطاق موقعك في TikTok Developer Portal أو استخدم روابط صور من نطاق موثق.'
          );
        }
        throw new Error(`${rawMsg} (${code})`);
      }

      res.json({
        publishId: initJson.data.publish_id,
        mediaType: 'PHOTO',
        postMode: 'MEDIA_UPLOAD',
        imageCount: validatedUrls.length,
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'تعذر بدء نشر الصور على تيك توك.',
      });
    }
  });

  app.post('/api/tiktok/photo-cleanup', verifyMutationOrigin, async (req: Request, res: Response) => {
    const ids = Array.isArray(req.body?.photoIds) ? req.body.photoIds : [];
    for (const id of ids.slice(0, 35)) {
      if (typeof id === 'string') {
        await deleteStagedPhoto(id);
      }
    }
    res.json({ ok: true });
  });

  app.post(
    '/api/tiktok/upload-proxy',
    verifyMutationOrigin,
    memorySmallTikTokProxyUpload.single('chunk'),
    async (req: Request, res: Response) => {
      const session = await getOrCreateSession(req, res);
      if (!getActiveTikTokAuth(session)) {
        res.status(401).json({ error: 'حساب تيك توك غير متصل.' });
        return;
      }
      const uploadUrl = typeof req.body?.uploadUrl === 'string' ? req.body.uploadUrl : '';
      const contentRange = typeof req.body?.contentRange === 'string' ? req.body.contentRange : '';
      const contentType = typeof req.body?.contentType === 'string' ? req.body.contentType : 'video/mp4';
      const file = req.file;
      if (!file || !uploadUrl || !isAllowedTikTokUploadUrl(uploadUrl)) {
        res.status(400).json({ error: 'بيانات الجزء أو رابط الرفع غير صالحة.' });
        return;
      }
      try {
        const putResp = await fetch(uploadUrl, {
          method: 'PUT',
          headers: {
            'Content-Type': contentType,
            'Content-Length': String(file.size),
            ...(contentRange ? { 'Content-Range': contentRange } : {}),
          },
          body: new Uint8Array(file.buffer),
        });
        if (!putResp.ok) {
          const txt = await putResp.text();
          res.status(putResp.status).json({ error: `فشل تمرير الفيديو إلى تيك توك: ${txt.slice(0, 180)}` });
          return;
        }
        res.json({ ok: true });
      } catch (err) {
        res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر تمرير الجزء إلى تيك توك.' });
      }
    }
  );

  app.post('/api/tiktok/publish-status', verifyMutationOrigin, async (req: Request, res: Response) => {
    const session = await getOrCreateSession(req, res);
    if (!getActiveTikTokAuth(session)) {
      res.status(401).json({ error: 'حساب تيك توك غير متصل.' });
      return;
    }
    const publishId = typeof req.body?.publishId === 'string' ? req.body.publishId : '';
    if (!publishId) {
      res.status(400).json({ error: 'publishId مطلوب.' });
      return;
    }
    try {
      const accessToken = await getValidTikTokToken(session);
      const statusResp = await fetch('https://open.tiktokapis.com/v2/post/publish/status/fetch/', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json; charset=UTF-8',
        },
        body: JSON.stringify({ publish_id: publishId }),
      });
      const statusJson = (await statusResp.json()) as {
        data?: {
          status?: string;
          fail_reason?: string;
          publicaly_available_post_id?: string[];
        };
      };
      const failReason = statusJson.data?.fail_reason;
      res.json({
        ...(statusJson.data || { status: 'PROCESSING_UPLOAD' }),
        failReason,
        aspectRatioRejected: failReason ? isAspectOrShortError(failReason) : false,
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر جلب حالة النشر على تيك توك.' });
    }
  });

  // ---------- Publish Jobs ----------
  app.post('/api/jobs/record', verifyMutationOrigin, async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const body = req.body as Partial<PublishJob>;
      if (!body.originalFileName || !Array.isArray(body.platforms) || !body.results) {
        res.status(400).json({ error: 'بيانات سجل النشر غير مكتملة.' });
        return;
      }

      const validPlatforms = body.platforms.filter(
        (p): p is PlatformId => p === 'youtube' || p === 'tiktok'
      );
      if (validPlatforms.length === 0) {
        res.status(400).json({ error: 'المنصات المحددة غير صالحة.' });
        return;
      }

      const sanitizeState = (st?: PlatformJobState): PlatformJobState | undefined => {
        if (!st) return undefined;
        const allowedStatuses: PlatformJobState['status'][] = [
          'pending',
          'scheduled',
          'uploading',
          'processing',
          'published',
          'failed',
          'skipped',
        ];
        return {
          status: allowedStatuses.includes(st.status) ? st.status : 'failed',
          progress: Math.max(0, Math.min(100, Number(st.progress || 0))),
          message: String(st.message || '').slice(0, 400),
          remoteId: st.remoteId ? String(st.remoteId).slice(0, 120) : undefined,
          remoteUrl: sanitizeExternalUrl(st.remoteUrl),
          studioUrl: sanitizeExternalUrl(st.studioUrl),
          error: st.error ? String(st.error).slice(0, 400) : undefined,
          updatedAt: typeof st.updatedAt === 'string' ? st.updatedAt : new Date().toISOString(),
        };
      };

      const mediaType: MediaContentType = body.mediaType === 'image' ? 'image' : 'video';
      const job: PublishJob = {
        id: crypto.randomUUID(),
        uploadId: mediaType === 'image' ? 'tiktok-photo-post' : 'direct-client-upload',
        mediaType,
        imageCount:
          mediaType === 'image' && Number.isFinite(Number(body.imageCount))
            ? Math.max(1, Math.min(35, Math.floor(Number(body.imageCount))))
            : undefined,
        aspectRatio: typeof body.aspectRatio === 'string' ? body.aspectRatio.slice(0, 40) : undefined,
        originalFileName: String(body.originalFileName).slice(0, 200),
        fileSize: Math.max(0, Number(body.fileSize || 0)),
        hasThumbnail: Boolean(body.hasThumbnail),
        platforms: validPlatforms,
        scheduleAt: typeof body.scheduleAt === 'string' ? body.scheduleAt : null,
        createdAt: new Date().toISOString(),
        youtubeSettings: body.youtubeSettings,
        tiktokSettings: body.tiktokSettings,
        results: {
          ...(body.results.youtube ? { youtube: sanitizeState(body.results.youtube) } : {}),
          ...(body.results.tiktok ? { tiktok: sanitizeState(body.results.tiktok) } : {}),
        },
      };
      const jobs = await getSessionJobs(session.id);
      await saveSessionJobs(session.id, [job, ...jobs]);
      res.json({ job });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر حفظ سجل النشر.' });
    }
  });

  app.get('/api/jobs', async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const jobs = await getSessionJobs(session.id);
      jobs.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
      res.json({ jobs });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر جلب السجل.' });
    }
  });

  app.delete('/api/jobs/:id', verifyMutationOrigin, async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const jobId = String(req.params.id);
      const jobs = await getSessionJobs(session.id);
      const next = jobs.filter((j) => j.id !== jobId);
      if (next.length === jobs.length) {
        res.status(404).json({ error: 'المهمة غير موجودة.' });
        return;
      }
      await saveSessionJobs(session.id, next);
      res.json({ ok: true });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر حذف المهمة.' });
    }
  });

  // ---------- Creator Templates ----------
  app.get('/api/templates', async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const templates = await getSessionTemplates(session.id);
      res.json({ templates });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر جلب القوالب.' });
    }
  });

  app.post('/api/templates', verifyMutationOrigin, async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const body = req.body as Partial<CreatorTemplate>;
      if (!body.name?.trim()) {
        res.status(400).json({ error: 'اسم القالب مطلوب.' });
        return;
      }
      const tpl: CreatorTemplate = {
        id: crypto.randomUUID(),
        name: body.name.trim().slice(0, 80),
        descriptionSuffix: (body.descriptionSuffix || '').slice(0, 1500),
        defaultTags: Array.isArray(body.defaultTags) ? body.defaultTags.slice(0, 25) : [],
        defaultHashtags: Array.isArray(body.defaultHashtags) ? body.defaultHashtags.slice(0, 20) : [],
        youtubeCategoryId: body.youtubeCategoryId || '22',
        youtubePrivacy: body.youtubePrivacy || 'public',
        tiktokPrivacy: body.tiktokPrivacy || 'PUBLIC_TO_EVERYONE',
        createdAt: new Date().toISOString(),
      };
      const existing = await getSessionTemplates(session.id);
      await saveSessionTemplates(session.id, [...existing, tpl]);
      res.json({ template: tpl });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر حفظ القالب.' });
    }
  });

  app.put('/api/templates/:id', verifyMutationOrigin, async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const id = String(req.params.id);
      const templates = await getSessionTemplates(session.id);
      const idx = templates.findIndex((t) => t.id === id);
      if (idx < 0) {
        res.status(404).json({ error: 'القالب غير موجود.' });
        return;
      }
      const body = req.body as Partial<CreatorTemplate>;
      if (!body.name?.trim()) {
        res.status(400).json({ error: 'اسم القالب مطلوب.' });
        return;
      }
      const existing = templates[idx];
      const updated: CreatorTemplate = {
        ...existing,
        name: body.name.trim().slice(0, 80),
        descriptionSuffix: (body.descriptionSuffix || '').slice(0, 1500),
        defaultTags: Array.isArray(body.defaultTags) ? body.defaultTags.slice(0, 25) : existing.defaultTags,
        defaultHashtags: Array.isArray(body.defaultHashtags) ? body.defaultHashtags.slice(0, 20) : existing.defaultHashtags,
        youtubeCategoryId: body.youtubeCategoryId || existing.youtubeCategoryId,
        youtubePrivacy: body.youtubePrivacy || existing.youtubePrivacy,
        tiktokPrivacy: body.tiktokPrivacy || existing.tiktokPrivacy,
      };
      templates[idx] = updated;
      await saveSessionTemplates(session.id, templates);
      res.json({ template: updated });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر تعديل القالب.' });
    }
  });

  app.delete('/api/templates/:id', verifyMutationOrigin, async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const id = String(req.params.id);
      const templates = await getSessionTemplates(session.id);
      const next = templates.filter((t) => t.id !== id);
      if (next.length === templates.length) {
        res.status(404).json({ error: 'القالب غير موجود.' });
        return;
      }
      await saveSessionTemplates(session.id, next);
      res.json({ ok: true });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر حذف القالب.' });
    }
  });

  // ---------- Smart Web Automation Agent (Puppeteer + Cookie Vault + SSE) ----------
  const memoryAgentChunkUpload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 4 * 1024 * 1024 },
  });

  async function buildVaultStatus(sessionId: string): Promise<AgentVaultStatus> {
    const [vault, chromiumOk] = await Promise.all([
      getAgentCookieVault(sessionId),
      isChromiumReady(),
    ]);
    return {
      storageBackend: STORAGE_BACKEND,
      geminiConfigured: Boolean(getGeminiClient()),
      runtime: IS_VERCEL ? 'vercel-serverless' : 'node-server',
      chromiumAvailable: chromiumOk,
      youtube: toPublicCookieStatus(vault.youtube),
      tiktok: toPublicCookieStatus(vault.tiktok),
    };
  }

  app.get('/api/agent/vault', async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      res.json(await buildVaultStatus(session.id));
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر جلب حالة الكوكيز.' });
    }
  });

  app.post('/api/agent/cookies', verifyMutationOrigin, async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const body = req.body as { platform?: AgentPlatform; rawCookies?: string; merge?: boolean };
      const platform = body.platform;
      if (platform !== 'youtube' && platform !== 'tiktok') {
        res.status(400).json({ error: 'المنصة غير صالحة.' });
        return;
      }

      const incomingSummary = parseRawCookies(body.rawCookies || '', platform);
      const secret = await getSessionSigningSecret();

      let finalSummary = incomingSummary;
      if (body.merge) {
        const vault = await getAgentCookieVault(session.id);
        const existingEntry = vault[platform];
        if (existingEntry?.encryptedCookies) {
          const existingCookies = decryptCookiesPayload(existingEntry.encryptedCookies, secret);
          finalSummary = mergeNormalizedCookies(
            existingCookies,
            incomingSummary.cookies,
            platform,
            incomingSummary.formatDetected
          );
        }
      }

      const encryptedCookies = encryptCookiesPayload(finalSummary.cookies, secret);

      await saveAgentCookiePlatform(session.id, platform, {
        encryptedCookies,
        cookieCount: finalSummary.cookies.length,
        domains: finalSummary.domains,
        hasAuthTokens: finalSummary.hasAuthTokens,
        authCookieNames: finalSummary.authCookieNames,
        formatDetected: finalSummary.formatDetected,
        updatedAt: new Date().toISOString(),
      });

      res.json({
        ok: true,
        vault: await buildVaultStatus(session.id),
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'تعذر حفظ الكوكيز.' });
    }
  });

  app.delete(
    '/api/agent/cookies/:platform',
    verifyMutationOrigin,
    async (req: Request, res: Response) => {
      try {
        const session = await getOrCreateSession(req, res);
        const platform = String(req.params.platform) as AgentPlatform;
        if (platform !== 'youtube' && platform !== 'tiktok') {
          res.status(400).json({ error: 'المنصة غير صالحة.' });
          return;
        }
        await saveAgentCookiePlatform(session.id, platform, null);
        res.json({ ok: true, vault: await buildVaultStatus(session.id) });
      } catch (err) {
        res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر حذف الكوكيز.' });
      }
    }
  );

  app.post(
    '/api/agent/cookies/:platform/verify',
    verifyMutationOrigin,
    async (req: Request, res: Response) => {
      try {
        const session = await getOrCreateSession(req, res);
        const platform = String(req.params.platform) as AgentPlatform;
        if (platform !== 'youtube' && platform !== 'tiktok') {
          res.status(400).json({ error: 'المنصة غير صالحة.' });
          return;
        }
        const result = await verifyCookiesLiveWithPuppeteer(session.id, platform);
        res.json({
          ...result,
          vault: await buildVaultStatus(session.id),
        });
      } catch (err) {
        res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر فحص الجلسة.' });
      }
    }
  );

  // ---------- One-Time Interactive Browser Login & Verification ----------
  app.post('/api/agent/interactive/start', verifyMutationOrigin, async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const body = req.body as { platform?: AgentPlatform; targetMode?: 'studio' | 'login' };
      const platform = body.platform;
      if (platform !== 'youtube' && platform !== 'tiktok') {
        res.status(400).json({ error: 'المنصة غير صالحة.' });
        return;
      }
      const mode = body.targetMode === 'studio' ? 'studio' : 'login';
      const result = await startInteractiveLoginSession(session.id, platform, mode);
      res.json(result);
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'تعذر تشغيل المتصفح التفاعلي.',
      });
    }
  });

  app.get('/api/agent/interactive/:id/screen', async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const id = String(req.params.id || '').trim();
      const screen = await getInteractiveScreen(session.id, id);
      res.json(screen);
    } catch (err) {
      res.status(404).json({
        error: err instanceof Error ? err.message : 'انتهت جلسة المتصفح التفاعلي.',
      });
    }
  });

  app.post('/api/agent/interactive/:id/action', verifyMutationOrigin, async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const id = String(req.params.id || '').trim();
      const body = req.body as {
        type?: 'click' | 'drag' | 'type' | 'key' | 'scroll' | 'history' | 'reload' | 'goto';
        xRatio?: number;
        yRatio?: number;
        button?: 'left' | 'right' | 'middle';
        fromXRatio?: number;
        fromYRatio?: number;
        toXRatio?: number;
        toYRatio?: number;
        text?: string;
        submit?: boolean;
        key?: 'Enter' | 'Backspace' | 'Tab' | 'Escape' | 'Shift+Tab' | 'Control+A' | 'ArrowUp' | 'ArrowDown' | 'ArrowLeft' | 'ArrowRight' | 'Home' | 'End' | 'PageUp' | 'PageDown' | 'Delete' | 'Space';
        deltaX?: number;
        deltaY?: number;
        direction?: 'back' | 'forward';
        url?: string;
      };
      if (body.type === 'click') {
        const result = await dispatchInteractiveAction(session.id, id, {
          type: 'click',
          xRatio: Number(body.xRatio ?? 0.5),
          yRatio: Number(body.yRatio ?? 0.5),
          button: body.button === 'right' || body.button === 'middle' ? body.button : 'left',
        });
        res.json(result);
        return;
      }
      if (body.type === 'drag') {
        const result = await dispatchInteractiveAction(session.id, id, {
          type: 'drag',
          fromXRatio: Number(body.fromXRatio ?? 0.5),
          fromYRatio: Number(body.fromYRatio ?? 0.5),
          toXRatio: Number(body.toXRatio ?? 0.5),
          toYRatio: Number(body.toYRatio ?? 0.5),
        });
        res.json(result);
        return;
      }
      if (body.type === 'type') {
        const result = await dispatchInteractiveAction(session.id, id, {
          type: 'type',
          text: String(body.text || ''),
          submit: Boolean(body.submit),
        });
        res.json(result);
        return;
      }
      if (body.type === 'key') {
        const allowedKeys = ['Enter', 'Backspace', 'Tab', 'Escape', 'Shift+Tab', 'Control+A', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'Home', 'End', 'PageUp', 'PageDown', 'Delete', 'Space'] as const;
        const k = allowedKeys.includes(body.key as (typeof allowedKeys)[number])
          ? (body.key as (typeof allowedKeys)[number])
          : 'Enter';
        const result = await dispatchInteractiveAction(session.id, id, { type: 'key', key: k });
        res.json(result);
        return;
      }
      if (body.type === 'scroll') {
        const result = await dispatchInteractiveAction(session.id, id, {
          type: 'scroll',
          deltaX: Number(body.deltaX ?? 0),
          deltaY: Number(body.deltaY ?? 320),
        });
        res.json(result);
        return;
      }
      if (body.type === 'history' && (body.direction === 'back' || body.direction === 'forward')) {
        const result = await dispatchInteractiveAction(session.id, id, {
          type: 'history',
          direction: body.direction,
        });
        res.json(result);
        return;
      }
      if (body.type === 'reload') {
        const result = await dispatchInteractiveAction(session.id, id, { type: 'reload' });
        res.json(result);
        return;
      }
      if (body.type === 'goto' && typeof body.url === 'string') {
        const result = await dispatchInteractiveAction(session.id, id, {
          type: 'goto',
          url: body.url,
        });
        res.json(result);
        return;
      }
      res.status(400).json({ error: 'إجراء غير صالح.' });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'تعذر تنفيذ الإجراء في المتصفح التفاعلي.',
      });
    }
  });

  app.post('/api/agent/interactive/:id/complete', verifyMutationOrigin, async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const id = String(req.params.id || '').trim();
      const result = await completeInteractiveLoginSession(session.id, id);
      res.json({
        ...result,
        vault: await buildVaultStatus(session.id),
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'تعذر حفظ الجلسة الموثقة.',
      });
    }
  });

  app.delete('/api/agent/interactive/:id', verifyMutationOrigin, async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const id = String(req.params.id || '').trim();
      await closeInteractiveLoginSession(session.id, id);
      res.json({ ok: true });
    } catch {
      res.json({ ok: true });
    }
  });

  app.post('/api/agent/generate-copy', verifyMutationOrigin, async (req: Request, res: Response) => {
    try {
      await getOrCreateSession(req, res);
      const body = req.body as {
        title?: string;
        description?: string;
        fileName?: string;
        platforms?: AgentPlatform[];
      };
      const platforms: AgentPlatform[] =
        Array.isArray(body.platforms) && body.platforms.length > 0
          ? body.platforms.filter((p): p is AgentPlatform => p === 'youtube' || p === 'tiktok')
          : ['youtube', 'tiktok'];

      const copy = await generatePlatformCopyWithGemini({
        title: (body.title || '').trim(),
        description: (body.description || '').trim(),
        fileName: (body.fileName || 'video.mp4').trim(),
        platforms,
      });
      res.json({ copy });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'تعذر توليد الوصف عبر Gemini.',
      });
    }
  });

  app.post(
    '/api/agent/upload-chunk',
    verifyMutationOrigin,
    memoryAgentChunkUpload.single('chunk'),
    async (req: Request, res: Response) => {
      try {
        await getOrCreateSession(req, res);
        const file = req.file;
        if (!file) {
          res.status(400).json({ error: 'لم يتم إرفاق حزمة الفيديو.' });
          return;
        }
        const uploadId = String(req.body.uploadId || '').trim();
        const fileName = String(req.body.fileName || 'video.mp4').trim();
        const mimeType = String(req.body.mimeType || 'video/mp4').trim();
        const chunkIndex = Number(req.body.chunkIndex ?? 0);
        const totalChunks = Number(req.body.totalChunks ?? 1);

        if (!uploadId || !Number.isInteger(chunkIndex) || !Number.isInteger(totalChunks) || totalChunks < 1) {
          res.status(400).json({ error: 'بيانات تقسيم الملف غير مكتملة.' });
          return;
        }

        const result = appendStagedVideoChunk(
          uploadId,
          fileName,
          mimeType,
          chunkIndex,
          totalChunks,
          file.buffer
        );
        res.json({
          ok: true,
          uploadId: result.uploadId,
          fileName: result.fileName,
          fileSize: result.fileSize,
          completed: result.completed,
        });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'تعذر استقبال حزمة الفيديو.',
        });
      }
    }
  );

  app.post('/api/agent/publish', verifyMutationOrigin, async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const body = req.body as {
        uploadId?: string;
        title?: string;
        description?: string;
        platforms?: AgentPlatform[];
        visibility?: 'public' | 'unlisted' | 'private';
      };

      const uploadId = String(body.uploadId || '').trim();
      const staged = getStagedVideoMeta(uploadId);
      if (!staged) {
        res.status(400).json({ error: 'لم يتم العثور على ملف الفيديو المرفوع. يرجى رفعه مجدداً.' });
        return;
      }

      const platforms = Array.isArray(body.platforms)
        ? body.platforms.filter((p): p is AgentPlatform => p === 'youtube' || p === 'tiktok')
        : [];
      if (platforms.length === 0) {
        res.status(400).json({ error: 'اختر منصة واحدة على الأقل (يوتيوب أو تيك توك).' });
        return;
      }

      const now = new Date().toISOString();
      const job: AgentJobRecord = {
        id: crypto.randomUUID(),
        uploadId: staged.uploadId,
        fileName: staged.fileName,
        fileSize: staged.fileSize,
        title: (body.title || staged.fileName.replace(/\.[^.]+$/, '')).trim().slice(0, 120),
        description: (body.description || '').trim().slice(0, 5000),
        platforms,
        visibility:
          body.visibility === 'unlisted' || body.visibility === 'private' ? body.visibility : 'public',
        status: 'queued',
        logs: [],
        results: {},
        createdAt: now,
        updatedAt: now,
      };

      await upsertAgentJob(session.id, job);
      res.json({ jobId: job.id, job });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'تعذر إنشاء مهمة النشر الآلي.',
      });
    }
  });

  app.get('/api/agent/stream/:jobId', async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const jobId = String(req.params.jobId || '').trim();
      const job = await getAgentJobById(session.id, jobId);

      res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
      res.setHeader('Cache-Control', 'no-cache, no-transform');
      res.setHeader('Connection', 'keep-alive');
      res.setHeader('X-Accel-Buffering', 'no');
      res.flushHeaders?.();

      const sendEvent = (event: string, data: unknown) => {
        if (res.writableEnded) return;
        try {
          res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
        } catch {
          // ignore write to closed client socket
        }
      };

      if (!job) {
        sendEvent('done', {
          jobId,
          status: 'failed',
          error: 'تعذر العثور على جلسة النشر المطلوبة.',
        });
        res.end();
        return;
      }

      // Replay existing state & logs
      sendEvent('status', { status: job.status, results: job.results });
      for (const entry of job.logs) {
        sendEvent('log', entry);
      }

      if (job.status === 'completed' || job.status === 'partial' || job.status === 'failed') {
        sendEvent('done', { jobId: job.id, status: job.status, results: job.results });
        res.end();
        return;
      }

      const controller = getOrCreateJobStreamController(jobId);

      const onLog = (entry: unknown) => sendEvent('log', entry);
      const onStatus = (st: unknown) => sendEvent('status', st);
      const onScreenshot = (shot: unknown) => sendEvent('screenshot', shot);
      const onDone = (summary: unknown) => {
        sendEvent('done', summary);
        cleanupListeners();
        if (!res.writableEnded) res.end();
      };
      const onError = (errPayload: unknown) => {
        sendEvent('done', {
          jobId,
          status: 'failed',
          ...(typeof errPayload === 'object' && errPayload ? errPayload : {}),
        });
        cleanupListeners();
        if (!res.writableEnded) res.end();
      };

      const heartbeat = setInterval(() => {
        if (!res.writableEnded) {
          try {
            res.write(': keepalive\n\n');
          } catch {
            // ignore closed socket
          }
        }
      }, 5_000);

      const cleanupListeners = () => {
        clearInterval(heartbeat);
        controller.emitter.off('log', onLog);
        controller.emitter.off('status', onStatus);
        controller.emitter.off('screenshot', onScreenshot);
        controller.emitter.off('done', onDone);
        controller.emitter.off('error', onError);
      };

      controller.emitter.on('log', onLog);
      controller.emitter.on('status', onStatus);
      controller.emitter.on('screenshot', onScreenshot);
      controller.emitter.on('done', onDone);
      controller.emitter.on('error', onError);

      req.on('close', () => {
        cleanupListeners();
      });

      if (job.status === 'queued' && !controller.running) {
        void executeAgentJobWithStream(session.id, jobId);
      }
    } catch (err) {
      if (!res.headersSent) {
        res.status(500).json({ error: err instanceof Error ? err.message : 'فشل بث التحديثات.' });
      } else if (!res.writableEnded) {
        res.end();
      }
    }
  });

  app.get('/api/agent/jobs', async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      const jobs = await getAgentJobs(session.id);
      res.json({ jobs });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر جلب سجل الوكيل.' });
    }
  });

  app.delete('/api/agent/jobs/:id', verifyMutationOrigin, async (req: Request, res: Response) => {
    try {
      const session = await getOrCreateSession(req, res);
      await deleteAgentJob(session.id, String(req.params.id));
      res.json({ ok: true });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'تعذر حذف السجل.' });
    }
  });

  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'نقطة النهاية المطلوبة غير موجودة.' });
  });

  app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
    res.status(400).json({ error: err.message || 'خطأ في معالجة الطلب.' });
  });

  return app;
}
