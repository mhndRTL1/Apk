import { GoogleGenAI, Type } from '@google/genai';
import chromium from '@sparticuz/chromium';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import puppeteer, { type Browser, type ElementHandle, type Page } from 'puppeteer-core';
import type {
  AgentJobRecord,
  AgentLogEntry,
  AgentLogLevel,
  AgentPlatform,
  GeminiPlatformCopy,
} from '../src/types/studio.ts';
import {
  decryptCookiesPayload,
  encryptCookiesPayload,
  mergeNormalizedCookies,
  summarizeCookies,
  type NormalizedPuppeteerCookie,
} from './cookies.ts';
import {
  cleanupStagedVideo,
  getAgentCookieVault,
  getAgentJobById,
  getSessionSigningSecret,
  getStagedVideoMeta,
  saveAgentCookiePlatform,
  updateAgentCookieVerification,
  upsertAgentJob,
} from './store.ts';

const IS_VERCEL = Boolean(process.env.VERCEL || process.env.AWS_LAMBDA_FUNCTION_VERSION);

const SYSTEM_CHROME_CANDIDATES = [
  process.env.PUPPETEER_EXECUTABLE_PATH || '',
  '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/snap/bin/chromium',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
].filter(Boolean);

const REALISTIC_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

export function cleanEnvSecret(val?: string): string {
  return (val || '').trim().replace(/^["']|["']$/g, '');
}

export function getAgentGeminiClient(): GoogleGenAI | null {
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

export async function resolveBrowserExecutablePath(): Promise<string> {
  if (!IS_VERCEL) {
    for (const candidate of SYSTEM_CHROME_CANDIDATES) {
      if (candidate && fs.existsSync(candidate)) {
        return candidate;
      }
    }
  }
  const sparticuzPath = await chromium.executablePath();
  if (!sparticuzPath) {
    throw new Error('تعذر العثور على نواة متصفح Chromium على الخادم.');
  }
  return sparticuzPath;
}

export async function isChromiumReady(): Promise<boolean> {
  try {
    const exe = await resolveBrowserExecutablePath();
    return Boolean(exe && fs.existsSync(exe));
  } catch {
    return false;
  }
}

function getProfileKey(sessionId: string, platform: AgentPlatform): string {
  return `${sessionId}:${platform}`;
}

export function resolveSessionProfileDir(sessionId: string, platform: AgentPlatform): string {
  const hash = crypto
    .createHash('sha256')
    .update(`${sessionId}:${platform}`)
    .digest('hex')
    .slice(0, 20);
  const baseDir = IS_VERCEL
    ? path.join(os.tmpdir(), 'nashr_browser_profiles')
    : path.join(process.cwd(), '.data', 'browser_profiles');
  const targetDir = path.join(baseDir, `${platform}_${hash}`);
  fs.mkdirSync(targetDir, { recursive: true });
  return targetDir;
}

function cleanStaleChromeLocks(profileDir: string): void {
  for (const name of ['SingletonLock', 'SingletonCookie', 'SingletonSocket']) {
    const p = path.join(profileDir, name);
    try {
      if (fs.existsSync(p) || fs.lstatSync(p)) {
        fs.unlinkSync(p);
      }
    } catch {
      // ignore missing/locked
    }
  }
}

const profileLockQueue = new Map<string, Promise<void>>();

async function withSessionProfileLock<T>(
  sessionId: string,
  platform: AgentPlatform,
  task: (profileDir: string) => Promise<T>
): Promise<T> {
  const key = getProfileKey(sessionId, platform);
  const prev = profileLockQueue.get(key) || Promise.resolve();
  let release!: () => void;
  const gate = new Promise<void>((r) => {
    release = r;
  });
  profileLockQueue.set(key, prev.then(() => gate));

  await prev;
  try {
    await closeInteractiveForProfile(sessionId, platform);
    const profileDir = resolveSessionProfileDir(sessionId, platform);
    cleanStaleChromeLocks(profileDir);
    return await task(profileDir);
  } finally {
    release();
    if (profileLockQueue.get(key) === gate) {
      profileLockQueue.delete(key);
    }
  }
}

export async function launchStealthBrowser(
  userDataDir?: string,
  viewport: { width: number; height: number } = { width: 1366, height: 900 }
): Promise<Browser> {
  const executablePath = await resolveBrowserExecutablePath();
  const isSystemChrome =
    !IS_VERCEL && SYSTEM_CHROME_CANDIDATES.some((candidate) => candidate === executablePath);
  const baseArgs = isSystemChrome
    ? [
        '--no-sandbox',
        '--disable-setuid-sandbox',
        '--disable-dev-shm-usage',
        '--disable-gpu',
      ]
    : chromium.args;

  const args = Array.from(
    new Set([
      ...baseArgs,
      '--no-sandbox',
      '--disable-setuid-sandbox',
      '--disable-dev-shm-usage',
      '--disable-blink-features=AutomationControlled',
      `--window-size=${viewport.width},${viewport.height}`,
      '--lang=ar,en-US,en',
    ])
  );

  if (userDataDir) {
    cleanStaleChromeLocks(userDataDir);
  }

  return puppeteer.launch({
    executablePath,
    args,
    headless: true,
    defaultViewport: viewport,
    ...(userDataDir ? { userDataDir } : {}),
  });
}

async function prepareStealthPage(
  browser: Browser,
  cookies: NormalizedPuppeteerCookie[],
  _reuseFirstPage = false
): Promise<Page> {
  const existingPages = await browser.pages().catch(() => []);
  const page = await browser.newPage();
  for (const oldPage of existingPages) {
    if (oldPage !== page && oldPage.url() === 'about:blank') {
      await oldPage.close().catch(() => {});
    }
  }
  await page.setUserAgent(REALISTIC_UA);
  await page.setExtraHTTPHeaders({
    'Accept-Language': 'ar-SA,ar;q=0.95,en-US;q=0.9,en;q=0.8',
  });
  await page.evaluateOnNewDocument(() => {
    const g = globalThis as Record<string, unknown>;
    if (typeof g.__name !== 'function') {
      g.__name = function (target: unknown) {
        return target;
      };
    }
    Object.defineProperty(navigator, 'webdriver', { get: () => false });
    Object.defineProperty(navigator, 'languages', { get: () => ['ar-SA', 'ar', 'en-US', 'en'] });
  });
  page.setDefaultTimeout(45_000);
  page.setDefaultNavigationTimeout(45_000);

  if (cookies.length > 0) {
    const formatted = cookies.map((c) => ({
      name: c.name,
      value: c.value,
      domain: c.domain,
      path: c.path || '/',
      ...(c.expires ? { expires: c.expires } : {}),
      ...(c.httpOnly !== undefined ? { httpOnly: c.httpOnly } : {}),
      ...(c.secure !== undefined ? { secure: c.secure } : {}),
      ...(c.sameSite ? { sameSite: c.sameSite } : {}),
    }));
    await page.setCookie(...formatted).catch(() => {});
  }

  return page;
}

function isDomainForPlatform(domain: string, platform: AgentPlatform): boolean {
  const d = (domain || '').toLowerCase();
  if (platform === 'youtube') {
    return /(^|\.)(youtube\.com|google\.com|googleusercontent\.com|ytimg\.com)$/i.test(d);
  }
  return /(^|\.)(tiktok\.com|tiktokv\.com|byteoversea\.com|tiktokcdn\.com)$/i.test(d);
}

async function extractAndSavePlatformCookies(
  page: Page,
  sessionId: string,
  platform: AgentPlatform,
  mergeExisting = true
): Promise<{ cookieCount: number; hasAuthTokens: boolean }> {
  try {
    const client = await page.createCDPSession();
    const res = (await client.send('Network.getAllCookies')) as {
      cookies?: Array<{
        name: string;
        value: string;
        domain: string;
        path?: string;
        expires?: number;
        httpOnly?: boolean;
        secure?: boolean;
        sameSite?: 'Strict' | 'Lax' | 'None';
      }>;
    };
    await client.detach().catch(() => {});

    const extracted: NormalizedPuppeteerCookie[] = (res.cookies || [])
      .filter((c) => c.name && isDomainForPlatform(c.domain, platform))
      .map((c) => ({
        name: c.name,
        value: c.value,
        domain: c.domain,
        path: c.path || '/',
        ...(typeof c.expires === 'number' && c.expires > 0 ? { expires: Math.floor(c.expires) } : {}),
        ...(typeof c.httpOnly === 'boolean' ? { httpOnly: c.httpOnly } : {}),
        ...(typeof c.secure === 'boolean' ? { secure: c.secure } : {}),
        ...(c.sameSite ? { sameSite: c.sameSite } : {}),
      }));

    if (extracted.length === 0) {
      return { cookieCount: 0, hasAuthTokens: false };
    }

    const secret = await getSessionSigningSecret();
    let finalSummary = summarizeCookies(extracted, platform, 'json');
    if (mergeExisting) {
      const vault = await getAgentCookieVault(sessionId);
      const existingEntry = vault[platform];
      if (existingEntry?.encryptedCookies) {
        const existingCookies = decryptCookiesPayload(existingEntry.encryptedCookies, secret);
        finalSummary = mergeNormalizedCookies(existingCookies, extracted, platform, 'json');
      }
    }

    await saveAgentCookiePlatform(sessionId, platform, {
      encryptedCookies: encryptCookiesPayload(finalSummary.cookies, secret),
      cookieCount: finalSummary.cookies.length,
      domains: finalSummary.domains,
      hasAuthTokens: finalSummary.hasAuthTokens,
      authCookieNames: finalSummary.authCookieNames,
      formatDetected: 'json',
      updatedAt: new Date().toISOString(),
    });

    return {
      cookieCount: finalSummary.cookies.length,
      hasAuthTokens: finalSummary.hasAuthTokens,
    };
  } catch {
    return { cookieCount: 0, hasAuthTokens: false };
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function humanPause(minMs = 450, maxMs = 1100): Promise<void> {
  const span = Math.max(0, maxMs - minMs);
  await sleep(minMs + Math.floor(Math.random() * span));
}

async function safeScreenshotDataUrl(page: Page, quality = 52): Promise<string | undefined> {
  try {
    const shotPromise = page.screenshot({
      type: 'jpeg',
      quality,
      encoding: 'base64',
    }) as Promise<string>;
    const timeoutPromise = new Promise<undefined>((resolve) =>
      setTimeout(() => resolve(undefined), 6_000)
    );
    const base64 = await Promise.race([shotPromise, timeoutPromise]);
    return base64 ? `data:image/jpeg;base64,${base64}` : undefined;
  } catch {
    return undefined;
  }
}

export async function generatePlatformCopyWithGemini(params: {
  title: string;
  description: string;
  fileName: string;
  platforms: AgentPlatform[];
}): Promise<GeminiPlatformCopy> {
  const ai = getAgentGeminiClient();
  if (!ai) {
    throw new Error('مفتاح Gemini API غير مضاف في إعدادات الخادم (Secrets).');
  }

  const prompt = [
    `أنشئ نصوص نشر احترافية ومخصصة باللغة العربية لفيديو قادم.`,
    `اسم الملف: ${params.fileName || 'video.mp4'}`,
    `العنوان المقترح: ${params.title || 'فيديو جديد'}`,
    `الفكرة أو الوصف الأساسي: ${params.description || 'مقطع فيديو مميز ومفيد للمتابعين'}`,
    `المنصات المستهدفة: ${params.platforms.join(', ')}`,
    `المطلوب:`,
    `- youtubeTitle: عنوان جذاب ومتوافق مع بحث يوتيوب (أقل من 90 حرف).`,
    `- youtubeDescription: وصف مرتب ليوتيوب يبدأ بسطر خطاف جذاب ثم ملخص مختصر ثم دعوة للاشتراك و3-5 هاشتاقات مناسبة في النهاية.`,
    `- tiktokCaption: وصف قصير وحيوي لتيك توك يثير الفضول مدمجاً معه 5 هاشتاقات تيك توك قوية (أقل من 280 حرف).`,
    `- hashtags: مصفوفة من 6 إلى 8 هاشتاقات تبدأ بـ # بدون تكرار.`,
  ].join('\n');

  const modelsToTry = ['gemini-4-hydrogen', 'gemini-4-hydrogen', 'gemini-3.5-flash-lite'] as const;
  let lastError: unknown = null;

  for (let attempt = 0; attempt < modelsToTry.length; attempt++) {
    const model = modelsToTry[attempt];
    try {
      const response = await ai.models.generateContent({
        model,
        contents: prompt,
        config: {
          systemInstruction:
            'أنت خبير تسويق محتوى وصناعة عناوين جذابة لمنصتي يوتيوب وتيك توك. أعد استجابة JSON دقيقة باللغة العربية فقط دون أي مقدمات.',
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              youtubeTitle: { type: Type.STRING },
              youtubeDescription: { type: Type.STRING },
              tiktokCaption: { type: Type.STRING },
              hashtags: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
              },
            },
            required: ['youtubeTitle', 'youtubeDescription', 'tiktokCaption', 'hashtags'],
          },
        },
      });

      const raw = (response.text ?? '{}').trim();
      const parsed = JSON.parse(raw) as Partial<GeminiPlatformCopy>;
      const hashtags = Array.isArray(parsed.hashtags)
        ? parsed.hashtags
            .map((h) => (String(h).trim().startsWith('#') ? String(h).trim() : `#${String(h).trim()}`))
            .filter((h) => h.length > 1)
        : [];

      return {
        youtubeTitle: (parsed.youtubeTitle || params.title || 'فيديو جديد').trim().slice(0, 100),
        youtubeDescription: (parsed.youtubeDescription || params.description || '').trim(),
        tiktokCaption: (parsed.tiktokCaption || params.description || params.title || '').trim(),
        hashtags,
      };
    } catch (err) {
      lastError = err;
      const msg = err instanceof Error ? err.message : String(err);
      const isTransient = /503|429|UNAVAILABLE|RESOURCE_EXHAUSTED|high demand|overloaded/i.test(msg);
      if (isTransient && attempt < modelsToTry.length - 1) {
        await sleep(750 * (attempt + 1));
        continue;
      }
      throw err;
    }
  }

  throw lastError instanceof Error ? lastError : new Error('تعذر توليد الوصف عبر Gemini.');
}

export async function verifyCookiesLiveWithPuppeteer(
  sessionId: string,
  platform: AgentPlatform
): Promise<{ ok: boolean; message: string; screenshotDataUrl?: string }> {
  const vault = await getAgentCookieVault(sessionId);
  const entry = vault[platform];
  const secret = await getSessionSigningSecret();
  const cookies = entry ? decryptCookiesPayload(entry.encryptedCookies, secret) : [];

  return withSessionProfileLock(sessionId, platform, async (profileDir) => {
    let browser: Browser | null = null;
    try {
      browser = await launchStealthBrowser(profileDir);
      const page = await prepareStealthPage(browser, cookies, true);

      if (platform === 'youtube') {
        await page.goto('https://studio.youtube.com', { waitUntil: 'domcontentloaded' });
        await waitForYouTubeStudioSettle(page);
        const currentUrl = page.url();
        const screenshotDataUrl = await safeScreenshotDataUrl(page);

        if (await isYouTubeAuthRequired(page)) {
          const msg =
            `لم يدخل المتصفح للقناة (${currentUrl}). اضغط "توثيق بيدك لمرة واحدة" لتسجيل الدخول مباشرة، أو ألصق كوكيز studio.youtube.com بصيغة JSON.`;
          await updateAgentCookieVerification(sessionId, platform, false, msg);
          return { ok: false, message: msg, screenshotDataUrl };
        }

        const hasStudio = await hasDeepSelector(page, [
          '#create-icon',
          '#upload-icon',
          'ytcp-header',
          'ytcp-app',
          '[href*="/channel/"]',
        ]);

        if (hasStudio) {
          await extractAndSavePlatformCookies(page, sessionId, 'youtube', true);
        }

        const msg = hasStudio
          ? 'تم فتح YouTube Studio بنجاح بدون طلب تسجيل دخول — الجلسة جاهزة للنشر.'
          : 'تم فتح الصفحة دون إعادة توجيه للدخول، لكن تأكد من اللقطة الظاهرة.';
        await updateAgentCookieVerification(sessionId, platform, hasStudio, msg);
        return { ok: hasStudio, message: msg, screenshotDataUrl };
      } else {
        await page.goto('https://www.tiktok.com/tiktokstudio/upload', {
          waitUntil: 'domcontentloaded',
        });
        await waitForTikTokStudioSettle(page);
        const currentUrl = page.url();
        const screenshotDataUrl = await safeScreenshotDataUrl(page);

        if (currentUrl.includes('/login')) {
          const msg =
            'أعاد تيك توك التوجيه لصفحة تسجيل الدخول. اضغط "توثيق بيدك لمرة واحدة" أو حدّث كوكيز TikTok بصيغة JSON.';
          await updateAgentCookieVerification(sessionId, platform, false, msg);
          return { ok: false, message: msg, screenshotDataUrl };
        }

        const hasCaptcha = await hasDeepSelector(page, [
          '#captcha-verify-image',
          '#captcha_container',
          '[class*="captcha-verify"]',
        ]);
        if (hasCaptcha) {
          const msg = 'طلب تيك توك حل كابتشا تحقق في المتصفح الوهمي. استخدم "توثيق بيدك لمرة واحدة" لإكمالها.';
          await updateAgentCookieVerification(sessionId, platform, false, msg);
          return { ok: false, message: msg, screenshotDataUrl };
        }

        const hasUpload =
          Boolean(await findTikTokFileInput(page)) ||
          (await hasDeepSelector(page, [
            'input[type="file"]',
            '[data-e2e*="upload"]',
            '[class*="upload-btn"]',
            'div[contenteditable="true"]',
          ]));

        if (hasUpload) {
          await extractAndSavePlatformCookies(page, sessionId, 'tiktok', true);
        }

        const msg = hasUpload
          ? 'تم فتح TikTok Studio بنجاح — جلسة الكوكيز فعالة وجاهزة للنشر.'
          : 'تم فتح الصفحة بدون إعادة توجيه؛ تحقق من اللقطة للتأكد من عدم وجود تحدي تحقق إضافي.';
        await updateAgentCookieVerification(sessionId, platform, hasUpload, msg);
        return { ok: hasUpload, message: msg, screenshotDataUrl };
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'تعذر تشغيل متصفح الفحص.';
      await updateAgentCookieVerification(sessionId, platform, false, msg);
      return { ok: false, message: msg };
    } finally {
      if (browser) {
        await browser.close().catch(() => {});
      }
    }
  });
}

// ---------- Active Job Event Bus for Live SSE Streaming ----------
interface JobStreamController {
  emitter: EventEmitter;
  running: boolean;
}

const activeJobStreams = new Map<string, JobStreamController>();

export function getOrCreateJobStreamController(jobId: string): JobStreamController {
  let ctrl = activeJobStreams.get(jobId);
  if (!ctrl) {
    ctrl = { emitter: new EventEmitter(), running: false };
    ctrl.emitter.setMaxListeners(20);
    activeJobStreams.set(jobId, ctrl);
  }
  return ctrl;
}

type LogFn = (
  platform: AgentLogEntry['platform'],
  stage: string,
  level: AgentLogLevel,
  message: string,
  detail?: string
) => Promise<void>;

async function clickFirstMatching(page: Page, selectors: string[]): Promise<boolean> {
  for (const sel of selectors) {
    try {
      const el = await page.$(sel);
      if (el) {
        await el.click();
        return true;
      }
    } catch {
      // try next selector
    }
  }
  return false;
}

async function clickButtonByText(page: Page, patterns: RegExp[]): Promise<boolean> {
  return page.evaluate((srcPatterns) => {
    const regexes: RegExp[] = [];
    for (let i = 0; i < srcPatterns.length; i++) {
      regexes.push(new RegExp(srcPatterns[i].source, srcPatterns[i].flags));
    }
    const stack: Array<Document | ShadowRoot> = [document];
    while (stack.length > 0) {
      const root = stack.pop()!;
      const candidates = root.querySelectorAll(
        'button, ytcp-button, tp-yt-paper-item, [role="button"]'
      );
      for (let i = 0; i < candidates.length; i++) {
        const el = candidates[i];
        const text = (el.textContent || el.getAttribute('aria-label') || '').trim();
        if (!text) continue;
        for (let j = 0; j < regexes.length; j++) {
          if (regexes[j].test(text)) {
            (el as HTMLElement).click();
            return true;
          }
        }
      }
      const all = root.querySelectorAll('*');
      for (let i = 0; i < all.length; i++) {
        if (all[i].shadowRoot) {
          stack.push(all[i].shadowRoot!);
        }
      }
    }
    return false;
  }, patterns.map((r) => ({ source: r.source, flags: r.flags })));
}

async function hasDeepSelector(page: Page, selectors: string[]): Promise<boolean> {
  return page.evaluate((sels) => {
    const stack: Array<Document | ShadowRoot> = [document];
    while (stack.length > 0) {
      const root = stack.pop()!;
      for (let i = 0; i < sels.length; i++) {
        if (root.querySelector(sels[i])) return true;
      }
      const all = root.querySelectorAll('*');
      for (let i = 0; i < all.length; i++) {
        if (all[i].shadowRoot) {
          stack.push(all[i].shadowRoot!);
        }
      }
    }
    return false;
  }, selectors);
}

async function clickDeepSelector(page: Page, selectors: string[]): Promise<boolean> {
  for (const sel of selectors) {
    try {
      const clicked = await page.evaluate((targetSel) => {
        const stack: Array<Document | ShadowRoot> = [document];
        while (stack.length > 0) {
          const root = stack.pop()!;
          const el = root.querySelector(targetSel) as HTMLElement | null;
          if (el) {
            el.scrollIntoView({ block: 'center', inline: 'center' });
            el.click();
            return true;
          }
          const all = root.querySelectorAll('*');
          for (let i = 0; i < all.length; i++) {
            if (all[i].shadowRoot) {
              stack.push(all[i].shadowRoot!);
            }
          }
        }
        return false;
      }, sel);
      if (clicked) return true;
    } catch {
      // try next
    }
  }
  return false;
}

async function isYouTubeAuthRequired(page: Page): Promise<boolean> {
  const url = page.url();
  if (
    url.includes('accounts.google.com') ||
    url.includes('ServiceLogin') ||
    url.includes('signin')
  ) {
    return true;
  }
  return page.evaluate(() => {
    const hasStudioUi = Boolean(
      document.querySelector('ytcp-header, #create-icon, #upload-icon, ytcp-navigation-drawer')
    );
    if (hasStudioUi) return false;
    const text = (document.body?.innerText || '').toLowerCase();
    const hasSignInCta = Boolean(
      document.querySelector('a[href*="accounts.google.com/ServiceLogin"], a[href*="accounts.google.com/v3/signin"]')
    );
    const notChannelUrl = !window.location.href.includes('/channel/');
    return (
      hasSignInCta ||
      text.includes('sign in to continue') ||
      text.includes('get the youtube studio app') ||
      (notChannelUrl && text.includes('sign in'))
    );
  });
}

async function waitForYouTubeStudioSettle(page: Page): Promise<void> {
  // Handle Google/YouTube cookie consent gate if shown
  if (page.url().includes('consent.')) {
    await clickButtonByText(page, [/Accept all|I agree|Reject all|قبول الكل|أوافق|رفض الكل/i]);
    await humanPause(1200, 1800);
  }

  // Wait up to 16s for Polymer SPA hydration or redirect to /channel/UC... or login
  await page
    .waitForFunction(
      () => {
        const href = window.location.href;
        if (href.includes('accounts.google.com') || href.includes('ServiceLogin')) return true;
        if (
          document.querySelector(
            '#create-icon, #upload-icon, ytcp-header, input[type="file"], a[href*="ServiceLogin"], a[href*="v3/signin"]'
          )
        ) {
          return true;
        }
        const stack: Array<Document | ShadowRoot> = [document];
        while (stack.length > 0) {
          const root = stack.pop()!;
          if (
            root.querySelector(
              '#create-icon, #upload-icon, ytcp-header, input[type="file"], a[href*="ServiceLogin"], a[href*="v3/signin"]'
            )
          ) {
            return true;
          }
          const all = root.querySelectorAll('*');
          for (let i = 0; i < all.length; i++) {
            if (all[i].shadowRoot) {
              stack.push(all[i].shadowRoot!);
            }
          }
        }
        return false;
      },
      { timeout: 16_000, polling: 400 }
    )
    .catch(() => {});

  // Dismiss optional YouTube Studio welcome/announcement popup if present
  await clickButtonByText(page, [/^(Continue|Got it|Dismiss|Close|متابعة|حسناً|إغلاق)$/i]).catch(() => false);
  await humanPause(400, 700);
}

async function runYouTubePuppeteerPublish(params: {
  sessionId: string;
  cookies: NormalizedPuppeteerCookie[];
  videoPath: string;
  title: string;
  description: string;
  visibility: 'public' | 'unlisted' | 'private';
  emitLog: LogFn;
  onScreenshot: (dataUrl: string) => Promise<void>;
}): Promise<{ publishedUrl?: string; studioUrl: string; screenshotDataUrl?: string }> {
  return withSessionProfileLock(params.sessionId, 'youtube', async (profileDir) => {
    let browser: Browser | null = null;
    let lastShot: string | undefined;

    const capture = async (page: Page) => {
      const shot = await safeScreenshotDataUrl(page);
      if (shot) {
        lastShot = shot;
        await params.onScreenshot(shot);
      }
    };

    try {
      await params.emitLog('youtube', 'browser_launch', 'info', 'جاري تشغيل متصفح Chromium الوهمي ليوتيوب...');
      browser = await launchStealthBrowser(profileDir);
      const page = await prepareStealthPage(browser, params.cookies, true);

      await params.emitLog('youtube', 'open_studio', 'info', 'جاري فتح يوتيوب ستوديو (studio.youtube.com)...');
      await page.goto('https://studio.youtube.com', { waitUntil: 'domcontentloaded' });
      await waitForYouTubeStudioSettle(page);
      await capture(page);

    const urlAfterLoad = page.url();
    const pageTitle = await page.title().catch(() => '');
    await params.emitLog(
      'youtube',
      'page_loaded',
      'info',
      `تم تحميل الصفحة: ${pageTitle || 'YouTube Studio'}`,
      urlAfterLoad
    );

    if (await isYouTubeAuthRequired(page)) {
      throw new Error(
        `حساب يوتيوب غير مسجل داخل المتصفح الوهمي (الرابط: ${urlAfterLoad}). يرجى تصدير كوكيز studio.youtube.com + youtube.com بصيغة JSON من Cookie-Editor.`
      );
    }

    await params.emitLog('youtube', 'click_create', 'info', 'جاري الضغط على زر "إنشاء" ثم "تحميل فيديوهات"...');

    let fileInput: ElementHandle<HTMLInputElement> | null = null;

    // Attempt 1: Click #upload-icon or #create-icon (supports Shadow DOM & multilingual labels)
    const createOrUploadClicked =
      (await clickDeepSelector(page, [
        '#upload-icon',
        'ytcp-icon-button#upload-icon',
        '#create-icon',
        'ytcp-button#create-icon',
        '[test-id="upload-icon-button"]',
        'button[aria-label*="Create" i]',
        'button[aria-label*="إنشاء"]',
        'button[aria-label*="Upload" i]',
        'button[aria-label*="تحميل"]',
      ])) ||
      (await clickFirstMatching(page, [
        '#upload-icon',
        '#create-icon',
        'ytcp-button#create-icon',
        '[test-id="upload-icon-button"]',
      ])) ||
      (await clickButtonByText(page, [/^(Create|إنشاء|Upload videos|تحميل فيديوهات)$/i]));

    if (createOrUploadClicked) {
      await humanPause(700, 1200);
      await clickDeepSelector(page, [
        '#text-item-0',
        'tp-yt-paper-item#text-item-0',
        '[test-id="upload-beta"]',
      ]);
      fileInput = (await page
        .waitForSelector('input[type="file"][name="Filedata"], input[type="file"]', {
          timeout: 10_000,
        })
        .catch(() => null)) as ElementHandle<HTMLInputElement> | null;
    }

    // Attempt 2: Direct channel upload dialog URL fallback if channel ID is in URL
    if (!fileInput) {
      const channelMatch = page.url().match(/studio\.youtube\.com\/channel\/(UC[a-zA-Z0-9_-]+)/);
      if (channelMatch?.[1]) {
        const directUploadUrl = `https://studio.youtube.com/channel/${channelMatch[1]}/videos/upload?d=ud`;
        await params.emitLog(
          'youtube',
          'direct_upload_url',
          'info',
          'فتح نافذة الرفع المباشر للقناة تلقائياً...'
        );
        await page.goto(directUploadUrl, { waitUntil: 'domcontentloaded' });
        await waitForYouTubeStudioSettle(page);
        fileInput = (await page
          .waitForSelector('input[type="file"][name="Filedata"], input[type="file"]', {
            timeout: 15_000,
          })
          .catch(() => null)) as ElementHandle<HTMLInputElement> | null;
      }
    }

    if (!fileInput) {
      await capture(page);
      throw new Error(
        `لم يتم العثور على زر "إنشاء" أو نافذة الرفع داخل YouTube Studio (الرابط الحالي: ${page.url()}). افتح لقطة المتصفح أعلاه لمعرفة ما ظهر في الشاشة.`
      );
    }

    await params.emitLog('youtube', 'upload_file', 'info', 'جاري رفع ملف الفيديو إلى يوتيوب ستوديو...');
    await fileInput.uploadFile(params.videoPath);
    await humanPause(2500, 4000);
    await capture(page);

    const handleVerifyIdentityIfPresent = async (): Promise<void> => {
      const hasVerifyModal = await page.evaluate(() => {
        const text = document.body?.innerText || '';
        return /إثبات هويتك|verify it['’]?s you/i.test(text);
      });
      if (!hasVerifyModal) return;

      await params.emitLog(
        'youtube',
        'verify_identity',
        'warning',
        'طلب يوتيوب خطوة «إثبات هويتك» — جاري الضغط على «التالي»؛ راقب إشعار جوجل على جوالك للموافقة...'
      );
      await capture(page);

      const popupRef: { page: Page | null } = { page: null };
      const onTargetCreated = async (target: { page: () => Promise<Page | null> }) => {
        try {
          const p = await target.page();
          if (p) popupRef.page = p;
        } catch {
          // ignore
        }
      };
      browser?.on('targetcreated', onTargetCreated);

      try {
        await page.evaluate(() => {
          const dialogs = Array.from(
            document.querySelectorAll('tp-yt-paper-dialog, ytcp-dialog, [role="dialog"]')
          );
          for (let i = 0; i < dialogs.length; i++) {
            const dlg = dialogs[i] as HTMLElement;
            const txt = dlg.innerText || '';
            if (!/إثبات هويتك|verify it['’]?s you/i.test(txt)) continue;
            const btns = dlg.querySelectorAll('button, ytcp-button, [role="button"]');
            for (let j = 0; j < btns.length; j++) {
              const b = btns[j] as HTMLElement;
              const label = (b.innerText || b.getAttribute('aria-label') || '').trim();
              if (/^(التالي|Proceed|Next|Continue|متابعة)$/i.test(label)) {
                b.click();
                return;
              }
            }
          }
        });

        await humanPause(1800, 2600);
        if (popupRef.page && !popupRef.page.isClosed()) {
          await capture(popupRef.page);

          // Fast check: if Google is asking for email/password login (not a phone push prompt), fail immediately
          // so the user can complete the 1-time Interactive Login without waiting 35 seconds.
          const needsTypedSignIn = await popupRef.page
            .evaluate(() => {
              return Boolean(
                document.querySelector('input[type="email"], input[type="password"], #identifierId')
              );
            })
            .catch(() => false);

          if (needsTypedSignIn) {
            throw new Error(
              'طلب يوتيوب تسجيل دخول «إثبات هويتك» عبر حساب Google. اضغط زر "توثيق بيدك لمرة واحدة" لإكمال الدخول وحفظ الجلسة الموثقة تلقائياً.'
            );
          }
        } else {
          await capture(page);
        }

        // Wait up to 35s only when Google actually sent a phone push prompt ("Yes, it's me")
        for (let waitIdx = 0; waitIdx < 14; waitIdx++) {
          await sleep(2500);
          if (popupRef.page && !popupRef.page.isClosed()) {
            await capture(popupRef.page);
          }
          const stillBlocked = await page
            .evaluate(() => {
              const txt = document.body?.innerText || '';
              return /إثبات هويتك|verify it['’]?s you/i.test(txt);
            })
            .catch(() => true);
          if (!stillBlocked && (!popupRef.page || popupRef.page.isClosed())) {
            await extractAndSavePlatformCookies(page, params.sessionId, 'youtube', true);
            await params.emitLog(
              'youtube',
              'verify_identity_ok',
              'success',
              'تم اجتياز إثبات الهوية بنجاح — جاري استكمال النشر...'
            );
            return;
          }
        }
      } finally {
        browser?.off('targetcreated', onTargetCreated);
      }

      if (popupRef.page && !popupRef.page.isClosed()) {
        await capture(popupRef.page);
      } else {
        await capture(page);
      }
      throw new Error(
        'طلب يوتيوب «إثبات هويتك» لأن الرفع يتم من خادم سحابي بعيد. اضغط "توثيق بيدك لمرة واحدة" لإكمال التحقق وحفظ الجلسة الموثقة.'
      );
    };

    await handleVerifyIdentityIfPresent();

    await params.emitLog('youtube', 'fill_metadata', 'info', 'جاري كتابة العنوان والوصف المخصصين في يوتيوب...');

    const titleBox = await page
      .waitForSelector(
        '#title-textarea #textbox, ytcp-social-suggestions-textbox#title-textarea #textbox, #textbox[aria-label*="title" i], #textbox[aria-label*="عنوان"]',
        { timeout: 25_000 }
      )
      .catch(() => null);

    if (titleBox) {
      await handleVerifyIdentityIfPresent();
      await titleBox.click({ count: 3 });
      await page.keyboard.down('Control');
      await page.keyboard.press('KeyA');
      await page.keyboard.up('Control');
      await page.keyboard.press('Backspace');
      await humanPause(200, 400);
      await titleBox.type(params.title.slice(0, 100), { delay: 18 });
    }

    const descBox = await page.$(
      '#description-textarea #textbox, ytcp-social-suggestions-textbox#description-textarea #textbox, #textbox[aria-label*="viewers" i], #textbox[aria-label*="المشاهدين"]'
    );
    if (descBox && params.description.trim()) {
      await descBox.click();
      await humanPause(200, 400);
      await descBox.type(params.description.slice(0, 4500), { delay: 8 });
    }

    // Set "Not made for kids"
    await clickFirstMatching(page, [
      'tp-yt-paper-radio-button[name="VIDEO_MADE_FOR_KIDS_NOT_MFK"]',
      '[name="VIDEO_MADE_FOR_KIDS_NOT_MFK"]',
    ]);
    await humanPause(600, 1000);

    // Advance Next -> Video elements -> Checks -> Visibility
    for (let step = 0; step < 3; step++) {
      await handleVerifyIdentityIfPresent();
      const nextBtn = await page.$('#next-button');
      if (nextBtn) {
        await nextBtn.click();
        await humanPause(900, 1400);
      }
    }

    const visSelector =
      params.visibility === 'private'
        ? 'tp-yt-paper-radio-button[name="PRIVATE"]'
        : params.visibility === 'unlisted'
        ? 'tp-yt-paper-radio-button[name="UNLISTED"]'
        : 'tp-yt-paper-radio-button[name="PUBLIC"]';

    await params.emitLog(
      'youtube',
      'set_visibility',
      'info',
      `جاري ضبط مستوى العرض (${params.visibility === 'public' ? 'علني Public' : params.visibility}) والضغط على نشر...`
    );
    await clickFirstMatching(page, [visSelector]);
    await humanPause(900, 1400);
    await capture(page);

    // Wait briefly until upload completes enough for #done-button to be clickable
    await page
      .waitForFunction(
        () => {
          const btn = document.querySelector('#done-button') as HTMLElement | null;
          if (!btn) return false;
          return !btn.hasAttribute('disabled') && btn.getAttribute('aria-disabled') !== 'true';
        },
        { timeout: 45_000, polling: 500 }
      )
      .catch(() => {});

    const doneClicked = await clickFirstMatching(page, ['#done-button']);
    if (!doneClicked) {
      await capture(page);
      throw new Error('تعذر الضغط على زر النشر النهائي (#done-button) في يوتيوب ستوديو.');
    }

    await params.emitLog('youtube', 'verify_publish', 'info', 'تم الضغط على زر الإنهاء؛ جارٍ انتظار تأكيد YouTube Studio الفعلي...');
    let publishVerified = false;
    let publishedUrl: string | undefined;
    for (let attempt = 0; attempt < 30; attempt++) {
      await sleep(2000);
      const evidence = await page.evaluate(() => {
        const bodyText = document.body?.innerText || '';
        const successText = /(?:video published|your video is (?:now )?published|upload complete|تم نشر الفيديو|تم نشر فيديوك|اكتمل نشر الفيديو)/i.test(bodyText);
        const failureText = /(?:upload failed|publishing failed|فشل نشر الفيديو|تعذر نشر الفيديو)/i.test(bodyText);
        const link = document.querySelector('a[href*="youtu.be/"], a[href*="youtube.com/watch"]') as HTMLAnchorElement | null;
        return { successText, failureText, publishedUrl: link?.href || undefined };
      }).catch(() => ({ successText: false, failureText: false, publishedUrl: undefined }));
      if (evidence.failureText) {
        await capture(page);
        throw new Error('أبلغ YouTube Studio عن فشل النشر. لم يتم تسجيل العملية كناجحة.');
      }
      if (evidence.successText || evidence.publishedUrl) {
        publishVerified = true;
        publishedUrl = evidence.publishedUrl;
        break;
      }
      if (attempt % 5 === 4) await capture(page);
    }

    await capture(page);
    if (!publishVerified) {
      throw new Error('تعذر التحقق من اكتمال النشر لدى YouTube خلال 60 ثانية. لم نسجل العملية كنجاح؛ تحقق من حالة الفيديو في YouTube Studio قبل إعادة المحاولة لتجنب نشر نسخة مكررة.');
    }

    await extractAndSavePlatformCookies(page, params.sessionId, 'youtube', true);
    await params.emitLog('youtube', 'published', 'success', 'أكد YouTube Studio اكتمال النشر؛ تم تسجيل العملية كناجحة.');

    return {
      publishedUrl,
      studioUrl: 'https://studio.youtube.com',
      screenshotDataUrl: lastShot,
    };
  } finally {
    if (browser) {
      await browser.close().catch(() => {});
    }
  }
  });
}

async function dismissTikTokOverlays(page: Page): Promise<void> {
  // 1) Accept cookie consent banner if visible
  await clickButtonByText(page, [
    /^(السماح للكل|قبول الكل|Allow all|Accept all)$/i,
  ]).catch(() => false);
  // 2) Dismiss TikTok Studio "New editing features" / onboarding tour / modal ("فهمت" / "Got it")
  await clickButtonByText(page, [
    /^(فهمت|حسناً|تخطي|إغلاق|Got it|OK|Skip|Close|Dismiss)$/i,
  ]).catch(() => false);
  // 3) Click standard close icons inside any modal/joyride dialog
  await clickDeepSelector(page, [
    '[data-e2e="close-modal-btn"]',
    '[role="dialog"] button[aria-label*="close" i]',
    '[role="dialog"] button[aria-label*="إغلاق"]',
    '.TUXModal button[aria-label*="close" i]',
  ]).catch(() => false);
}

async function waitForTikTokStudioSettle(page: Page): Promise<void> {
  // Poll every 400ms (never RAF) so TikTok React hydration finishes cleanly in seconds
  await page
    .waitForFunction(
      () => {
        const href = window.location.href;
        if (href.includes('/login')) return true;
        if (
          document.querySelector(
            'input[type="file"], [data-e2e*="upload"], [class*="upload-btn"], div[contenteditable="true"], #captcha-verify-image, #captcha_container'
          )
        ) {
          return true;
        }
        const stack: Array<Document | ShadowRoot> = [document];
        while (stack.length > 0) {
          const root = stack.pop()!;
          if (
            root.querySelector(
              'input[type="file"], [data-e2e*="upload"], [class*="upload-btn"], div[contenteditable="true"], #captcha-verify-image, #captcha_container'
            )
          ) {
            return true;
          }
          const all = root.querySelectorAll('*');
          for (let i = 0; i < all.length; i++) {
            if (all[i].shadowRoot) {
              stack.push(all[i].shadowRoot!);
            }
          }
        }
        return false;
      },
      { timeout: 22_000, polling: 400 }
    )
    .catch(() => {});

  await dismissTikTokOverlays(page);
  await humanPause(400, 700);
}

async function findTikTokFileInput(page: Page): Promise<ElementHandle<HTMLInputElement> | null> {
  const selectors = [
    'input[type="file"][accept*="video"]',
    'input[type="file"]',
    'pierce/input[type="file"][accept*="video"]',
    'pierce/input[type="file"]',
  ];
  for (const sel of selectors) {
    const candidate = (await page.$(sel).catch(() => null)) as ElementHandle<HTMLInputElement> | null;
    if (candidate) return candidate;
  }
  for (const frame of page.frames()) {
    for (const sel of ['input[type="file"][accept*="video"]', 'input[type="file"]']) {
      const candidate = (await frame.$(sel).catch(() => null)) as ElementHandle<HTMLInputElement> | null;
      if (candidate) return candidate;
    }
  }
  return null;
}

async function runTikTokPuppeteerPublish(params: {
  sessionId: string;
  cookies: NormalizedPuppeteerCookie[];
  videoPath: string;
  caption: string;
  emitLog: LogFn;
  onScreenshot: (dataUrl: string) => Promise<void>;
}): Promise<{ studioUrl: string; screenshotDataUrl?: string }> {
  return withSessionProfileLock(params.sessionId, 'tiktok', async (profileDir) => {
    let browser: Browser | null = null;
    let lastShot: string | undefined;

    const capture = async (page: Page) => {
      const shot = await safeScreenshotDataUrl(page);
      if (shot) {
        lastShot = shot;
        await params.onScreenshot(shot);
      }
    };

    try {
      await params.emitLog('tiktok', 'browser_launch', 'info', 'جاري تشغيل متصفح Chromium الوهمي لتيك توك...');
      browser = await launchStealthBrowser(profileDir);
      const page = await prepareStealthPage(browser, params.cookies, true);

      await params.emitLog('tiktok', 'open_studio', 'info', 'جاري فتح تيك توك ستوديو (tiktok.com/tiktokstudio/upload)...');
      await page.goto('https://www.tiktok.com/tiktokstudio/upload', {
        waitUntil: 'domcontentloaded',
      });
      await waitForTikTokStudioSettle(page);
      await capture(page);

      if (page.url().includes('/login')) {
        throw new Error(
          'انتهت صلاحية كوكيز تيك توك (تم التحويل لصفحة تسجيل الدخول). استخدم "توثيق بيدك لمرة واحدة" في الإعدادات لتجديد الجلسة فوراً.'
        );
      }

      let fileInput: ElementHandle<HTMLInputElement> | null = null;
      for (let attempt = 0; attempt < 8; attempt++) {
        fileInput = await findTikTokFileInput(page);
        if (fileInput) break;
        await sleep(1000);
      }

      if (!fileInput) {
        await capture(page);
        throw new Error('لم يتم العثور على حقل رفع الفيديو داخل TikTok Studio. تحقق من الجلسة أو استخدم التوثيق اليدوي.');
      }

      await params.emitLog('tiktok', 'upload_file', 'info', 'جاري رفع ملف الفيديو إلى TikTok Studio...');
      await fileInput.uploadFile(params.videoPath);
      await humanPause(2500, 3500);
      // TikTok pops onboarding overlays ("تمت إضافة ميزات تعديل جديدة -> فهمت") right after selecting a file
      await dismissTikTokOverlays(page);
      await humanPause(500, 900);
      await capture(page);

      await params.emitLog('tiktok', 'fill_caption', 'info', 'جاري كتابة الوصف والهاشتاقات في تيك توك...');
      const captionBox = await page
        .waitForSelector(
          'div[contenteditable="true"].public-DraftEditor-content, [data-e2e="caption-input"] div[contenteditable="true"], div[contenteditable="true"]',
          { timeout: 25_000 }
        )
        .catch(() => null);

      if (captionBox && params.caption.trim()) {
        await dismissTikTokOverlays(page);
        await page
          .evaluate((el) => {
            (el as HTMLElement).scrollIntoView({ block: 'center', inline: 'center' });
          }, captionBox)
          .catch(() => {});

        try {
          await captionBox.click();
        } catch {
          // If an onboarding tooltip/backdrop still covers the click point, clear via Escape + DOM focus
          await page.keyboard.press('Escape').catch(() => {});
          await dismissTikTokOverlays(page);
          await sleep(400);
          await page
            .evaluate((el) => {
              (el as HTMLElement).focus();
            }, captionBox)
            .catch(() => {});
        }

        await page.keyboard.down('Control');
        await page.keyboard.press('KeyA');
        await page.keyboard.up('Control');
        await page.keyboard.press('Backspace');
        await humanPause(200, 350);
        await captionBox.type(params.caption.slice(0, 2000), { delay: 10 });
      }

      await params.emitLog('tiktok', 'wait_ready', 'info', 'في انتظار اكتمال معالجة الفيديو وتفعيل زر النشر...');
      await page
        .waitForFunction(
          () => {
            const btn = document.querySelector(
              'button[data-e2e="post_video_button"]'
            ) as HTMLButtonElement | null;
            if (btn && !btn.disabled && btn.getAttribute('aria-disabled') !== 'true') return true;
            const allBtns = document.querySelectorAll('button');
            for (let i = 0; i < allBtns.length; i++) {
              const b = allBtns[i];
              const t = (b.textContent || '').trim();
              if (/^(Post|نشر)$/i.test(t) && !b.disabled && b.getAttribute('aria-disabled') !== 'true') {
                return true;
              }
            }
            return false;
          },
          { timeout: 60_000, polling: 500 }
        )
        .catch(() => {});

      await dismissTikTokOverlays(page);
      const postClicked =
        (await clickDeepSelector(page, ['button[data-e2e="post_video_button"]'])) ||
        (await clickFirstMatching(page, ['button[data-e2e="post_video_button"]'])) ||
        (await clickButtonByText(page, [/^(Post|نشر)$/i]));

      if (!postClicked) {
        await capture(page);
        throw new Error('لم يتم تفعيل زر "نشر (Post)" في تيك توك ضمن المهلة المحددة.');
      }

      // TikTok may show a second confirmation dialog after the first Post click.
      // The user already initiated publishing, so complete this explicit confirmation
      // when present, but NEVER treat the click itself as proof of publication.
      await humanPause(1200, 1800);
      const confirmationClicked = await clickButtonByText(
        page,
        [/^(Post now|Continue to post|Continue|نشر الآن|متابعة للنشر|متابعة)$/i]
      ).catch(() => false);
      if (confirmationClicked) {
        await params.emitLog('tiktok', 'confirm_publish', 'info', 'تم تأكيد نافذة المتابعة؛ جارٍ انتظار تأكيد TikTok الفعلي...');
      }

      await params.emitLog('tiktok', 'verify_publish', 'info', 'تم إرسال أمر النشر؛ جارٍ التحقق من ظهور تأكيد النجاح من TikTok...');
      let publishVerified = false;
      for (let attempt = 0; attempt < 45; attempt++) {
        await sleep(2000);
        const evidence = await page.evaluate(() => {
          const bodyText = document.body?.innerText || '';
          const successText = /(?:your video (?:has been )?(?:posted|published)|video (?:is )?published successfully|تم نشر الفيديو|تم نشر مقطع الفيديو|تم نشره بنجاح|اكتمل نشر الفيديو)/i.test(bodyText);
          const failureText = /(?:upload failed|couldn.t upload|post failed|فشل (?:رفع|نشر) الفيديو|تعذر نشر الفيديو)/i.test(bodyText);
          const currentUrl = location.href;
          const uploadFormVisible = Boolean(document.querySelector('input[type="file"]')) && /tiktokstudio\/upload/i.test(currentUrl);
          const contentRoute = /tiktokstudio\/(?:content|manage)/i.test(currentUrl);
          return { successText, failureText, uploadFormVisible, contentRoute, currentUrl };
        }).catch(() => ({ successText: false, failureText: false, uploadFormVisible: true, contentRoute: false, currentUrl: page.url() }));

        if (evidence.failureText) {
          await capture(page);
          throw new Error('أبلغ TikTok عن فشل النشر. لم يتم تسجيل العملية كناجحة؛ راجع رسالة المنصة ولقطة الشاشة.');
        }
        if (evidence.successText || (evidence.contentRoute && !evidence.uploadFormVisible)) {
          publishVerified = true;
          break;
        }
        if (attempt % 5 === 4) await capture(page);
      }

      await capture(page);
      if (!publishVerified) {
        throw new Error('تعذر التحقق من اكتمال النشر لدى TikTok خلال 90 ثانية. قد يكون الفيديو قيد المعالجة أو أن نافذة تأكيد ما زالت مفتوحة. لم نسجل العملية كنجاح؛ افحص لقطة الشاشة وحالة المنشور في TikTok Studio قبل إعادة المحاولة لتجنب التكرار.');
      }

      await extractAndSavePlatformCookies(page, params.sessionId, 'tiktok', true);
      await params.emitLog('tiktok', 'published', 'success', 'أكد TikTok اكتمال النشر؛ تم تسجيل العملية كناجحة.');

      return {
        studioUrl: 'https://www.tiktok.com/tiktokstudio/content',
        screenshotDataUrl: lastShot,
      };
    } finally {
      if (browser) {
        await browser.close().catch(() => {});
      }
    }
  });
}

export async function executeAgentJobWithStream(
  sessionId: string,
  jobId: string
): Promise<void> {
  const controller = getOrCreateJobStreamController(jobId);
  if (controller.running) return;
  controller.running = true;

  const job = await getAgentJobById(sessionId, jobId);
  if (!job) {
    controller.emitter.emit('error', { message: 'المهمة غير موجودة.' });
    controller.running = false;
    return;
  }

  const persistAndEmit = async (
    type: 'log' | 'status' | 'screenshot' | 'done',
    payload: unknown
  ) => {
    job.updatedAt = new Date().toISOString();
    await upsertAgentJob(sessionId, job);
    controller.emitter.emit(type, payload);
  };

  const emitLog: LogFn = async (platform, stage, level, message, detail) => {
    const entry: AgentLogEntry = {
      id: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      platform,
      stage,
      level,
      message,
      detail,
    };
    job.logs.push(entry);
    await persistAndEmit('log', entry);
  };

  try {
    job.status = 'running';
    await persistAndEmit('status', { status: job.status, results: job.results });

    const staged = getStagedVideoMeta(job.uploadId);
    if (!staged) {
      throw new Error('ملف الفيديو المرفوع غير موجود على الخادم المؤقت. يرجى إعادة رفع الفيديو والمحاولة مجدداً.');
    }

    await emitLog(
      'system',
      'analyze_video',
      'info',
      `جاري تحليل الفيديو (${staged.fileName}) وتجهيز خطة النشر...`
    );

    // Generate tailored AI descriptions via Gemini if key is available
    const ai = getAgentGeminiClient();
    if (ai) {
      await emitLog('gemini', 'generate_copy', 'info', 'جاري توليد الوصف والهاشتاقات المخصصة بواسطة Gemini...');
      try {
        const copy = await generatePlatformCopyWithGemini({
          title: job.title,
          description: job.description,
          fileName: staged.fileName,
          platforms: job.platforms,
        });
        job.youtubeDescription = copy.youtubeDescription || job.description;
        job.tiktokCaption = copy.tiktokCaption || job.description;
        job.hashtags = copy.hashtags;
        if (!job.title.trim()) {
          job.title = copy.youtubeTitle;
        }
        await emitLog(
          'gemini',
          'copy_ready',
          'success',
          `تم تجهيز نصوص Gemini المخصصة (${copy.hashtags.slice(0, 4).join(' ')})`
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'تعذر الاتصال بـ Gemini.';
        await emitLog(
          'gemini',
          'copy_fallback',
          'warning',
          `تعذر التوليد عبر Gemini (${msg}) — سيتم المتابعة بالنص المكتوب يدوياً.`
        );
      }
    }

    const vault = await getAgentCookieVault(sessionId);
    const secret = await getSessionSigningSecret();

    // Run YouTube Puppeteer Automation if selected
    if (job.platforms.includes('youtube')) {
      job.results.youtube = {
        status: 'running',
        message: 'جاري بدء أتمتة YouTube Studio...',
        updatedAt: new Date().toISOString(),
      };
      await persistAndEmit('status', { status: job.status, results: job.results });

      try {
        const ytCookies = vault.youtube
          ? decryptCookiesPayload(vault.youtube.encryptedCookies, secret)
          : [];
        const res = await runYouTubePuppeteerPublish({
          sessionId,
          cookies: ytCookies,
          videoPath: staged.filePath,
          title: job.title || staged.fileName,
          description: job.youtubeDescription || job.description || '',
          visibility: job.visibility,
          emitLog,
          onScreenshot: async (dataUrl) => {
            if (job.results.youtube) {
              job.results.youtube.screenshotDataUrl = dataUrl;
              await persistAndEmit('screenshot', { platform: 'youtube', dataUrl });
            }
          },
        });
        job.results.youtube = {
          status: 'published',
          message: 'تم رفع ونشر الفيديو على يوتيوب ستوديو.',
          publishedUrl: res.publishedUrl,
          studioUrl: res.studioUrl,
          screenshotDataUrl: res.screenshotDataUrl,
          updatedAt: new Date().toISOString(),
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'فشلت أتمتة يوتيوب.';
        await emitLog('youtube', 'error', 'error', msg);
        job.results.youtube = {
          ...(job.results.youtube || {}),
          status: 'failed',
          message: msg,
          error: msg,
          updatedAt: new Date().toISOString(),
        };
      }
      await persistAndEmit('status', { status: job.status, results: job.results });
    }

    // Run TikTok Puppeteer Automation if selected
    if (job.platforms.includes('tiktok')) {
      job.results.tiktok = {
        status: 'running',
        message: 'جاري بدء أتمتة TikTok Studio...',
        updatedAt: new Date().toISOString(),
      };
      await persistAndEmit('status', { status: job.status, results: job.results });

      try {
        const ttCookies = vault.tiktok
          ? decryptCookiesPayload(vault.tiktok.encryptedCookies, secret)
          : [];
        const tiktokCaption =
          job.tiktokCaption ||
          [job.title, job.description].filter(Boolean).join('\n\n') ||
          staged.fileName;

        const res = await runTikTokPuppeteerPublish({
          sessionId,
          cookies: ttCookies,
          videoPath: staged.filePath,
          caption: tiktokCaption,
          emitLog,
          onScreenshot: async (dataUrl) => {
            if (job.results.tiktok) {
              job.results.tiktok.screenshotDataUrl = dataUrl;
              await persistAndEmit('screenshot', { platform: 'tiktok', dataUrl });
            }
          },
        });
        job.results.tiktok = {
          status: 'published',
          message: 'تم رفع ونشر الفيديو على TikTok Studio.',
          studioUrl: res.studioUrl,
          screenshotDataUrl: res.screenshotDataUrl,
          updatedAt: new Date().toISOString(),
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'فشلت أتمتة تيك توك.';
        await emitLog('tiktok', 'error', 'error', msg);
        job.results.tiktok = {
          ...(job.results.tiktok || {}),
          status: 'failed',
          message: msg,
          error: msg,
          updatedAt: new Date().toISOString(),
        };
      }
      await persistAndEmit('status', { status: job.status, results: job.results });
    }

    const platformStates = Object.values(job.results).filter(Boolean);
    const allPublished =
      platformStates.length > 0 && platformStates.every((s) => s?.status === 'published');
    const anyPublished = platformStates.some((s) => s?.status === 'published');

    job.status = allPublished ? 'completed' : anyPublished ? 'partial' : 'failed';
    await persistAndEmit('done', {
      jobId: job.id,
      status: job.status,
      results: job.results,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'توقفت عملية الأتمتة بسبب خطأ غير متوقع.';
    await emitLog('system', 'fatal', 'error', msg);
    job.status = 'failed';
    await persistAndEmit('done', {
      jobId: job.id,
      status: job.status,
      results: job.results,
      error: msg,
    });
  } finally {
    cleanupStagedVideo(job.uploadId);
    controller.running = false;
    setTimeout(() => {
      activeJobStreams.delete(jobId);
    }, 60_000);
  }
}

// ---------- One-Time Interactive Browser Login & Verification Manager ----------
const INTERACTIVE_VIEWPORT = { width: 1024, height: 700 };
const INTERACTIVE_IDLE_MS = 5 * 60_000;

interface InteractiveSession {
  id: string;
  sessionId: string;
  platform: AgentPlatform;
  browser: Browser;
  mainPage: Page;
  activePage: Page;
  lastActivityAt: number;
  cleanupTimer: ReturnType<typeof setTimeout>;
}

const interactiveSessions = new Map<string, InteractiveSession>();

async function closeInteractiveSessionObj(sess: InteractiveSession): Promise<void> {
  clearTimeout(sess.cleanupTimer);
  interactiveSessions.delete(sess.id);
  await sess.browser.close().catch(() => {});
}

async function closeInteractiveForProfile(sessionId: string, platform: AgentPlatform): Promise<void> {
  for (const sess of interactiveSessions.values()) {
    if (sess.sessionId === sessionId && sess.platform === platform) {
      await closeInteractiveSessionObj(sess);
    }
  }
}

function touchInteractiveTimer(sess: InteractiveSession): void {
  sess.lastActivityAt = Date.now();
  clearTimeout(sess.cleanupTimer);
  sess.cleanupTimer = setTimeout(() => {
    void closeInteractiveSessionObj(sess);
  }, INTERACTIVE_IDLE_MS);
}

function getLiveInteractivePage(sess: InteractiveSession): Page {
  if (!sess.activePage.isClosed()) return sess.activePage;
  sess.activePage = sess.mainPage;
  return sess.mainPage;
}

function isAllowedInteractiveUrl(raw: string, platform: AgentPlatform): boolean {
  try {
    const u = new URL(raw);
    if (u.protocol !== 'https:') return false;
    const h = u.hostname.toLowerCase();
    if (platform === 'youtube') {
      return /(^|\.)(youtube\.com|accounts\.google\.com|myaccount\.google\.com|google\.com)$/i.test(h);
    }
    return /(^|\.)tiktok\.com$/i.test(h);
  } catch {
    return false;
  }
}

export async function startInteractiveLoginSession(
  sessionId: string,
  platform: AgentPlatform,
  targetMode: 'studio' | 'login' = 'login'
): Promise<{
  interactiveId: string;
  url: string;
  width: number;
  height: number;
  screenshotDataUrl?: string;
}> {
  await closeInteractiveForProfile(sessionId, platform);

  const profileDir = resolveSessionProfileDir(sessionId, platform);
  const vault = await getAgentCookieVault(sessionId);
  const secret = await getSessionSigningSecret();
  const entry = vault[platform];
  const cookies = entry ? decryptCookiesPayload(entry.encryptedCookies, secret) : [];

  const browser = await launchStealthBrowser(profileDir, INTERACTIVE_VIEWPORT);
  const mainPage = await prepareStealthPage(browser, cookies, true);

  const startUrl =
    platform === 'youtube'
      ? targetMode === 'studio'
        ? 'https://studio.youtube.com'
        : 'https://accounts.google.com/ServiceLogin?continue=https%3A%2F%2Fstudio.youtube.com'
      : targetMode === 'studio'
      ? 'https://www.tiktok.com/tiktokstudio/upload'
      : 'https://www.tiktok.com/login/phone-or-email/email';

  await mainPage.goto(startUrl, { waitUntil: 'domcontentloaded' }).catch(() => {});
  await humanPause(1200, 1800);

  const interactiveId = crypto.randomUUID();
  const sess: InteractiveSession = {
    id: interactiveId,
    sessionId,
    platform,
    browser,
    mainPage,
    activePage: mainPage,
    lastActivityAt: Date.now(),
    cleanupTimer: setTimeout(() => {
      void closeInteractiveSessionObj(sess);
    }, INTERACTIVE_IDLE_MS),
  };

  browser.on('targetcreated', async (target) => {
    try {
      const popup = await target.page();
      if (popup) {
        await popup.setViewport(INTERACTIVE_VIEWPORT).catch(() => {});
        await popup.setUserAgent(REALISTIC_UA).catch(() => {});
        sess.activePage = popup;
        popup.once('close', () => {
          if (sess.activePage === popup) {
            sess.activePage = sess.mainPage;
          }
        });
      }
    } catch {
      // ignore
    }
  });

  interactiveSessions.set(interactiveId, sess);
  const active = getLiveInteractivePage(sess);
  const screenshotDataUrl = await safeScreenshotDataUrl(active, 62);

  return {
    interactiveId,
    url: active.url(),
    width: INTERACTIVE_VIEWPORT.width,
    height: INTERACTIVE_VIEWPORT.height,
    screenshotDataUrl,
  };
}

export async function getInteractiveScreen(
  sessionId: string,
  interactiveId: string
): Promise<{
  url: string;
  width: number;
  height: number;
  screenshotDataUrl?: string;
}> {
  const sess = interactiveSessions.get(interactiveId);
  if (!sess || sess.sessionId !== sessionId) {
    throw new Error('انتهت جلسة المتصفح التفاعلي. اضغط لفتح جلسة جديدة.');
  }
  touchInteractiveTimer(sess);
  const page = getLiveInteractivePage(sess);
  const screenshotDataUrl = await safeScreenshotDataUrl(page, 62);
  return {
    url: page.url(),
    width: INTERACTIVE_VIEWPORT.width,
    height: INTERACTIVE_VIEWPORT.height,
    screenshotDataUrl,
  };
}

export async function dispatchInteractiveAction(
  sessionId: string,
  interactiveId: string,
  action:
    | { type: 'click'; xRatio: number; yRatio: number; button?: 'left' | 'right' | 'middle' }
    | { type: 'drag'; fromXRatio: number; fromYRatio: number; toXRatio: number; toYRatio: number }
    | { type: 'type'; text: string; submit?: boolean }
    | { type: 'key'; key: 'Enter' | 'Backspace' | 'Tab' | 'Escape' | 'Shift+Tab' | 'Control+A' | 'ArrowUp' | 'ArrowDown' | 'ArrowLeft' | 'ArrowRight' | 'Home' | 'End' | 'PageUp' | 'PageDown' | 'Delete' | 'Space' }
    | { type: 'scroll'; deltaX?: number; deltaY: number }
    | { type: 'history'; direction: 'back' | 'forward' }
    | { type: 'reload' }
    | { type: 'goto'; url: string }
): Promise<{
  url: string;
  width: number;
  height: number;
  screenshotDataUrl?: string;
}> {
  const sess = interactiveSessions.get(interactiveId);
  if (!sess || sess.sessionId !== sessionId) {
    throw new Error('انتهت جلسة المتصفح التفاعلي. اضغط لفتح جلسة جديدة.');
  }
  touchInteractiveTimer(sess);
  const page = getLiveInteractivePage(sess);

  if (action.type === 'click') {
    const x = Math.max(1, Math.min(INTERACTIVE_VIEWPORT.width - 1, Math.round(action.xRatio * INTERACTIVE_VIEWPORT.width)));
    const y = Math.max(1, Math.min(INTERACTIVE_VIEWPORT.height - 1, Math.round(action.yRatio * INTERACTIVE_VIEWPORT.height)));
    await page.mouse.click(x, y, { button: action.button || 'left' });
    await sleep(650);
  } else if (action.type === 'drag') {
    const point = (ratio: number, max: number) => Math.max(1, Math.min(max - 1, Math.round(ratio * max)));
    const fromX = point(action.fromXRatio, INTERACTIVE_VIEWPORT.width);
    const fromY = point(action.fromYRatio, INTERACTIVE_VIEWPORT.height);
    const toX = point(action.toXRatio, INTERACTIVE_VIEWPORT.width);
    const toY = point(action.toYRatio, INTERACTIVE_VIEWPORT.height);
    await page.mouse.move(fromX, fromY);
    await page.mouse.down();
    await page.mouse.move(toX, toY, { steps: 12 });
    await page.mouse.up();
    await sleep(650);
  } else if (action.type === 'type') {
    const txt = String(action.text || '').slice(0, 300);
    if (txt) {
      await page.keyboard.type(txt, { delay: 25 });
    }
    if (action.submit) {
      await page.keyboard.press('Enter');
      await sleep(900);
    } else {
      await sleep(350);
    }
  } else if (action.type === 'key') {
    await page.keyboard.press(action.key);
    await sleep(450);
  } else if (action.type === 'scroll') {
    const dx = Math.max(-900, Math.min(900, Number(action.deltaX || 0)));
    const dy = Math.max(-900, Math.min(900, Number(action.deltaY || 0)));
    await page.mouse.wheel({ deltaX: dx, deltaY: dy });
    await sleep(400);
  } else if (action.type === 'history') {
    if (action.direction === 'back') await page.goBack({ waitUntil: 'domcontentloaded', timeout: 12000 }).catch(() => null);
    else await page.goForward({ waitUntil: 'domcontentloaded', timeout: 12000 }).catch(() => null);
    await sleep(500);
  } else if (action.type === 'reload') {
    await page.reload({ waitUntil: 'domcontentloaded', timeout: 15000 }).catch(() => {});
    await sleep(600);
  } else if (action.type === 'goto') {
    if (!isAllowedInteractiveUrl(action.url, sess.platform)) {
      throw new Error('الرابط غير مسموح به لهذه المنصة.');
    }
    await page.goto(action.url, { waitUntil: 'domcontentloaded' }).catch(() => {});
    await sleep(1200);
  }

  const activeAfter = getLiveInteractivePage(sess);
  const screenshotDataUrl = await safeScreenshotDataUrl(activeAfter, 62);
  return {
    url: activeAfter.url(),
    width: INTERACTIVE_VIEWPORT.width,
    height: INTERACTIVE_VIEWPORT.height,
    screenshotDataUrl,
  };
}

export async function completeInteractiveLoginSession(
  sessionId: string,
  interactiveId: string
): Promise<{ ok: boolean; cookieCount: number; message: string }> {
  const sess = interactiveSessions.get(interactiveId);
  if (!sess || sess.sessionId !== sessionId) {
    throw new Error('انتهت جلسة المتصفح التفاعلي.');
  }

  const platform = sess.platform;
  const page = getLiveInteractivePage(sess);

  try {
    // Navigate to target studio once to ensure studio cookies are minted into the profile
    if (platform === 'youtube' && !page.url().includes('studio.youtube.com')) {
      await sess.mainPage.goto('https://studio.youtube.com', { waitUntil: 'domcontentloaded' }).catch(() => {});
      await waitForYouTubeStudioSettle(sess.mainPage);
    } else if (platform === 'tiktok' && !page.url().includes('tiktokstudio')) {
      await sess.mainPage.goto('https://www.tiktok.com/tiktokstudio/upload', { waitUntil: 'domcontentloaded' }).catch(() => {});
      await waitForTikTokStudioSettle(sess.mainPage);
    }

    const activeFinal = getLiveInteractivePage(sess);
    const saved = await extractAndSavePlatformCookies(activeFinal, sessionId, platform, true);
    const isStudioReady =
      platform === 'youtube'
        ? !(await isYouTubeAuthRequired(sess.mainPage))
        : !sess.mainPage.url().includes('/login');

    const msg = isStudioReady
      ? `تم حفظ الجلسة الموثقة (${saved.cookieCount} كوكيز) — حساب ${platform === 'youtube' ? 'يوتيوب' : 'تيك توك'} جاهز الآن للنشر التلقائي!`
      : `تم حفظ ${saved.cookieCount} كوكيز، لكن يبدو أن تسجيل الدخول لم يكتمل بعد (${sess.mainPage.url()}).`;

    await updateAgentCookieVerification(sessionId, platform, isStudioReady, msg);

    return {
      ok: isStudioReady,
      cookieCount: saved.cookieCount,
      message: msg,
    };
  } finally {
    await closeInteractiveSessionObj(sess);
  }
}

export async function closeInteractiveLoginSession(
  sessionId: string,
  interactiveId: string
): Promise<void> {
  const sess = interactiveSessions.get(interactiveId);
  if (sess && sess.sessionId === sessionId) {
    await closeInteractiveSessionObj(sess);
  }
}
