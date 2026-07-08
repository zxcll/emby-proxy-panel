#!/usr/bin/env node
'use strict';

/**
 * Emby Root Reverse Proxy Panel for Linux
 *
 * Main mode:
 * - Mark one node as "root entry" and visit http://server:3000/ directly.
 * - Absolute redirected media URLs are wrapped as /<encodeURIComponent(url)>.
 * - A request whose decoded path starts with /http:// or /https:// is proxied to
 *   that absolute URL, matching the Cloudflare Worker logic the user provided.
 * - Optional whitelist-only filesystem cache for Emby images and static assets; video/audio is never cached.
 */

const http = require('http');
const https = require('https');
const fs = require('fs/promises');
const fssync = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Readable } = require('stream');

const CONFIG = {
  port: intEnv('PORT', 3000),
  host: process.env.HOST || '0.0.0.0',
  adminUser: process.env.ADMIN_USER || 'admin',
  adminPass: process.env.ADMIN_PASS || 'change-me-now',
  adminPath: normalizeAdminPath(process.env.ADMIN_PATH || '/_admin'),
  dataFile: process.env.DATA_FILE || path.join(__dirname, 'data', 'servers.json'),
  sessionSecret: process.env.SESSION_SECRET || process.env.ADMIN_PASS || 'please-set-session-secret',
  cookieName: process.env.COOKIE_NAME || 'rp_admin_token',
  cookieSecure: boolEnv('COOKIE_SECURE', false),
  trustProxy: boolEnv('TRUST_PROXY', true),
  allowExternalAbsolute: boolEnv('ALLOW_EXTERNAL_ABSOLUTE', true),
  rewriteText: boolEnv('REWRITE_TEXT', true),
  requestTimeoutMs: intEnv('REQUEST_TIMEOUT_MS', 60000),
  pingTimeoutMs: intEnv('PING_TIMEOUT_MS', 4500),
  maxAdminBodyBytes: intEnv('MAX_ADMIN_BODY_BYTES', 1024 * 1024),
  maxProxyRequestBodyBytes: intEnv('MAX_PROXY_REQUEST_BODY_BYTES', 64 * 1024 * 1024),
  cacheDir: process.env.CACHE_DIR || path.join(__dirname, 'data', 'cache'),
  defaultCacheTtlSec: intEnv('CACHE_TTL_SECONDS', 7 * 24 * 3600),
  maxCacheObjectBytes: intEnv('MAX_CACHE_OBJECT_BYTES', 25 * 1024 * 1024),
  defaultCacheMaxBytes: nonNegativeIntEnv('CACHE_MAX_BYTES', 1024 * 1024 * 1024),
  defaultCacheRules: process.env.CACHE_RULES || '*/file/*\n*/emby/Items/*/Images/*',
};

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-length',
]);

const IMAGE_EXTENSIONS = new Set([
  '.jpg', '.jpeg', '.png', '.webp', '.gif', '.ico', '.bmp', '.avif', '.svg'
]);

const STATIC_EXTENSIONS = new Set([
  '.css', '.js', '.mjs', '.map', '.json', '.xml', '.txt', '.woff', '.woff2',
  '.ttf', '.otf', '.eot', '.wasm'
]);

const MEDIA_EXTENSIONS = new Set([
  '.m3u8', '.mpd', '.mp4', '.m4v', '.m4s', '.ts', '.m2ts', '.mkv', '.webm',
  '.mov', '.avi', '.wmv', '.flv', '.mpg', '.mpeg', '.3gp', '.mp3', '.m4a',
  '.aac', '.flac', '.ogg', '.opus', '.wav'
]);

const ADMIN_SEGMENT = CONFIG.adminPath.replace(/^\//, '').split('/')[0];
const RESERVED_ALIASES = new Set([ADMIN_SEGMENT, '__rp_abs__', 'http:', 'https:']);

function intEnv(name, fallback) {
  const raw = process.env[name];
  if (!raw) return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

function nonNegativeIntEnv(name, fallback) {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
}

function boolEnv(name, fallback) {
  const raw = process.env[name];
  if (raw === undefined) return fallback;
  return ['1', 'true', 'yes', 'on'].includes(String(raw).toLowerCase());
}

function normalizeAdminPath(value) {
  let p = String(value || '/_admin').trim();
  if (!p.startsWith('/')) p = '/' + p;
  p = p.replace(/\/+$/, '');
  return p || '/_admin';
}

function safeDecode(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

function baseOrigin(req) {
  const host = req.headers.host || `127.0.0.1:${CONFIG.port}`;
  const forwardedProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
  const proto = CONFIG.trustProxy && forwardedProto ? forwardedProto : 'http';
  return `${proto}://${host}`;
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  for (const pair of header.split(';')) {
    const idx = pair.indexOf('=');
    if (idx < 0) continue;
    const k = pair.slice(0, idx).trim();
    const v = pair.slice(idx + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

function base64url(input) {
  return Buffer.from(input).toString('base64url');
}

function sign(value) {
  return crypto.createHmac('sha256', CONFIG.sessionSecret).update(value).digest('base64url');
}

function makeToken(username) {
  const now = Math.floor(Date.now() / 1000);
  const payload = base64url(JSON.stringify({ u: username, iat: now, exp: now + 7 * 24 * 3600 }));
  return `${payload}.${sign(payload)}`;
}

function timingSafeEqualText(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (aa.length !== bb.length) return false;
  return crypto.timingSafeEqual(aa, bb);
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return false;
  const [payload, mac] = token.split('.');
  if (!payload || !mac || !timingSafeEqualText(sign(payload), mac)) return false;
  try {
    const obj = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (obj.u !== CONFIG.adminUser) return false;
    if (!obj.exp || obj.exp < Math.floor(Date.now() / 1000)) return false;
    return true;
  } catch {
    return false;
  }
}

function isLoggedIn(req) {
  return verifyToken(parseCookies(req)[CONFIG.cookieName]);
}

function setSessionCookie(res) {
  const token = makeToken(CONFIG.adminUser);
  const attrs = [
    `${CONFIG.cookieName}=${token}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${7 * 24 * 3600}`,
  ];
  if (CONFIG.cookieSecure) attrs.push('Secure');
  res.setHeader('Set-Cookie', attrs.join('; '));
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', `${CONFIG.cookieName}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`);
}

async function readBody(req, maxBytes) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > maxBytes) {
      const err = new Error('Request body too large');
      err.statusCode = 413;
      throw err;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function readJson(req) {
  const buf = await readBody(req, CONFIG.maxAdminBodyBytes);
  if (!buf.length) return {};
  return JSON.parse(buf.toString('utf8'));
}

function send(res, status, body, headers = {}) {
  const data = Buffer.isBuffer(body) ? body : Buffer.from(String(body));
  const out = {
    'Content-Type': headers['Content-Type'] || headers['content-type'] || 'text/plain; charset=utf-8',
    'Content-Length': data.length,
    ...headers,
  };
  res.writeHead(status, out);
  res.end(data);
}

function sendJson(res, status, value, headers = {}) {
  send(res, status, JSON.stringify(value), { 'Content-Type': 'application/json; charset=utf-8', ...headers });
}

function redirect(res, location, status = 302) {
  res.writeHead(status, { Location: location });
  res.end();
}

async function ensureDataFile() {
  await fs.mkdir(path.dirname(CONFIG.dataFile), { recursive: true });
  try {
    await fs.access(CONFIG.dataFile);
  } catch {
    await fs.writeFile(CONFIG.dataFile, '{}\n', 'utf8');
  }
}

async function loadServers() {
  await ensureDataFile();
  const raw = await fs.readFile(CONFIG.dataFile, 'utf8');
  if (!raw.trim()) return {};
  const parsed = JSON.parse(raw);
  return normalizeServers(parsed, false);
}

async function saveServers(servers) {
  await fs.mkdir(path.dirname(CONFIG.dataFile), { recursive: true });
  const clean = normalizeServers(servers, true);
  const tmp = `${CONFIG.dataFile}.${process.pid}.${Date.now()}.tmp`;
  await fs.writeFile(tmp, JSON.stringify(clean, null, 2) + '\n', 'utf8');
  await fs.rename(tmp, CONFIG.dataFile);
  return clean;
}

function normalizeServers(input, strict = false) {
  const output = {};
  if (!input || typeof input !== 'object' || Array.isArray(input)) return output;

  let rootAlias = '';
  for (const [rawAlias, rawValue] of Object.entries(input)) {
    const alias = sanitizeAlias(rawAlias);
    if (!alias) {
      if (strict) throw httpError(400, `Invalid alias: ${rawAlias}`);
      continue;
    }
    if (RESERVED_ALIASES.has(alias)) {
      if (strict) throw httpError(400, `Alias conflicts with reserved path: ${alias}`);
      continue;
    }

    const obj = typeof rawValue === 'string' ? { url: rawValue } : rawValue;
    if (!obj || typeof obj !== 'object') continue;

    const url = normalizeTargetUrl(obj.url);
    if (!url) {
      if (strict) throw httpError(400, `Invalid target URL for alias: ${alias}`);
      continue;
    }

    const root = !!(obj.root || obj.isRoot || obj.defaultRoot);
    if (root) {
      if (rootAlias && strict) throw httpError(400, `Only one root entry is allowed: ${rootAlias} and ${alias}`);
      if (!rootAlias) rootAlias = alias;
    }

    const name = String(obj.name || '').trim().slice(0, 100);
    const domains = normalizeDomains(obj.domains || obj.domain || '');
    const allowExternal = typeof obj.allowExternal === 'boolean' ? obj.allowExternal : CONFIG.allowExternalAbsolute;
    const cacheAssets = !!(obj.cacheAssets || obj.cacheImages || obj.cacheStatic);
    const cacheImages = typeof obj.cacheImages === 'boolean' ? obj.cacheImages : cacheAssets;
    const cacheStatic = typeof obj.cacheStatic === 'boolean' ? obj.cacheStatic : cacheAssets;
    const ttlRaw = Number(obj.cacheTtlSec || obj.cacheTtl || CONFIG.defaultCacheTtlSec);
    const cacheTtlSec = Number.isFinite(ttlRaw) && ttlRaw > 0 ? Math.floor(ttlRaw) : CONFIG.defaultCacheTtlSec;
    const cacheRules = normalizeCacheRules(obj.cacheRules ?? obj.cacheIncludeRules ?? CONFIG.defaultCacheRules);
    const cacheMaxBytes = Object.prototype.hasOwnProperty.call(obj, 'cacheMaxSizeMb') || Object.prototype.hasOwnProperty.call(obj, 'cacheMaxMb')
      ? parseCacheMaxBytes(`${obj.cacheMaxSizeMb ?? obj.cacheMaxMb}mb`)
      : parseCacheMaxBytes(obj.cacheMaxBytes ?? obj.cacheSizeMb ?? obj.cacheSizeBytes ?? obj.cacheMaxSize ?? CONFIG.defaultCacheMaxBytes);

    output[alias] = {
      url,
      name,
      domains,
      root: root && (!rootAlias || rootAlias === alias),
      allowExternal,
      cacheImages,
      cacheStatic,
      cacheTtlSec,
      cacheRules,
      cacheMaxBytes,
    };
  }

  return output;
}

function sanitizeAlias(value) {
  const alias = String(value || '').trim().replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64);
  return alias || '';
}

function normalizeTargetUrl(value) {
  try {
    const u = new URL(String(value || '').trim());
    if (!['http:', 'https:'].includes(u.protocol)) return '';
    u.hash = '';
    return u.toString().replace(/\/+$/, '');
  } catch {
    return '';
  }
}

function normalizeDomains(value) {
  const arr = Array.isArray(value) ? value : String(value || '').split(/[,\n\s]+/);
  const seen = new Set();
  const out = [];
  for (let item of arr) {
    item = String(item || '').trim().toLowerCase();
    if (!item) continue;
    item = item.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    if (!item) continue;
    if (!/^[a-z0-9.-]+(?::[0-9]{1,5})?$/.test(item)) continue;
    if (!seen.has(item)) {
      seen.add(item);
      out.push(item);
    }
  }
  return out.slice(0, 20);
}

function normalizeCacheRules(value) {
  const lines = Array.isArray(value) ? value : String(value || '').split(/\r?\n|\\n|,/);
  const seen = new Set();
  const out = [];
  for (let line of lines) {
    line = String(line || '').trim();
    if (!line || line.startsWith('#')) continue;
    line = line.replace(/^https?:\/\//i, '');
    const slash = line.indexOf('/');
    let host = slash >= 0 ? line.slice(0, slash).trim().toLowerCase() : line.toLowerCase();
    let pathname = slash >= 0 ? line.slice(slash).trim() : '/*';
    if (!host) host = '*';
    if (host.startsWith('.')) host = '*' + host;
    if (!pathname.startsWith('/')) pathname = '/' + pathname;
    const normalized = `${host}${pathname}`;
    if (!seen.has(normalized)) {
      seen.add(normalized);
      out.push(normalized);
    }
  }
  return out.join('\n');
}

function parseCacheMaxBytes(value) {
  if (typeof value === 'string') {
    const raw = value.trim().toLowerCase();
    if (!raw) return CONFIG.defaultCacheMaxBytes;
    const m = raw.match(/^([0-9]+(?:\.[0-9]+)?)\s*(b|kb|k|mb|m|gb|g)?$/);
    if (m) {
      const n = Number(m[1]);
      const unit = m[2] || 'b';
      const mult = unit === 'gb' || unit === 'g' ? 1024 ** 3 : unit === 'mb' || unit === 'm' ? 1024 ** 2 : unit === 'kb' || unit === 'k' ? 1024 : 1;
      return Number.isFinite(n) && n >= 0 ? Math.floor(n * mult) : CONFIG.defaultCacheMaxBytes;
    }
  }
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : CONFIG.defaultCacheMaxBytes;
}

function wildcardToRegExp(pattern) {
  const escaped = String(pattern || '*').replace(/[|\\{}()[\]^$+?.]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp(`^${escaped}$`, 'i');
}

function hostMatchesCacheRule(pattern, hostname) {
  pattern = String(pattern || '*').toLowerCase();
  hostname = String(hostname || '').toLowerCase();
  if (pattern === '*' || pattern === '*.*') return true;
  if (pattern.startsWith('*.')) {
    const suffix = pattern.slice(1);
    const bare = pattern.slice(2);
    return hostname === bare || hostname.endsWith(suffix);
  }
  return wildcardToRegExp(pattern).test(hostname);
}

function pathMatchesCacheRule(pattern, pathname) {
  return wildcardToRegExp(pattern || '/*').test(safeDecode(pathname || '/'));
}

function cacheRuleMatches(rulesText, targetUrl) {
  const rules = normalizeCacheRules(rulesText || CONFIG.defaultCacheRules).split('\n').filter(Boolean);
  if (!rules.length) return false;
  for (const rule of rules) {
    // Supported forms:
    //   */file/*                         any target host, matching path
    //   /file/*                          same as */file/*
    //   *.example.com/emby/Items/*       target-host + path restriction
    const slash = rule.indexOf('/');
    let hostPattern;
    let pathPattern;
    if (rule.startsWith('/')) {
      hostPattern = '*';
      pathPattern = rule;
    } else {
      hostPattern = slash >= 0 ? rule.slice(0, slash) : '*';
      pathPattern = slash >= 0 ? rule.slice(slash) : rule;
    }
    if (hostMatchesCacheRule(hostPattern || '*', targetUrl.hostname) && pathMatchesCacheRule(pathPattern || '/*', targetUrl.pathname)) return true;
  }
  return false;
}

function isVideoOrAudioLike(targetUrl, contentType = '') {
  const ext = path.posix.extname(safeDecode(targetUrl.pathname || '')).toLowerCase();
  const c = String(contentType || '').toLowerCase();
  if (MEDIA_EXTENSIONS.has(ext)) return true;
  if (c.startsWith('video/') || c.startsWith('audio/')) return true;
  if (c.includes('mpegurl') || c.includes('dash+xml') || c.includes('mp2t')) return true;
  const p = safeDecode(targetUrl.pathname || '').toLowerCase();
  if (/\/(videos|audio|stream|hls|dash)\//.test(p)) return true;
  return false;
}

function httpError(statusCode, message) {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
}

function getHost(req) {
  return String(req.headers.host || '').toLowerCase();
}

function hostMatches(configured, reqHost) {
  if (!configured || !reqHost) return false;
  const cleanReq = reqHost.toLowerCase();
  const cleanReqNoPort = cleanReq.replace(/:\d+$/, '');
  return configured.some((d) => d === cleanReq || d === cleanReqNoPort);
}

async function resolveProxyContext(req, parsedUrl) {
  const servers = await loadServers();
  const reqHost = getHost(req);

  for (const [alias, server] of Object.entries(servers)) {
    if (hostMatches(server.domains, reqHost)) {
      return {
        mode: 'host',
        alias,
        server,
        publicPrefix: baseOrigin(req),
        restRaw: parsedUrl.pathname || '/',
      };
    }
  }

  const parts = parsedUrl.pathname.split('/');
  const firstSegment = safeDecode(parts[1] || '');
  const alias = sanitizeAlias(firstSegment);
  if (alias && servers[alias]) {
    const restRaw = '/' + parts.slice(2).join('/');
    return {
      mode: 'path',
      alias,
      server: servers[alias],
      publicPrefix: `${baseOrigin(req)}/${alias}`,
      restRaw: restRaw === '/' ? '/' : restRaw,
    };
  }

  const rootEntry = Object.entries(servers).find(([, server]) => server.root);
  if (rootEntry) {
    const [rootAlias, rootServer] = rootEntry;
    return {
      mode: 'root',
      alias: rootAlias,
      server: rootServer,
      publicPrefix: baseOrigin(req),
      restRaw: parsedUrl.pathname || '/',
    };
  }

  return null;
}

function isAbsoluteProxyPath(rawPath) {
  const decoded = safeDecode(rawPath || '/');
  return decoded.startsWith('/http://') || decoded.startsWith('/https://');
}

function makeUpstreamUrl(ctx, parsedUrl) {
  const base = ctx.server.url.replace(/\/+$/, '');
  const rawPath = ctx.mode === 'path' ? ctx.restRaw : (parsedUrl.pathname || '/');
  const decodedPath = safeDecode(rawPath);
  let target;

  if (decodedPath.startsWith('/http://') || decodedPath.startsWith('/https://')) {
    target = decodedPath.slice(1) + parsedUrl.search;
  } else {
    target = base + rawPath + parsedUrl.search;
  }

  let targetUrl;
  try {
    targetUrl = new URL(target);
  } catch {
    throw httpError(400, 'Invalid upstream URL');
  }

  if (!['http:', 'https:'].includes(targetUrl.protocol)) {
    throw httpError(400, 'Unsupported upstream protocol');
  }

  const baseUrl = new URL(ctx.server.url);
  if (targetUrl.origin !== baseUrl.origin) {
    const sameHostname = targetUrl.hostname === baseUrl.hostname;
    if (!sameHostname && !ctx.server.allowExternal && !CONFIG.allowExternalAbsolute) {
      throw httpError(403, 'External absolute URL proxying is disabled for this node');
    }
  }

  return targetUrl;
}

function copyRequestHeaders(req, targetUrl) {
  const headers = {};
  for (const [rawKey, rawVal] of Object.entries(req.headers)) {
    const key = rawKey.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(key)) continue;
    if (key === 'host') continue;
    if (key.startsWith('cf-')) continue;
    if (key === 'x-forwarded-host') continue;
    if (key === 'x-forwarded-proto') continue;
    if (rawVal === undefined) continue;
    headers[rawKey] = Array.isArray(rawVal) ? rawVal.join(', ') : String(rawVal);
  }
  headers.Host = targetUrl.host;
  headers['Accept-Encoding'] = 'identity';
  headers['X-Forwarded-Host'] = req.headers.host || '';
  headers['X-Forwarded-Proto'] = baseOrigin(req).split(':')[0];
  return headers;
}

function setCorsHeaders(res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,PATCH,DELETE,HEAD,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', '*');
  res.setHeader('Access-Control-Max-Age', '86400');
}

function headersToNode(headers, ctx, rewriteBody = false) {
  const out = {};
  for (const [key, value] of headers.entries()) {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower)) continue;
    // Node.js fetch/undici may transparently decompress upstream gzip/br/deflate
    // responses while preserving the original Content-Encoding header. Forwarding
    // that stale header makes browsers decode an already-decoded body and causes
    // ERR_CONTENT_DECODING_FAILED. Always strip encoding/length and let Node send
    // a correct transfer encoding or our send() helper set a fresh length.
    if (lower === 'content-encoding' || lower === 'content-length') continue;
    if (lower === 'set-cookie') continue;
    if (lower === 'location') continue;
    out[key] = value;
  }

  const setCookie = getSetCookies(headers);
  if (setCookie.length) {
    out['Set-Cookie'] = setCookie.map((c) => rewriteSetCookie(c, ctx));
  }

  out['Access-Control-Allow-Origin'] = '*';
  out['Cache-Control'] = 'no-store';
  return out;
}

function getSetCookies(headers) {
  if (typeof headers.getSetCookie === 'function') return headers.getSetCookie();
  const single = headers.get('set-cookie');
  return single ? [single] : [];
}

function rewriteSetCookie(cookie, ctx) {
  const parts = String(cookie).split(';').map((p) => p.trim()).filter(Boolean);
  if (!parts.length) return cookie;
  const first = parts.shift();
  const attrs = [];
  let hasPath = false;

  for (const attr of parts) {
    const lower = attr.toLowerCase();
    if (lower.startsWith('domain=')) continue;
    if (lower.startsWith('path=')) {
      hasPath = true;
      attrs.push(ctx.mode === 'path' ? `Path=/${ctx.alias}` : attr);
      continue;
    }
    attrs.push(attr);
  }

  if (!hasPath && ctx.mode === 'path') attrs.push(`Path=/${ctx.alias}`);
  return [first, ...attrs].join('; ');
}

function isRedirect(status) {
  return [301, 302, 303, 307, 308].includes(status);
}

function proxyAbsoluteUrl(abs, ctx) {
  const encoded = encodeURIComponent(abs);
  if (ctx.mode === 'path') return `${ctx.publicPrefix}/${encoded}`;
  return `${ctx.publicPrefix}/${encoded}`;
}

function rewriteLocation(location, ctx, targetUrl) {
  if (!location) return location;
  try {
    const abs = new URL(location, targetUrl);
    if (!['http:', 'https:'].includes(abs.protocol)) return location;

    const baseUrl = new URL(ctx.server.url);
    if (abs.origin === baseUrl.origin) {
      let localPath = abs.pathname || '/';
      const basePath = baseUrl.pathname.replace(/\/+$/, '');
      if (basePath && basePath !== '/') {
        if (localPath === basePath) localPath = '/';
        else if (localPath.startsWith(basePath + '/')) localPath = localPath.slice(basePath.length) || '/';
      }
      const local = localPath + abs.search;
      if (ctx.mode === 'path') return `${ctx.publicPrefix}${local}`;
      return local || '/';
    }

    return proxyAbsoluteUrl(abs.toString(), ctx);
  } catch {
    return location;
  }
}

function shouldRewritePlaybackInfo(status, contentType, parsedUrl) {
  return status === 200 &&
    contentType.includes('application/json') &&
    parsedUrl.pathname.toLowerCase().includes('playbackinfo');
}

function rewritePlaybackInfoJson(text, ctx) {
  let obj;
  try {
    obj = JSON.parse(text);
  } catch {
    return null;
  }

  let changed = false;

  const rewriteValue = (value) => {
    if (typeof value !== 'string') return value;
    if (/^https?:\/\//i.test(value)) {
      changed = true;
      return proxyAbsoluteUrl(value, ctx);
    }
    return value;
  };

  const walk = (value) => {
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i += 1) value[i] = walk(value[i]);
      return value;
    }
    if (value && typeof value === 'object') {
      for (const key of Object.keys(value)) value[key] = walk(value[key]);
      return value;
    }
    return rewriteValue(value);
  };

  walk(obj);
  return changed ? JSON.stringify(obj) : null;
}

function isM3u8(parsedUrl, contentType) {
  const p = parsedUrl.pathname.toLowerCase();
  return p.endsWith('.m3u8') ||
    contentType.includes('application/vnd.apple.mpegurl') ||
    contentType.includes('application/x-mpegurl');
}

function rewriteM3u8(text, ctx, targetUrl) {
  const rewriteUri = (uri) => {
    if (!uri || uri.startsWith('data:')) return uri;
    try {
      const abs = new URL(uri, targetUrl).toString();
      if (!/^https?:\/\//i.test(abs)) return uri;
      return proxyAbsoluteUrl(abs, ctx);
    } catch {
      return uri;
    }
  };

  const lines = text.split(/(\r?\n)/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (!line || /^\r?\n$/.test(line)) continue;
    const trimmed = line.trim();

    if (trimmed.startsWith('#')) {
      lines[i] = line.replace(/URI="([^"]+)"/g, (m, uri) => `URI="${rewriteUri(uri)}"`);
      continue;
    }

    lines[i] = line.replace(trimmed, rewriteUri(trimmed));
  }
  return lines.join('');
}

function shouldRewriteText(contentType) {
  if (!CONFIG.rewriteText) return false;
  const c = contentType.toLowerCase();
  return c.includes('text/html') ||
    c.includes('text/css') ||
    c.includes('javascript') ||
    c.includes('application/json') ||
    c.includes('application/xml') ||
    c.includes('text/plain') ||
    c.includes('image/svg+xml');
}

function rewriteTextBody(text, ctx) {
  const targetUrl = new URL(ctx.server.url);
  const targetBase = ctx.server.url.replace(/\/+$/, '');
  const targetOrigin = targetUrl.origin;
  let out = text.split(targetBase).join(ctx.publicPrefix);
  if (targetBase !== targetOrigin) out = out.split(targetOrigin).join(ctx.publicPrefix);

  if (ctx.mode === 'path') {
    const prefix = `/${ctx.alias}`;
    out = out.replace(/(\b(?:href|src|action|poster)=['"])\/(?!\/|#)/gi, `$1${prefix}/`);
    out = out.replace(/(\b(?:content)=['"][^'"]*url=)\/(?!\/|#)/gi, `$1${prefix}/`);
    out = out.replace(/(url\(\s*['"]?)\/(?!\/|#)/gi, `$1${prefix}/`);
    out = out.replace(/(\b(?:fetch|open)\(\s*['"])\/(?!\/|#)/gi, `$1${prefix}/`);
  }

  return out;
}

function assetClassFor(ctx, targetUrl, contentType = '') {
  if (!ctx.server.cacheImages && !ctx.server.cacheStatic) return '';
  if (!cacheRuleMatches(ctx.server.cacheRules, targetUrl)) return '';
  if (isVideoOrAudioLike(targetUrl, contentType)) return '';

  const ext = path.posix.extname(safeDecode(targetUrl.pathname)).toLowerCase();
  const c = String(contentType || '').toLowerCase();
  const image = IMAGE_EXTENSIONS.has(ext) || c.startsWith('image/');
  const stat = STATIC_EXTENSIONS.has(ext) ||
    c.includes('text/css') ||
    c.includes('javascript') ||
    c.includes('font/') ||
    c.includes('application/font') ||
    c.includes('application/wasm');

  if (image && ctx.server.cacheImages) return 'image';
  if (stat && ctx.server.cacheStatic) return 'static';
  return '';
}

function cacheAllowedForRequest(ctx, req, targetUrl) {
  if (!ctx.server.cacheImages && !ctx.server.cacheStatic) return false;
  if (!['GET', 'HEAD'].includes(req.method)) return false;
  if (req.headers.range) return false;
  if (!cacheRuleMatches(ctx.server.cacheRules, targetUrl)) return false;
  if (isVideoOrAudioLike(targetUrl, '')) return false;
  return true;
}

function cacheKeyFor(ctx, req, targetUrl) {
  const accept = String(req.headers.accept || '');
  const authorization = String(req.headers.authorization || '');
  const raw = [ctx.alias, targetUrl.toString(), accept, authorization ? crypto.createHash('sha256').update(authorization).digest('hex') : ''].join('\n');
  return crypto.createHash('sha256').update(raw).digest('hex');
}

function cachePaths(key) {
  const dir = path.join(CONFIG.cacheDir, key.slice(0, 2));
  return {
    dir,
    meta: path.join(dir, `${key}.json`),
    body: path.join(dir, `${key}.body`),
  };
}

async function readCache(req, ctx, targetUrl) {
  if (!cacheAllowedForRequest(ctx, req, targetUrl)) return null;
  const key = cacheKeyFor(ctx, req, targetUrl);
  const p = cachePaths(key);
  try {
    const metaRaw = await fs.readFile(p.meta, 'utf8');
    const meta = JSON.parse(metaRaw);
    if (!meta.expiresAt || Date.now() > meta.expiresAt) {
      await Promise.allSettled([fs.rm(p.meta, { force: true }), fs.rm(p.body, { force: true })]);
      return null;
    }
    if (meta.alias && meta.alias !== ctx.alias) return null;
    if (isVideoOrAudioLike(targetUrl, (meta.headers && (meta.headers['Content-Type'] || meta.headers['content-type'])) || '')) return null;
    if (!assetClassFor(ctx, targetUrl, (meta.headers && (meta.headers['Content-Type'] || meta.headers['content-type'])) || '')) return null;
    await fs.access(p.body);
    return { key, paths: p, meta };
  } catch {
    return null;
  }
}

function applyAssetCacheHeaders(headers, ctx) {
  const ttl = ctx.server.cacheTtlSec || CONFIG.defaultCacheTtlSec;
  headers['Cache-Control'] = `public, max-age=${ttl}`;
  headers['X-Proxy-Cache'] = headers['X-Proxy-Cache'] || 'MISS';
  headers['Vary'] = headers['Vary'] ? `${headers['Vary']}, Accept` : 'Accept';
  return headers;
}

async function writeCache(req, ctx, targetUrl, status, statusText, headers, body) {
  if (!cacheAllowedForRequest(ctx, req, targetUrl)) return false;
  if (req.method !== 'GET') return false;
  if (status !== 200) return false;
  if (!Buffer.isBuffer(body)) return false;
  if (body.length > CONFIG.maxCacheObjectBytes) return false;
  const cacheClass = assetClassFor(ctx, targetUrl, headers['Content-Type'] || headers['content-type'] || '');
  if (!cacheClass) return false;
  if (headers['Set-Cookie']) return false;
  const limit = Number(ctx.server.cacheMaxBytes || 0);
  if (limit > 0 && body.length > limit) return false;

  const key = cacheKeyFor(ctx, req, targetUrl);
  const p = cachePaths(key);
  const ttl = ctx.server.cacheTtlSec || CONFIG.defaultCacheTtlSec;
  const cleanHeaders = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    // Never persist stale compression metadata in disk cache. Cached bodies are
    // stored as the bytes we will serve back, not necessarily the original wire
    // encoding from upstream.
    if (lower === 'set-cookie' || lower === 'content-length' || lower === 'content-encoding') continue;
    cleanHeaders[k] = Array.isArray(v) ? v.join(', ') : String(v);
  }
  cleanHeaders['X-Proxy-Cache'] = 'HIT';

  const meta = {
    createdAt: Date.now(),
    expiresAt: Date.now() + ttl * 1000,
    status,
    statusText: statusText || 'OK',
    headers: cleanHeaders,
    url: targetUrl.toString(),
    size: body.length,
    alias: ctx.alias,
    cacheClass,
    lastAccessedAt: Date.now(),
  };

  try {
    await fs.mkdir(p.dir, { recursive: true });
    await fs.writeFile(p.body, body);
    await fs.writeFile(p.meta, JSON.stringify(meta, null, 2));
    await enforceCacheBudget(ctx);
    return true;
  } catch {
    return false;
  }
}

function serveCacheHit(res, cached, req) {
  const headers = { ...cached.meta.headers };
  headers['X-Proxy-Cache'] = 'HIT';
  headers['Age'] = String(Math.max(0, Math.floor((Date.now() - cached.meta.createdAt) / 1000)));
  const size = Number(cached.meta.size || 0);
  if (size > 0) headers['Content-Length'] = String(size);
  touchCacheMeta(cached).catch(() => {});
  res.writeHead(cached.meta.status || 200, cached.meta.statusText || 'OK', headers);
  if (req.method === 'HEAD') return res.end();
  fssync.createReadStream(cached.paths.body).pipe(res);
}

async function touchCacheMeta(cached) {
  cached.meta.lastAccessedAt = Date.now();
  await fs.writeFile(cached.paths.meta, JSON.stringify(cached.meta, null, 2));
}

async function listMetaFiles(dir) {
  const out = [];
  let entries;
  try {
    entries = await fs.readdir(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const ent of entries) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) out.push(...await listMetaFiles(full));
    else if (ent.isFile() && ent.name.endsWith('.json')) out.push(full);
  }
  return out;
}

async function collectCacheEntries(alias = '') {
  const metas = await listMetaFiles(CONFIG.cacheDir);
  const entries = [];
  for (const metaPath of metas) {
    try {
      const meta = JSON.parse(await fs.readFile(metaPath, 'utf8'));
      if (alias && meta.alias && meta.alias !== alias) continue;
      if (alias && !meta.alias) continue;
      const bodyPath = metaPath.replace(/\.json$/, '.body');
      const st = await fs.stat(bodyPath);
      entries.push({ metaPath, bodyPath, meta, size: Number(meta.size || st.size || 0) });
    } catch {
      // Ignore broken metadata files; they can be removed by a later clear-cache action.
    }
  }
  return entries;
}

async function enforceCacheBudget(ctx) {
  const limit = Number(ctx.server.cacheMaxBytes || 0);
  if (!Number.isFinite(limit) || limit <= 0) return;
  const entries = await collectCacheEntries(ctx.alias);
  let total = entries.reduce((sum, e) => sum + e.size, 0);
  if (total <= limit) return;
  entries.sort((a, b) => Number(a.meta.lastAccessedAt || a.meta.createdAt || 0) - Number(b.meta.lastAccessedAt || b.meta.createdAt || 0));
  for (const entry of entries) {
    if (total <= limit) break;
    await Promise.allSettled([fs.rm(entry.metaPath, { force: true }), fs.rm(entry.bodyPath, { force: true })]);
    total -= entry.size;
  }
}

async function cacheStats(alias = '') {
  const entries = await collectCacheEntries(alias);
  return {
    files: entries.length,
    bytes: entries.reduce((sum, e) => sum + e.size, 0),
  };
}

async function clearCache(alias = '') {
  if (!alias) {
    await fs.rm(CONFIG.cacheDir, { recursive: true, force: true });
    await fs.mkdir(CONFIG.cacheDir, { recursive: true });
    return;
  }
  const cleanAlias = sanitizeAlias(alias);
  const entries = await collectCacheEntries(cleanAlias);
  await Promise.allSettled(entries.flatMap((entry) => [
    fs.rm(entry.metaPath, { force: true }),
    fs.rm(entry.bodyPath, { force: true }),
  ]));
}

async function handleAdmin(req, res, parsedUrl) {
  const adminApiPath = `${CONFIG.adminPath}/api`;

  if (parsedUrl.pathname === `${adminApiPath}/login` && req.method === 'POST') {
    let body;
    try {
      body = await readJson(req);
    } catch {
      return sendJson(res, 400, { success: false, message: 'Invalid JSON' });
    }

    const ok = timingSafeEqualText(body.username || '', CONFIG.adminUser) &&
      timingSafeEqualText(body.password || '', CONFIG.adminPass);

    if (!ok) return sendJson(res, 401, { success: false, message: 'Invalid username or password' });

    setSessionCookie(res);
    return sendJson(res, 200, { success: true });
  }

  if (parsedUrl.pathname === `${adminApiPath}/logout` && req.method === 'POST') {
    clearSessionCookie(res);
    return sendJson(res, 200, { success: true });
  }

  if (parsedUrl.pathname.startsWith(adminApiPath) && !isLoggedIn(req)) {
    return sendJson(res, 401, { success: false, message: 'Unauthorized' });
  }

  if (parsedUrl.pathname === adminApiPath) {
    if (req.method === 'GET') {
      const servers = await loadServers();
      return sendJson(res, 200, servers);
    }

    if (req.method === 'POST') {
      try {
        const body = await readJson(req);
        const clean = await saveServers(body);
        return sendJson(res, 200, { success: true, servers: clean });
      } catch (err) {
        return sendJson(res, err.statusCode || 400, { success: false, message: err.message || 'Save failed' });
      }
    }
  }

  if (parsedUrl.pathname === `${adminApiPath}/cache` && req.method === 'GET') {
    const alias = sanitizeAlias(parsedUrl.searchParams.get('alias') || '');
    return sendJson(res, 200, await cacheStats(alias));
  }

  if (parsedUrl.pathname === `${adminApiPath}/cache` && req.method === 'DELETE') {
    await clearCache(parsedUrl.searchParams.get('alias') || '');
    return sendJson(res, 200, { success: true });
  }

  if (parsedUrl.pathname === `${adminApiPath}/ping` && req.method === 'GET') {
    const target = normalizeTargetUrl(parsedUrl.searchParams.get('target') || '');
    if (!target) return send(res, 400, 'Invalid target');
    const start = Date.now();
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), CONFIG.pingTimeoutMs);
    try {
      await fetch(target, {
        method: 'HEAD',
        signal: ac.signal,
        redirect: 'manual',
        headers: { 'User-Agent': 'EmbyRootProxyPanel/2.0' },
      });
      clearTimeout(timer);
      return send(res, 200, String(Date.now() - start));
    } catch {
      clearTimeout(timer);
      return send(res, 504, 'Timeout/Error');
    }
  }

  if (parsedUrl.pathname === CONFIG.adminPath || parsedUrl.pathname === `${CONFIG.adminPath}/`) {
    const html = (await getAdminHtml())
      .replaceAll('__ADMIN_PATH__', CONFIG.adminPath)
      .replace('__IS_LOGGED_IN__', isLoggedIn(req) ? 'true' : 'false')
      .replace('__ALLOW_EXTERNAL_DEFAULT__', CONFIG.allowExternalAbsolute ? 'true' : 'false')
      .replace('__CACHE_TTL_DEFAULT__', String(CONFIG.defaultCacheTtlSec))
      .replace('__CACHE_MAX_BYTES_DEFAULT__', String(CONFIG.defaultCacheMaxBytes))
      .replace('__CACHE_RULES_DEFAULT__', JSON.stringify(CONFIG.defaultCacheRules));
    return send(res, 200, html, { 'Content-Type': 'text/html; charset=utf-8' });
  }

  return send(res, 404, 'Not found');
}

async function handleProxy(req, res, parsedUrl) {
  const ctx = await resolveProxyContext(req, parsedUrl);
  if (!ctx) {
    if (parsedUrl.pathname === '/') return redirect(res, CONFIG.adminPath);
    return send(res, 404, `No proxy node matched. Visit ${CONFIG.adminPath} to configure nodes.`);
  }

  const targetUrl = makeUpstreamUrl(ctx, parsedUrl);
  const cached = await readCache(req, ctx, targetUrl);
  if (cached) return serveCacheHit(res, cached, req);

  const headers = copyRequestHeaders(req, targetUrl);
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), CONFIG.requestTimeoutMs);

  let requestBody = null;
  if (!['GET', 'HEAD'].includes(req.method)) {
    requestBody = await readBody(req, CONFIG.maxProxyRequestBodyBytes);
  }

  let upstream;
  try {
    upstream = await fetch(targetUrl, {
      method: req.method,
      headers,
      body: requestBody,
      redirect: 'manual',
      signal: ac.signal,
    });
  } catch (err) {
    clearTimeout(timer);
    return send(res, 502, `Proxy request failed: ${err.message}`);
  }

  clearTimeout(timer);

  const contentType = (upstream.headers.get('content-type') || '').toLowerCase();
  const responseHeaders = headersToNode(upstream.headers, ctx);

  if (isRedirect(upstream.status)) {
    const loc = upstream.headers.get('location');
    if (loc) responseHeaders.Location = rewriteLocation(loc, ctx, targetUrl);
    res.writeHead(upstream.status, upstream.statusText, responseHeaders);
    if (req.method === 'HEAD' || !upstream.body) return res.end();
    return Readable.fromWeb(upstream.body).pipe(res);
  }

  try {
    if (shouldRewritePlaybackInfo(upstream.status, contentType, parsedUrl)) {
      const original = await upstream.text();
      const rewritten = rewritePlaybackInfoJson(original, ctx);
      const body = Buffer.from(rewritten !== null ? rewritten : original, 'utf8');
      const h = headersToNode(upstream.headers, ctx, true);
      h['Content-Type'] = 'application/json; charset=utf-8';
      return send(res, upstream.status, body, h);
    }

    if (upstream.status === 200 && isM3u8(parsedUrl, contentType)) {
      const original = await upstream.text();
      const rewritten = rewriteM3u8(original, ctx, targetUrl);
      const body = Buffer.from(rewritten, 'utf8');
      const h = headersToNode(upstream.headers, ctx, true);
      h['Content-Type'] = upstream.headers.get('content-type') || 'application/vnd.apple.mpegurl; charset=utf-8';
      return send(res, upstream.status, body, h);
    }

    if (upstream.status === 200 && shouldRewriteText(contentType)) {
      const original = await upstream.text();
      const rewritten = rewriteTextBody(original, ctx);
      const body = Buffer.from(rewritten, 'utf8');
      const h = headersToNode(upstream.headers, ctx, true);
      h['Content-Type'] = upstream.headers.get('content-type') || 'text/plain; charset=utf-8';
      if (assetClassFor(ctx, targetUrl, contentType)) {
        applyAssetCacheHeaders(h, ctx);
        await writeCache(req, ctx, targetUrl, upstream.status, upstream.statusText, h, body);
      }
      return send(res, upstream.status, body, h);
    }

    if (upstream.status === 200 && assetClassFor(ctx, targetUrl, contentType)) {
      const lengthHeader = Number(upstream.headers.get('content-length') || 0);
      if (lengthHeader > 0 && lengthHeader <= CONFIG.maxCacheObjectBytes) {
        const body = Buffer.from(await upstream.arrayBuffer());
        const h = headersToNode(upstream.headers, ctx, true);
        h['Content-Type'] = upstream.headers.get('content-type') || 'application/octet-stream';
        applyAssetCacheHeaders(h, ctx);
        await writeCache(req, ctx, targetUrl, upstream.status, upstream.statusText, h, body);
        return send(res, upstream.status, body, h);
      }
    }

    res.writeHead(upstream.status, upstream.statusText, responseHeaders);
    if (req.method === 'HEAD' || !upstream.body) return res.end();
    return Readable.fromWeb(upstream.body).pipe(res);
  } catch (err) {
    if (!res.headersSent) return send(res, 502, `Proxy response failed: ${err.message}`);
    res.destroy(err);
  }
}

function buildUpgradeTarget(req, parsedUrl, ctx) {
  return makeUpstreamUrl(ctx, parsedUrl);
}

async function handleUpgrade(req, socket, head) {
  const parsedUrl = new URL(req.url, baseOrigin(req));
  try {
    const ctx = await resolveProxyContext(req, parsedUrl);
    if (!ctx) {
      socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    const targetUrl = buildUpgradeTarget(req, parsedUrl, ctx);
    const mod = targetUrl.protocol === 'https:' ? https : http;
    const headers = copyRequestHeaders(req, targetUrl);
    headers.Connection = 'Upgrade';
    headers.Upgrade = req.headers.upgrade || 'websocket';

    const proxyReq = mod.request({
      protocol: targetUrl.protocol,
      hostname: targetUrl.hostname,
      port: targetUrl.port || (targetUrl.protocol === 'https:' ? 443 : 80),
      method: req.method,
      path: targetUrl.pathname + targetUrl.search,
      headers,
    });

    proxyReq.on('upgrade', (proxyRes, proxySocket, proxyHead) => {
      socket.write(
        `HTTP/1.1 ${proxyRes.statusCode} ${proxyRes.statusMessage || 'Switching Protocols'}\r\n` +
        Object.entries(proxyRes.headers)
          .flatMap(([k, v]) => Array.isArray(v) ? v.map((x) => [k, x]) : [[k, v]])
          .map(([k, v]) => `${k}: ${v}`)
          .join('\r\n') +
        '\r\n\r\n'
      );
      if (proxyHead && proxyHead.length) socket.write(proxyHead);
      if (head && head.length) proxySocket.write(head);
      proxySocket.pipe(socket).pipe(proxySocket);
    });

    proxyReq.on('error', () => {
      try {
        socket.write('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n');
      } finally {
        socket.destroy();
      }
    });

    proxyReq.end();
  } catch (err) {
    socket.write(`HTTP/1.1 ${err.statusCode || 500} Error\r\nConnection: close\r\n\r\n`);
    socket.destroy();
  }
}

async function requestHandler(req, res) {
  const parsedUrl = new URL(req.url, baseOrigin(req));

  if (req.method === 'OPTIONS') {
    setCorsHeaders(res);
    res.writeHead(204);
    return res.end();
  }

  if (parsedUrl.pathname === CONFIG.adminPath || parsedUrl.pathname.startsWith(`${CONFIG.adminPath}/`)) {
    return handleAdmin(req, res, parsedUrl);
  }

  return handleProxy(req, res, parsedUrl);
}

let ADMIN_HTML_CACHE = null;

async function getAdminHtml() {
  if (ADMIN_HTML_CACHE !== null) return ADMIN_HTML_CACHE;
  const file = process.env.ADMIN_HTML_FILE || path.join(__dirname, 'admin.html');
  ADMIN_HTML_CACHE = await fs.readFile(file, 'utf8');
  return ADMIN_HTML_CACHE;
}

async function main() {
  await ensureDataFile();
  await fs.mkdir(CONFIG.cacheDir, { recursive: true });

  if (CONFIG.adminPass === 'change-me-now') {
    console.warn('[WARN] ADMIN_PASS is still the default. Set a strong password before exposing the service.');
  }

  const server = http.createServer((req, res) => {
    requestHandler(req, res).catch((err) => {
      if (!res.headersSent) {
        sendJson(res, err.statusCode || 500, { success: false, message: err.message || 'Internal server error' });
      } else {
        res.destroy(err);
      }
    });
  });

  server.on('upgrade', handleUpgrade);

  server.listen(CONFIG.port, CONFIG.host, () => {
    console.log(`Emby Root Reverse Proxy Panel listening on http://${CONFIG.host}:${CONFIG.port}`);
    console.log(`Admin panel: ${CONFIG.adminPath}`);
    console.log(`Data file: ${CONFIG.dataFile}`);
    console.log(`Cache dir: ${CONFIG.cacheDir}`);
  });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
