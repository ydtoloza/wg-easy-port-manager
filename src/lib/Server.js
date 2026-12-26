'use strict';

const bcrypt = require('bcryptjs');
const { createHash } = require('node:crypto');
const { createServer } = require('node:http');
const { stat, readFile } = require('node:fs/promises');
const { isIP } = require('node:net');
const { resolve, sep } = require('node:path');

const expressSession = require('express-session');
const debug = require('debug')('Server');

const {
  createApp,
  createError,
  createRouter,
  deleteCookie,
  defineEventHandler,
  fromNodeMiddleware,
  getRouterParam,
  toNodeListener,
  setHeader,
  setResponseStatus,
  send,
  serveStatic,
} = require('h3');

const WireGuard = require('../services/WireGuard');
const TrafficStats = require('../services/TrafficStats');
const Util = require('./Util');

const {
  PORT,
  WEBUI_HOST,
  RELEASE,
  PASSWORD_HASH,
  SESSION_SECRET,
  SESSION_COOKIE_SECURE,
  TRUSTED_PROXY_IP,
  LANG,
  UI_TRAFFIC_STATS,
  UI_CHART_TYPE,
  validateEnvironment,
} = require('../config');

const requiresPassword = !!PASSWORD_HASH;

const sha256Hex = (value) => createHash('sha256').update(value).digest('hex');

const SESSION_COOKIE_MAX_AGE = 12 * 60 * 60 * 1000;
const LOGIN_MAX_ATTEMPTS = 20; // per IP per window
const LOGIN_WINDOW_MS = 15 * 60 * 1000; // 15 minutes
const MAX_BODY_SIZE = 1024 * 1024; // 1 MB
const MAX_LOGIN_BUCKETS = 10000;
// Concurrent bcrypt work is capped per client IP so one address cannot hold all
// slots and lock out every other admin. The total cap only bounds CPU.
const MAX_ACTIVE_PASSWORD_CHECKS_PER_IP = 8;
const MAX_ACTIVE_PASSWORD_CHECKS_TOTAL = 64;
const MAX_ACTIVE_PEER_TOKEN_CHECKS_PER_IP = 16;
const MAX_ACTIVE_PEER_TOKEN_CHECKS_TOTAL = 128;
const SESSION_COOKIE_NAME = 'connect.sid';
// Slash-separated, non-empty segments of plain characters, never '.' or '..'.
const PLAIN_PATH_RE = /^\/(?:(?!\.{1,2}(?:\/|$))[\w.-]+(?:\/|$))*$/;

// In-memory login rate limiter (key: client IP)
const loginAttempts = new Map();
// Dedicated peer-token table: flooding random wgpt_ tokens must not evict
// admin-IP failure counters (lockout-counter evasion) from the shared
// oldest-first eviction, nor consume the admin table's capacity.
const peerTokenAttempts = new Map();
let activePasswordChecksTotal = 0;
let activePeerTokenChecksTotal = 0;
const activePeerTokenChecksByIp = new Map();

// A valid access code is still untrusted: each portal call reads clients and
// may write the configuration, so cap what one user can ask per minute.
const PORTAL_MAX_REQUESTS = 60;
const PORTAL_WINDOW_MS = 60 * 1000;
const portalRequests = new Map(); // userId -> { count, resetAt }, bounded by the user list

const allowPortalRequest = (userId) => {
  const now = Date.now();
  let entry = portalRequests.get(userId);
  if (!entry || now >= entry.resetAt) {
    entry = { count: 0, resetAt: now + PORTAL_WINDOW_MS };
    portalRequests.set(userId, entry);
  }
  entry.count += 1;
  return entry.count <= PORTAL_MAX_REQUESTS;
};

const getAttemptEntry = (table, key) => {
  const now = Date.now();
  const entry = table.get(key);
  if (entry && entry.resetAt <= now) {
    table.delete(key);
    return null;
  }
  return entry || null;
};

const getOrCreateAttemptEntry = (table, key, maxBuckets) => {
  let entry = getAttemptEntry(table, key);
  if (!entry) {
    if (table.size >= maxBuckets) {
      table.delete(table.keys().next().value);
    }
    entry = { failures: 0, pending: 0, resetAt: Date.now() + LOGIN_WINDOW_MS };
    table.set(key, entry);
  }
  return entry;
};

const beginPasswordCheck = (key) => {
  const entry = getOrCreateAttemptEntry(loginAttempts, key, MAX_LOGIN_BUCKETS);
  if (entry.failures + entry.pending >= LOGIN_MAX_ATTEMPTS) return false;
  if (entry.pending >= MAX_ACTIVE_PASSWORD_CHECKS_PER_IP) return false;
  if (activePasswordChecksTotal >= MAX_ACTIVE_PASSWORD_CHECKS_TOTAL) return false;
  entry.pending += 1;
  activePasswordChecksTotal += 1;
  return true;
};

const completePasswordCheck = (key, valid) => {
  activePasswordChecksTotal = Math.max(0, activePasswordChecksTotal - 1);
  const entry = loginAttempts.get(key);
  if (!entry) return;
  entry.pending = Math.max(0, entry.pending - 1);
  if (valid) entry.failures = 0;
  else entry.failures += 1;
  if (entry.pending === 0 && entry.failures === 0) loginAttempts.delete(key);
};

const MAX_PEER_TOKEN_BUCKETS = 10000;
const beginPeerTokenCheck = (key, ip) => {
  const entry = getOrCreateAttemptEntry(peerTokenAttempts, key, MAX_PEER_TOKEN_BUCKETS);
  const activeForIp = activePeerTokenChecksByIp.get(ip) || 0;
  if (entry.failures + entry.pending >= LOGIN_MAX_ATTEMPTS) return false;
  if (activeForIp >= MAX_ACTIVE_PEER_TOKEN_CHECKS_PER_IP) return false;
  if (activePeerTokenChecksTotal >= MAX_ACTIVE_PEER_TOKEN_CHECKS_TOTAL) return false;
  entry.pending += 1;
  activePeerTokenChecksByIp.set(ip, activeForIp + 1);
  activePeerTokenChecksTotal += 1;
  return true;
};

const completePeerTokenCheck = (key, ip, valid) => {
  activePeerTokenChecksTotal = Math.max(0, activePeerTokenChecksTotal - 1);
  const activeForIp = Math.max(0, (activePeerTokenChecksByIp.get(ip) || 0) - 1);
  if (activeForIp === 0) activePeerTokenChecksByIp.delete(ip);
  else activePeerTokenChecksByIp.set(ip, activeForIp);

  const entry = peerTokenAttempts.get(key);
  if (!entry) return;
  entry.pending = Math.max(0, entry.pending - 1);
  if (valid) entry.failures = 0;
  else entry.failures += 1;
  if (entry.pending === 0 && entry.failures === 0) peerTokenAttempts.delete(key);
};

setInterval(() => {
  const now = Date.now();
  for (const table of [loginAttempts, peerTokenAttempts]) {
    for (const [key, entry] of table) {
      if (entry.resetAt <= now) {
        table.delete(key);
      }
    }
  }
}, LOGIN_WINDOW_MS).unref();

const getClientIp = (req) => {
  const peer = req.socket.remoteAddress || 'unknown';
  if (TRUSTED_PROXY_IP && peer === TRUSTED_PROXY_IP) {
    const forwarded = req.headers['x-forwarded-for'];
    const candidate = typeof forwarded === 'string'
      ? forwarded.split(',').at(-1).trim()
      : '';
    if (isIP(candidate)) return candidate;
  }
  return peer;
};

const classifyPeerPath = (url) => {
  const rawPathname = url.split('?')[0];
  const asciiDecodedPathname = rawPathname.replace(/%([0-9a-f]{2})/gi, (escape, hex) => {
    const value = Number.parseInt(hex, 16);
    return value < 128 ? String.fromCharCode(value) : escape;
  });
  let pathname;
  try {
    pathname = decodeURIComponent(rawPathname);
  } catch {
    return {
      isPeerPath: asciiDecodedPathname === '/api/peer/me'
        || asciiDecodedPathname.startsWith('/api/peer/me/')
        || asciiDecodedPathname.startsWith('/api/peer/')
        || asciiDecodedPathname.startsWith('/api/portal'),
      malformed: true,
    };
  }

  // /api/portal is the user-code surface; it shares the gate and its rules.
  const isPortal = pathname === '/api/portal' || pathname.startsWith('/api/portal/');
  const isPeerPath = isPortal || pathname === '/api/peer/me' || pathname.startsWith('/api/peer/me/');
  if (!isPeerPath) return { isPeerPath: false, malformed: false };
  const hasDotSegment = pathname.split('/').some((segment) => segment === '.' || segment === '..');
  return { isPeerPath: true, isPortal, malformed: hasDotSegment || pathname.includes('//') };
};

// Count bytes while streaming so oversized bodies are never fully buffered.
const readBodyLimited = async (event) => {
  const { req } = event.node;
  const declaredLength = Number(req.headers['content-length']);
  if (Number.isFinite(declaredLength) && declaredLength > MAX_BODY_SIZE) {
    req.resume();
    throw createError({ statusCode: 413, message: 'Payload too large' });
  }

  const raw = await new Promise((resolveBody, rejectBody) => {
    let chunks = [];
    let size = 0;
    let settled = false;

    const fail = (err) => {
      if (settled) return;
      settled = true;
      rejectBody(err);
    };

    req.on('data', (chunk) => {
      if (chunks === null) return;
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      size += buffer.length;
      if (size > MAX_BODY_SIZE) {
        chunks = null;
        fail(createError({ statusCode: 413, message: 'Payload too large' }));
        return;
      }
      chunks.push(buffer);
    });
    req.once('end', () => {
      if (!settled && chunks !== null) {
        settled = true;
        resolveBody(Buffer.concat(chunks, size).toString('utf8'));
      }
    });
    req.once('aborted', () => fail(createError({ statusCode: 400, message: 'Request aborted' })));
    req.once('error', fail);
  });

  try {
    return JSON.parse(raw);
  } catch (err) {
    throw createError({ statusCode: 400, message: 'Invalid JSON', cause: err });
  }
};

// Shared, type-strict validation for port-forward bodies. `Number()` alone
// would accept true -> 1, '0x10' -> 16 and '5e2' -> 500, so ports go through
// Util.parsePort. Policy/conflict checks stay in the service layer.
const parsePortForwardBody = (body) => {
  if (!body || !['tcp', 'udp', 'both'].includes(body.proto)) {
    throw createError({ status: 400, message: 'proto must be tcp, udp or both' });
  }
  if (!Util.isValidPort(body.extPort) || !Util.isValidPort(body.intPort)) {
    throw createError({ status: 400, message: 'Invalid ports' });
  }
  return { proto: body.proto, extPort: Util.parsePort(body.extPort), intPort: Util.parsePort(body.intPort) };
};

// Validate that cross-site requests cannot use the session cookie.
const isSameOrigin = (req) => {
  const { origin } = req.headers;
  if (!origin) {
    // Non-browser clients (curl, wg CLI) don't send Origin.
    return true;
  }
  try {
    const { host } = new URL(origin);
    const forwardedHost = req.headers['x-forwarded-host'];
    const candidateHost = typeof forwardedHost === 'string'
      ? forwardedHost.split(',').at(-1).trim()
      : null;
    return host === req.headers.host || (Boolean(TRUSTED_PROXY_IP) && Boolean(candidateHost) && host === candidateHost);
  } catch {
    return false;
  }
};

/**
 * Checks if `password` matches the PASSWORD_HASH.
 *
 * If environment variable is not set, the password is always invalid.
 *
 * @param {string} password String to test
 * @returns {Promise<boolean>} true if matching environment, otherwise false
 */
const isPasswordValid = async (password) => {
  if (typeof password !== 'string' || Buffer.byteLength(password, 'utf8') > 72) {
    return false;
  }

  if (PASSWORD_HASH) {
    return bcrypt.compare(password, PASSWORD_HASH);
  }

  return false;
};

/**
 * Terminal error handler for every unhandled route error.
 *
 * Contract: every sub-500 error thrown by this server is a validation or auth
 * message that is safe to show to the client verbatim. Anything else (plain
 * internal errors, and the 500s that embed command output) is replaced with a
 * generic message and only logged server-side. `err.data` is never serialized.
 */
const handleRequestError = (error, event) => {
  if (event.handled) return;
  const status = error.statusCode || 500;
  const message = status < 500 && error.message ? error.message : 'Internal server error';
  if (status >= 500) {
    if (Array.isArray(error.rollbackErrors) && error.rollbackErrors.length) {
      debug(`Rollback errors: ${error.rollbackErrors.join(' | ')}`);
    }
    // eslint-disable-next-line no-console
    console.error(error);
  }
  setResponseStatus(event, status);
  event.node.res.setHeader('Content-Type', 'application/json');
  // Ending the response marks the event as handled (h3 derives `handled` from
  // the node response state), which skips h3's default error body — the one
  // that drops the message and serializes err.data.
  event.node.res.end(JSON.stringify({ statusCode: status, error: message }));
};
module.exports = class Server {

  constructor({ port = PORT, host = WEBUI_HOST } = {}) {
    validateEnvironment();

    const app = createApp({ onError: handleRequestError });
    this.app = app;

    // The gates below and the router must read the same path, so only plain paths are served.
    app.use(fromNodeMiddleware((req, res, next) => {
      if (PLAIN_PATH_RE.test(req.url.split('?')[0])) {
        return next();
      }
      res.statusCode = 400;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: 'Invalid path' }));
    }));

    app.use(fromNodeMiddleware(expressSession({
      name: SESSION_COOKIE_NAME,
      secret: SESSION_SECRET,
      proxy: !!TRUSTED_PROXY_IP,
      resave: false,
      rolling: true,
      saveUninitialized: false,
      cookie: {
        httpOnly: true,
        sameSite: 'strict',
        secure: SESSION_COOKIE_SECURE,
        maxAge: SESSION_COOKIE_MAX_AGE,
      },
    })));

    // Security headers
    app.use(fromNodeMiddleware((req, res, next) => {
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('X-Frame-Options', 'DENY');
      res.setHeader('Referrer-Policy', 'same-origin');
      if (req.url.startsWith('/api/')) {
        res.setHeader('Cache-Control', 'no-store');
      }
      res.setHeader('Content-Security-Policy', [
        "default-src 'self'",
        "script-src 'self'",
        "script-src-attr 'none'",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data:",
        "connect-src 'self'",
        "font-src 'self' data:",
        "frame-ancestors 'none'",
        "base-uri 'self'",
        "form-action 'self'",
      ].join('; '));
      next();
    }));

    // CSRF protection: reject cross-origin state-changing requests.
    app.use(fromNodeMiddleware((req, res, next) => {
      if (!['POST', 'PUT', 'DELETE'].includes(req.method) || !req.url.startsWith('/api/')) {
        return next();
      }
      if (isSameOrigin(req)) {
        return next();
      }
      res.statusCode = 403;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: 'Forbidden: cross-origin request' }));
    }));

    const router = createRouter();
    app.use(router);

    router
      .get('/api/release', defineEventHandler((event) => {
        setHeader(event, 'Content-Type', 'application/json');
        return JSON.stringify(RELEASE);
      }))

      .get('/api/lang', defineEventHandler((event) => {
        setHeader(event, 'Content-Type', 'application/json');
        return `"${LANG}"`;
      }))

      .get('/api/ui-traffic-stats', defineEventHandler((event) => {
        setHeader(event, 'Content-Type', 'application/json');
        return JSON.stringify(UI_TRAFFIC_STATS);
      }))

      .get('/api/ui-chart-type', defineEventHandler((event) => {
        setHeader(event, 'Content-Type', 'application/json');
        return JSON.stringify(UI_CHART_TYPE);
      }))

      // Authentication
      .get('/api/session', defineEventHandler((event) => {
        const authenticated = requiresPassword
          ? !!(event.node.req.session && event.node.req.session.authenticated)
          : true;

        return {
          requiresPassword,
          authenticated,
        };
      }))
      .post('/api/session', defineEventHandler(async (event) => {
        const ip = getClientIp(event.node.req);
        const { password } = await readBodyLimited(event);

        if (!requiresPassword) {
          // if no password is required, the API should never be called.
          // Do not automatically authenticate the user.
          throw createError({
            status: 401,
            message: 'Invalid state',
          });
        }

        if (!beginPasswordCheck(ip)) {
          throw createError({ statusCode: 429, message: 'Too many attempts, try again later' });
        }
        let passwordValid = false;
        try {
          passwordValid = await isPasswordValid(password);
        } finally {
          completePasswordCheck(ip, passwordValid);
        }
        if (!passwordValid) {
          throw createError({
            status: 401,
            message: 'Incorrect Password',
          });
        }

        // Regenerate the session ID on login to prevent session fixation.
        await new Promise((resolve, reject) => {
          event.node.req.session.regenerate((err) => {
            if (err) {
              reject(createError({ status: 500, message: 'Failed to regenerate session' }));
              return;
            }

            event.node.req.session.authenticated = true;
            event.node.req.session.save((saveErr) => {
              if (saveErr) {
                debug(`Session Save Error: ${saveErr.message}`);
                reject(createError({ status: 500, message: 'Failed to save session' }));
              } else {
                resolve();
              }
            });
          });
        });

        debug('New authenticated session');

        return { success: true };
      }))
      .delete('/api/session', defineEventHandler(async (event) => {
        const { session } = event.node.req;
        try {
          if (session) {
            await new Promise((resolveDestroy, rejectDestroy) => {
              session.destroy((err) => {
                if (err) rejectDestroy(createError({ statusCode: 500, message: 'Failed to destroy session' }));
                else resolveDestroy();
              });
            });
          }
        } finally {
          deleteCookie(event, SESSION_COOKIE_NAME, { path: '/' });
        }
        debug('Session deleted');
        return { success: true };
      }));

    // Peer-token gate for /api/peer/me — mounted BEFORE the admin gate so
    // scoped tokens never flow into the admin-password Authorization path.
    // The admin gate below exempts the exact /api/peer/me prefix; anything
    // under it without a valid Bearer peer token is rejected here.
    app.use(
      fromNodeMiddleware(async (req, res, next) => {
        const { isPeerPath, isPortal, malformed } = classifyPeerPath(req.url);
        if (!isPeerPath) return next();

        // Decode once for the same route identity h3 uses, but fail closed on
        // invalid escapes and explicit dot segments before authentication.
        if (malformed) {
          res.statusCode = 400;
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify({ error: 'Invalid peer path' }));
          return;
        }

        const auth = req.headers['authorization'];
        if (isPortal) {
          const code = typeof auth === 'string' && auth.startsWith('Bearer ') ? auth.slice('Bearer '.length) : '';
          if (!code || code.length > 64) {
            res.statusCode = 401;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ error: 'Access code required' }));
            return;
          }
          const bucket = `user-code:${sha256Hex(code.toUpperCase().replace(/[\s-]/g, '')).slice(0, 16)}`;
          const ip = getClientIp(req);
          if (!beginPeerTokenCheck(bucket, ip)) {
            res.statusCode = 429;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ error: 'Too many attempts, try again later' }));
            return;
          }
          let userId = null;
          try {
            userId = await WireGuard.lookupUserCode(code);
          } finally {
            completePeerTokenCheck(bucket, ip, userId !== null);
          }
          if (!userId) {
            res.statusCode = 401;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ error: 'Invalid access code' }));
            return;
          }
          if (!allowPortalRequest(userId)) {
            res.statusCode = 429;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ error: 'Too many requests, try again in a minute' }));
            return;
          }
          req.wgpmUserId = userId;
          return next();
        }
        const token = typeof auth === 'string' && auth.startsWith('Bearer wgpt_')
          ? auth.slice('Bearer wgpt_'.length)
          : null;
        if (!token || !/^[0-9a-f]{64}$/.test(token)) {
          res.statusCode = 401;
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify({ error: 'Peer token required' }));
          return;
        }

        // Separate rate-limit buckets keyed by token-hash prefix: these live
        // in a dedicated table so token floods can neither share buckets
        // with admin logins (success resets would enable lockout evasion)
        // nor evict admin failure counters.
        const bucket = `peer-token:${sha256Hex(`wgpt_${token}`).slice(0, 16)}`;
        const ip = getClientIp(req);
        if (!beginPeerTokenCheck(bucket, ip)) {
          res.statusCode = 429;
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify({ error: 'Too many attempts, try again later' }));
          return;
        }
        let clientId = null;
        try {
          clientId = await WireGuard.lookupPeerToken(`wgpt_${token}`);
        } finally {
          completePeerTokenCheck(bucket, ip, clientId !== null);
        }
        if (!clientId) {
          res.statusCode = 401;
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify({ error: 'Invalid peer token' }));
          return;
        }
        // Handlers resolve the peer server-side from the token, never from
        // path or body.
        req.wgpmPeerClientId = clientId;
        return next();
      }),
    );

    // WireGuard
    app.use(
      fromNodeMiddleware((req, res, next) => {
        if (!requiresPassword || !req.url.startsWith('/api/')) {
          return next();
        }

        // Use the same decoded route identity as the peer-token gate so an
        // encoded path cannot fall through into password authentication.
        if (classifyPeerPath(req.url).isPeerPath) {
          return next();
        }

        if (req.session && req.session.authenticated) {
          return next();
        }

        if (req.url.startsWith('/api/') && req.headers['authorization']) {
          const ip = getClientIp(req);
          if (!beginPasswordCheck(ip)) {
            res.statusCode = 429;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ error: 'Too many attempts, try again later' }));
            return;
          }

          isPasswordValid(req.headers['authorization'])
            .then((valid) => {
              completePasswordCheck(ip, valid);
              if (valid) {
                next();
                return;
              }
              res.statusCode = 401;
              res.setHeader('Content-Type', 'application/json');
              res.end(JSON.stringify({ error: 'Incorrect Password' }));
            }, (err) => {
              completePasswordCheck(ip, false);
              next(err);
            });
          return;
        }

        res.statusCode = 401;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'Not Logged In' }));
      }),
    );

    // Scoped peer endpoints. clientId comes exclusively from the pinned token
    // (req.wgpmPeerClientId). Mutations require selfManagePorts and answer
    // 403 otherwise; reads (profile, probe) are always allowed for the
    // token's own peer.
    const peerRouter = createRouter();
    app.use(peerRouter);

    const requireSelfManagePorts = async (clientId) => {
      const profile = await WireGuard.getPeerProfile({ clientId });
      if (!profile.permissions.selfManagePorts) {
        throw createError({ status: 403, message: 'Self port management is disabled for this peer' });
      }
    };

    // Peer bodies reuse the shared type-strict parser: Number() alone would
    // let "0x10" claim port 16 and true claim port 1.
    peerRouter
      .get('/api/peer/me', defineEventHandler((event) => {
        return WireGuard.getPeerProfile({ clientId: event.node.req.wgpmPeerClientId });
      }))
      .get('/api/peer/me/port-forward/:indexOrId/probe', defineEventHandler(async (event) => {
        // UUID-only on the peer path: a digit string would fall through to
        // positional addressing on an id-addressed surface (the admin probe
        // route keeps legacy index support).
        const rule = getRouterParam(event, 'indexOrId');
        if (!Util.isValidRuleId(rule)) {
          throw createError({ status: 400, message: 'Invalid rule id' });
        }
        // Transitional: active once the reachability-probe feature merges.
        if (typeof WireGuard.probePortForward !== 'function') {
          throw createError({ status: 501, message: 'Probe feature not available' });
        }
        return WireGuard.probePortForward({ clientId: event.node.req.wgpmPeerClientId, rule });
      }))
      .post('/api/peer/me/port-forward', defineEventHandler(async (event) => {
        const clientId = event.node.req.wgpmPeerClientId;
        await requireSelfManagePorts(clientId);
        const { proto, extPort, intPort } = parsePortForwardBody(await readBodyLimited(event));
        // The queued wrapper re-checks selfManagePorts: a revoke landing
        // between the pre-check above and the mutation's execution must
        // still reject (TOCTOU).
        await WireGuard.addPortForward(clientId, proto, extPort, intPort, { requireSelfManagePorts: true });
        return { success: true };
      }))
      .put('/api/peer/me/port-forward/id/:ruleId', defineEventHandler(async (event) => {
        const clientId = event.node.req.wgpmPeerClientId;
        await requireSelfManagePorts(clientId);
        const ruleId = getRouterParam(event, 'ruleId');
        if (!Util.isValidRuleId(ruleId)) {
          throw createError({ status: 400, message: 'Invalid rule id' });
        }
        const { proto, extPort, intPort } = parsePortForwardBody(await readBodyLimited(event));
        await WireGuard.updatePortForwardByRuleId(clientId, ruleId, proto, extPort, intPort, { requireSelfManagePorts: true });
        return { success: true };
      }))
      .delete('/api/peer/me/port-forward/id/:ruleId', defineEventHandler(async (event) => {
        const clientId = event.node.req.wgpmPeerClientId;
        await requireSelfManagePorts(clientId);
        const ruleId = getRouterParam(event, 'ruleId');
        if (!Util.isValidRuleId(ruleId)) {
          throw createError({ status: 400, message: 'Invalid rule id' });
        }
        await WireGuard.removePortForwardByRuleId(clientId, ruleId, { requireSelfManagePorts: true });
        return { success: true };
      }));

    // User portal. userId comes only from the access code (req.wgpmUserId);
    // profile ids in the path are checked against that user's ownership.
    const portalRouter = createRouter();
    app.use(portalRouter);
    const ownedClientId = async (event) => {
      const clientId = getRouterParam(event, 'clientId');
      await WireGuard.assertUserOwnsClient({ userId: event.node.req.wgpmUserId, clientId });
      return clientId;
    };
    portalRouter
      .get('/api/portal/me', defineEventHandler((event) => {
        return WireGuard.getUserPortal({ userId: event.node.req.wgpmUserId });
      }))
      .get('/api/portal/port-options', defineEventHandler((event) => {
        return WireGuard.getUserPortOffers({ userId: event.node.req.wgpmUserId });
      }))
      .post('/api/portal/profiles', defineEventHandler(async (event) => {
        const { family, port } = await readBodyLimited(event);
        return WireGuard.createUserProfile({ userId: event.node.req.wgpmUserId, family, port });
      }))
      .get('/api/portal/profiles/:clientId/configuration', defineEventHandler(async (event) => {
        const clientId = await ownedClientId(event);
        const config = await WireGuard.getClientConfiguration({ clientId });
        setHeader(event, 'Content-Type', 'text/plain');
        return config;
      }))
      .get('/api/portal/profiles/:clientId/qrcode.svg', defineEventHandler(async (event) => {
        const clientId = await ownedClientId(event);
        const svg = await WireGuard.getClientQRCodeSVG({ clientId });
        setHeader(event, 'Content-Type', 'image/svg+xml');
        return svg;
      }));

    const router2 = createRouter();
    app.use(router2);

    router2
      .get('/api/wireguard/network-policy-options', defineEventHandler(() => {
        return WireGuard.getNetworkPolicyOptions();
      }))
      .get('/api/wireguard/client', defineEventHandler(() => {
        return WireGuard.getClients();
      }))
      .get('/api/wireguard/client/:clientId/qrcode.svg', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 404 });
        }
        const svg = await WireGuard.getClientQRCodeSVG({ clientId });
        setHeader(event, 'Content-Type', 'image/svg+xml');
        return svg;
      }))
      .get('/api/wireguard/client/:clientId/configuration', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 404 });
        }
        const client = await WireGuard.getClient({ clientId });
        const config = await WireGuard.getClientConfiguration({ clientId });
        const configName = client.name
          .replace(/[^a-zA-Z0-9_=+.-]/g, '-')
          .replace(/(-{2,}|-$)/g, '-')
          .replace(/-$/, '')
          .substring(0, 32);
        setHeader(event, 'Content-Disposition', `attachment; filename="${configName || clientId}.conf"`);
        setHeader(event, 'Content-Type', 'text/plain');
        return config;
      }))
      .get('/api/wireguard/client/:clientId/configuration/raw', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 404 });
        }
        const config = await WireGuard.getClientConfiguration({ clientId });
        return send(event, config.trim(), 'text/plain');
      }))
      .post('/api/wireguard/client', defineEventHandler(async (event) => {
        const { name } = await readBodyLimited(event);
        await WireGuard.createClient({ name });
        return { success: true };
      }))
      .delete('/api/wireguard/client/:clientId', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 404 });
        }
        await WireGuard.deleteClient({ clientId });
        return { success: true };
      }))
      .post('/api/wireguard/client/:clientId/enable', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 403 });
        }
        await WireGuard.enableClient({ clientId });
        return { success: true };
      }))
      .post('/api/wireguard/client/:clientId/disable', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 403 });
        }
        await WireGuard.disableClient({ clientId });
        return { success: true };
      }))
      .put('/api/wireguard/client/:clientId/name', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 403 });
        }
        const { name } = await readBodyLimited(event);
        await WireGuard.updateClientName({ clientId, name });
        return { success: true };
      }))
      .put('/api/wireguard/client/:clientId/keepalive', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 403 });
        }
        const { persistentKeepalive } = await readBodyLimited(event);
        if (persistentKeepalive !== null
          && (!Number.isInteger(persistentKeepalive) || persistentKeepalive < 0 || persistentKeepalive > 65535)) {
          throw createError({ status: 400, message: 'persistentKeepalive must be null or an integer between 0 and 65535' });
        }
        return WireGuard.updateClientKeepalive({ clientId, persistentKeepalive });
      }))
      .put('/api/wireguard/client/:clientId/address', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 403 });
        }
        const { address, addressV6 } = await readBodyLimited(event);
        await WireGuard.updateClientAddress({ clientId, address, addressV6 });
        return { success: true };
      }))
      .put('/api/wireguard/client/:clientId/network-policy', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 403 });
        }
        const { policy, expectedUpdatedAt } = await readBodyLimited(event);
        if (typeof expectedUpdatedAt !== 'string') {
          throw createError({ status: 400, message: 'expectedUpdatedAt is required' });
        }
        return WireGuard.updateClientNetworkPolicy({ clientId, policy, expectedUpdatedAt });
      }))
      .post('/api/wireguard/client/:clientId/port-forward', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 403 });
        }
        const { proto, extPort, intPort } = parsePortForwardBody(await readBodyLimited(event));
        await WireGuard.addPortForward(clientId, proto, extPort, intPort);
        return { success: true };
      }))
      .post('/api/wireguard/client/:clientId/port-forward/auto', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 403 });
        }
        const {
          proto, intPort, rangeStart, rangeEnd,
        } = await readBodyLimited(event);
        if (!proto || !['tcp', 'udp', 'both'].includes(proto)) {
          throw createError({ status: 400, message: 'proto must be tcp, udp or both' });
        }
        if (!Util.isValidPort(intPort)) {
          throw createError({ status: 400, message: 'Invalid internal port' });
        }
        const rule = await WireGuard.autoAssignPortForward(clientId, {
          proto,
          intPort: Util.parsePort(intPort),
          ...(rangeStart === undefined || rangeStart === null ? {} : { rangeStart }),
          ...(rangeEnd === undefined || rangeEnd === null ? {} : { rangeEnd }),
        });
        return { success: true, rule };
      }))
      .delete('/api/wireguard/client/:clientId/port-forward/id/:ruleId', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 403 });
        }
        const ruleId = getRouterParam(event, 'ruleId');
        if (!Util.isValidRuleId(ruleId)) {
          throw createError({ status: 400, message: 'Invalid rule id' });
        }
        await WireGuard.removePortForwardById(clientId, ruleId);
        return { success: true };
      }))
      .delete('/api/wireguard/client/:clientId/port-forward/:index', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 403 });
        }
        const index = getRouterParam(event, 'index');
        const numIndex = Number(index);
        if (!Number.isInteger(numIndex) || numIndex < 0) {
          throw createError({ status: 400, message: 'Invalid index' });
        }
        await WireGuard.removePortForward(clientId, numIndex);
        return { success: true };
      }))
      .put('/api/wireguard/client/:clientId/port-forward/id/:ruleId', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 403 });
        }
        const ruleId = getRouterParam(event, 'ruleId');
        if (!Util.isValidRuleId(ruleId)) {
          throw createError({ status: 400, message: 'Invalid rule id' });
        }
        const { proto, extPort, intPort } = parsePortForwardBody(await readBodyLimited(event));
        await WireGuard.updatePortForwardById(clientId, ruleId, proto, extPort, intPort);
        return { success: true };
      }))
      .put('/api/wireguard/client/:clientId/port-forward/:index', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        const index = getRouterParam(event, 'index');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 403 });
        }
        const numIndex = Number(index);
        if (!Number.isInteger(numIndex) || numIndex < 0) {
          throw createError({ status: 400, message: 'Invalid index' });
        }
        const { proto, extPort, intPort } = parsePortForwardBody(await readBodyLimited(event));
        await WireGuard.updatePortForward(clientId, numIndex, proto, extPort, intPort);
        return { success: true };
      }))
      .get('/api/wireguard/client/:clientId/port-forward/:index/probe', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 403 });
        }
        // Accepts a stable rule id or a legacy numeric index.
        const rule = getRouterParam(event, 'index');
        if (!/^\d+$/.test(rule) && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(rule)) {
          throw createError({ status: 400, message: 'Invalid rule id or index' });
        }
        return WireGuard.probePortForward({ clientId, rule });
      }))
      .get('/api/wireguard/server-config', defineEventHandler(async () => {
        return WireGuard.getServerConfig();
      }))
      .put('/api/wireguard/server-config', defineEventHandler(async (event) => {
        const body = await readBodyLimited(event);
        const result = await WireGuard.updateServerConfig(body);
        return result;
      }))
      .post('/api/wireguard/client/:clientId/token', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 403 });
        }
        // The plaintext token is returned exactly once and never stored.
        return WireGuard.issueClientToken({ clientId });
      }))
      .delete('/api/wireguard/client/:clientId/token', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 403 });
        }
        return WireGuard.revokeClientToken({ clientId });
      }))
      .get('/api/wireguard/users', defineEventHandler(() => {
        return WireGuard.getUsers();
      }))
      .post('/api/wireguard/users', defineEventHandler(async (event) => {
        const { name, canCreate } = await readBodyLimited(event);
        // The plaintext code is returned exactly once and never stored.
        return WireGuard.createUser({ name, canCreate });
      }))
      .put('/api/wireguard/users/:userId', defineEventHandler(async (event) => {
        const { name, canCreate } = await readBodyLimited(event);
        return WireGuard.updateUser({ userId: getRouterParam(event, 'userId'), name, canCreate });
      }))
      .delete('/api/wireguard/users/:userId', defineEventHandler((event) => {
        return WireGuard.deleteUser({ userId: getRouterParam(event, 'userId') });
      }))
      .post('/api/wireguard/users/:userId/code', defineEventHandler((event) => {
        return WireGuard.rotateUserCode({ userId: getRouterParam(event, 'userId') });
      }))
      .put('/api/wireguard/client/:clientId/owner', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 403 });
        }
        const { userId } = await readBodyLimited(event);
        if (userId !== null && typeof userId !== 'string') {
          throw createError({ status: 400, message: 'userId must be a string or null' });
        }
        return WireGuard.setClientOwner({ clientId, userId });
      }))
      .put('/api/wireguard/client/:clientId/self-manage-ports', defineEventHandler(async (event) => {
        const clientId = getRouterParam(event, 'clientId');
        if (clientId === '__proto__' || clientId === 'constructor' || clientId === 'prototype') {
          throw createError({ status: 403 });
        }
        const { enabled } = await readBodyLimited(event);
        if (typeof enabled !== 'boolean') {
          throw createError({ status: 400, message: 'enabled must be a boolean' });
        }
        return WireGuard.setClientSelfManagePorts({ clientId, enabled });
      }))
      .get('/api/wireguard/webhook-config', defineEventHandler(async () => {
        return WireGuard.getWebhookConfig();
      }))
      .put('/api/wireguard/webhook-config', defineEventHandler(async (event) => {
        const { url, secret } = await readBodyLimited(event);
        return WireGuard.setWebhookConfig({ url, secret });
      }))
      // Traffic dashboard (Plex-style panels, network-dashboard realtime).
      // Admin-only: mounted under /api/wireguard so the session/Basic-auth
      // gate above applies. Peer tokens never reach these routes.
      .get('/api/traffic/realtime', defineEventHandler(async () => {
        TrafficStats.start();
        return TrafficStats.getRealtime();
      }))
      .get('/api/traffic/history', defineEventHandler(async (event) => {
        TrafficStats.start();
        const url = new URL(event.node.req.url, 'http://localhost');
        const range = url.searchParams.get('range') || '2m';
        if (!['2m', '1h', '24h', '30d'].includes(range)) {
          throw createError({ status: 400, message: 'Invalid range' });
        }
        return TrafficStats.getHistory(range);
      }))
      .get('/api/traffic/summary', defineEventHandler(async () => {
        TrafficStats.start();
        return TrafficStats.getSummary();
      }));

    const safePathJoin = (base, target) => {
      // Manage web root (edge case)
      if (target === '/') {
        return `${base}${sep}`;
      }

      // Prepend './' to prevent absolute paths
      const targetPath = `.${sep}${target}`;

      // Resolve the absolute path
      const resolvedPath = resolve(base, targetPath);

      // Check if resolvedPath is a subpath of base
      if (resolvedPath.startsWith(`${base}${sep}`)) {
        return resolvedPath;
      }

      throw createError({
        status: 400,
        message: 'Bad Request',
      });
    };

    // backup_restore
    const router3 = createRouter();
    app.use(router3);

    router3
      .get('/api/wireguard/backup', defineEventHandler(async (event) => {
        const config = await WireGuard.backupConfiguration();
        setHeader(event, 'Content-Disposition', 'attachment; filename="wg0.json"');
        setHeader(event, 'Content-Type', 'application/json');
        return config;
      }))
      .put('/api/wireguard/restore', defineEventHandler(async (event) => {
        const { file } = await readBodyLimited(event);
        await WireGuard.restoreConfiguration(file);
        return { success: true };
      }));

    // Static assets
    const publicDir = resolve(__dirname, '../www');
    app.use(
      defineEventHandler((event) => {
        return serveStatic(event, {
          getContents: (id) => {
            return readFile(safePathJoin(publicDir, id));
          },
          getMeta: async (id) => {
            const filePath = safePathJoin(publicDir, id);

            const stats = await stat(filePath).catch(() => {});
            if (!stats || !stats.isFile()) {
              return;
            }

            if (id.endsWith('.html')) setHeader(event, 'Content-Type', 'text/html');
            if (id.endsWith('.js')) setHeader(event, 'Content-Type', 'application/javascript');
            if (id.endsWith('.json')) setHeader(event, 'Content-Type', 'application/json');
            if (id.endsWith('.css')) setHeader(event, 'Content-Type', 'text/css');
            if (id.endsWith('.png')) setHeader(event, 'Content-Type', 'image/png');
            if (id.endsWith('.woff2')) setHeader(event, 'Content-Type', 'font/woff2');

            return {
              size: stats.size,
              mtime: stats.mtimeMs,
            };
          },
        });
      }),
    );

    this.server = createServer(toNodeListener(app));
    this.server.listen(port, host);
    debug(`Listening on http://${host}:${port}`);
  }

};
