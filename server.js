#!/usr/bin/env node
/*
 * RAUF SafeGuard relay server (zero dependencies, Node.js >= 14)
 * Run: node server/server.js   (default port 8080, override with PORT=xxxx)
 *
 * Pairing is explicit: target shows a 6-digit code, controller enters it,
 * target must tap Allow in the app, then both devices get a pairId.
 */
'use strict';

const http = require('http');
const crypto = require('crypto');
const { URL } = require('url');

const PORT = parseInt(process.env.PORT || '8080', 10);
const HOST = process.env.HOST || '0.0.0.0';
const MAX_BODY = 12 * 1024 * 1024; // 12 MB (base64 JPEG frames)

const devices = new Map();      // deviceId -> {deviceId, token, name, role, lastSeen}
const pairCodes = new Map();    // code -> {targetId, expires}
const pairRequests = new Map(); // targetId -> {controllerId, controllerName, code, ts}
const connectAttempts = new Map(); // controllerId -> {count, reset}
const connectIpFails = new Map();  // remote IP -> {count, reset}
const pairNotices = new Map();     // controllerId -> {status, ts} (denied / superseded)
const pairs = new Map();        // pairId -> pair object

function now() { return Date.now(); }
function log() { console.log(new Date().toISOString(), ...arguments); }

function pairForDevice(deviceId) {
  for (const p of pairs.values()) {
    if (p.active && (p.targetId === deviceId || p.controllerId === deviceId)) return p;
  }
  return null;
}

function getPairFromReq(url, body) {
  const pairId = (url && url.searchParams.get('pairId')) || (body && body.pairId) || '';
  const p = pairs.get(pairId);
  return p || null;
}

function authDevice(deviceId, token) {
  if (!deviceId || !token) return null;
  const d = devices.get(deviceId);
  if (!d || d.token !== token) return null;
  return d;
}

function json(res, code, obj) {
  const data = Buffer.from(JSON.stringify(obj));
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': data.length,
    'Cache-Control': 'no-store',
  });
  res.end(data);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new Error('body too large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch (e) {
        reject(new Error('invalid json'));
      }
    });
    req.on('error', reject);
  });
}

function cleanCode(code) {
  return String(code || '').replace(/\D/g, '').slice(0, 6);
}

function newPairCode() {
  for (let i = 0; i < 50; i++) {
    const code = String(crypto.randomInt(100000, 1000000));
    if (!pairCodes.has(code)) return code;
  }
  throw new Error('could not allocate pairing code');
}

function publicPairState(p) {
  return {
    pairActive: p.active,
    copilot: false,
    targetId: p.targetId,
    controllerId: p.controllerId,
    targetName: (devices.get(p.targetId) || {}).name || p.targetName || 'Target',
    controllerName: (devices.get(p.controllerId) || {}).name || p.controllerName || 'Controller',
  };
}

function handleApi(req, res, url) {
  const path = url.pathname;
  const q = url.searchParams;

  if (req.method === 'GET' && path === '/api/ping') {
    return json(res, 200, { ok: true, name: 'RAUF SafeGuard relay', time: now(), uptimeSec: Math.round(process.uptime()) });
  }

  if (req.method === 'POST') {
    readBody(req).then((body) => {
      try {
        return handlePost(req, res, body, url);
      } catch (e) {
        log('POST error', path, e && e.message);
        return json(res, 500, { ok: false, error: 'server_error' });
      }
    }).catch((e) => {
      json(res, 400, { ok: false, error: e.message || 'bad_request' });
    });
    return;
  }

  if (req.method === 'GET') {
    return handleGet(req, res, url);
  }

  json(res, 404, { ok: false, error: 'not_found' });
}

function handlePost(req, res, body, url) {
  const path = url.pathname;

  if (path === '/api/register') {
    const deviceId = String(body.deviceId || '');
    const token = String(body.token || '');
    if (deviceId.length < 8 || token.length < 8) {
      return json(res, 400, { ok: false, error: 'bad_device_id' });
    }
    const existing = devices.get(deviceId);
    if (existing && existing.token !== token) {
      return json(res, 403, { ok: false, error: 'token_mismatch' });
    }
    const d = {
      deviceId, token,
      name: String(body.name || 'Phone').slice(0, 60),
      role: body.role === 'controller' ? 'controller' : 'target',
      lastSeen: now(),
    };
    devices.set(deviceId, d);
    return json(res, 200, { ok: true, deviceId, name: d.name });
  }

  // All other endpoints need valid device auth
  const dev = authDevice(String(body.deviceId || ''), String(body.token || ''));
  if (!dev) return json(res, 401, { ok: false, error: 'unauthorized' });
  dev.lastSeen = now();
  if (body.name) dev.name = String(body.name).slice(0, 60);

  if (path === '/api/pair/code') {
    if (dev.role !== 'target') return json(res, 400, { ok: false, error: 'not_target' });
    for (const [c, v] of pairCodes) if (v.targetId === dev.deviceId) pairCodes.delete(c);
    const oldReq = pairRequests.get(dev.deviceId);
    if (oldReq && oldReq.controllerId) pairNotices.set(oldReq.controllerId, { status: 'denied', ts: now() });
    pairRequests.delete(dev.deviceId);
    const code = newPairCode();
    const expires = now() + 10 * 60 * 1000;
    pairCodes.set(code, { targetId: dev.deviceId, expires });
    log('pair code generated for', dev.name, dev.deviceId.slice(0, 8));
    return json(res, 200, { ok: true, code, expiresIn: 600 });
  }

  if (path === '/api/pair/connect') {
    if (dev.role !== 'controller') return json(res, 400, { ok: false, error: 'not_controller' });
    const t = now();
    let attempt = connectAttempts.get(dev.deviceId);
    if (!attempt || attempt.reset < t) {
      attempt = { count: 0, reset: t + 60000 };
      connectAttempts.set(dev.deviceId, attempt);
    }
    if (attempt.count >= 15) return json(res, 429, { ok: false, error: 'too_many_attempts' });
    attempt.count += 1;
    const ip = String((req.socket && req.socket.remoteAddress) || 'unknown');
    let ipFails = connectIpFails.get(ip);
    if (!ipFails || ipFails.reset < t) {
      ipFails = { count: 0, reset: t + 60000 };
      connectIpFails.set(ip, ipFails);
    }
    if (ipFails.count >= 60) return json(res, 429, { ok: false, error: 'too_many_attempts' });
    const code = cleanCode(body.code);
    const entry = pairCodes.get(code);
    if (!entry || entry.expires < now()) {
      ipFails.count += 1;
      return json(res, 404, { ok: false, error: 'invalid_or_expired_code' });
    }
    ipFails.count += 1;
    const target = devices.get(entry.targetId);
    if (!target) return json(res, 404, { ok: false, error: 'target_missing' });
    pairRequests.set(entry.targetId, {
      controllerId: dev.deviceId,
      controllerName: dev.name,
      code,
      ts: now(),
    });
    log('pair request', dev.name, '->', target.name);
    return json(res, 200, { ok: true, status: 'pending', targetName: target.name });
  }

  if (path === '/api/pair/respond') {
    if (dev.role !== 'target') return json(res, 400, { ok: false, error: 'not_target' });
    const code = cleanCode(body.code);
    const reqEntry = pairRequests.get(dev.deviceId);
    if (!reqEntry || (code && reqEntry.code !== code)) {
      return json(res, 404, { ok: false, error: 'no_pending_request' });
    }
    if (!body.accept) {
      pairNotices.set(reqEntry.controllerId, { status: 'denied', ts: now() });
      pairRequests.delete(dev.deviceId);
      pairCodes.delete(reqEntry.code);
      log('pair denied by', dev.name);
      return json(res, 200, { ok: true, accepted: false });
    }
    const controller = devices.get(reqEntry.controllerId);
    if (!controller) return json(res, 404, { ok: false, error: 'controller_missing' });
    // remove any old active pair for either device
    for (const p of pairs.values()) {
      if (p.active && (p.targetId === dev.deviceId || p.controllerId === controller.deviceId || p.targetId === controller.deviceId || p.controllerId === dev.deviceId)) {
        p.active = false;
        p.endedAt = now();
      }
    }
    const pairId = crypto.randomBytes(12).toString('hex');
    const p = {
      pairId,
      targetId: dev.deviceId,
      controllerId: controller.deviceId,
      targetName: dev.name,
      controllerName: controller.name,
      createdAt: now(),
      active: true,
      cmdSeq: 0,
      commands: [],
      micSeq: 0,
      mic: [],
      eventSeq: 0,
      events: [],
      screenSeq: 0,
      screenFrame: null,
      cameraSeq: 0,
      cameraFrame: null,
      status: null,
      session: {},
      targetLastSeen: now(),
      controllerLastSeen: now(),
    };
    pairs.set(pairId, p);
    pairRequests.delete(dev.deviceId);
    pairCodes.delete(reqEntry.code);
    log('PAIRED', dev.name, '<->', controller.name, pairId.slice(0, 8));
    return json(res, 200, { ok: true, accepted: true, pairId, targetId: dev.deviceId, controllerId: controller.deviceId, targetName: dev.name, controllerName: controller.name });
  }

  if (path === '/api/pair/unpair') {
    const p = getPairFromReq(url, body);
    if (!p) return json(res, 404, { ok: false, error: 'pair_not_found' });
    if (p.targetId !== dev.deviceId && p.controllerId !== dev.deviceId) {
      return json(res, 403, { ok: false, error: 'not_in_pair' });
    }
    p.active = false;
    p.endedAt = now();
    p.commands = [];
    p.screenFrame = null;
    p.cameraFrame = null;
    p.mic = [];
    p.session = {};
    log('UNPAIRED', p.pairId.slice(0, 8), 'by', dev.name);
    return json(res, 200, { ok: true });
  }

  if (path === '/api/command') {
    const p = getPairFromReq(url, body);
    if (!p) return json(res, 404, { ok: false, error: 'pair_not_found' });
    if (p.controllerId !== dev.deviceId) return json(res, 403, { ok: false, error: 'not_controller' });
    if (!p.active) return json(res, 409, { ok: false, error: 'pair_ended' });
    const cmd = {
      seq: ++p.cmdSeq,
      type: String(body.type || ''),
      payload: body.payload || {},
      ts: now(),
    };
    p.commands.push(cmd);
    if (p.commands.length > 200) p.commands.splice(0, p.commands.length - 200);
    return json(res, 200, { ok: true, seq: cmd.seq });
  }

  if (path === '/api/target/update') {
    const p = getPairFromReq(url, body);
    if (!p) return json(res, 404, { ok: false, error: 'pair_not_found' });
    if (p.targetId !== dev.deviceId) return json(res, 403, { ok: false, error: 'not_target' });
    p.targetLastSeen = now();
    if (!p.active) return json(res, 200, { ok: true, pairActive: false });
    const type = String(body.type || '');
    const payload = body.payload || {};
    const sessionLive = !!(p.session && p.session.active);
    if ((type === 'screen_frame' || type === 'camera_frame' || type === 'mic') && !sessionLive) {
      // Late uploads after a session ended are dropped, never stored.
      return json(res, 200, { ok: true, pairActive: true, dropped: 'no_active_session' });
    }
    if (type === 'status') {
      p.status = { ...payload, ts: now() };
    } else if (type === 'session') {
      const wasActive = !!(p.session && p.session.active);
      const nowActive = !!(payload && payload.active);
      if (wasActive !== nowActive) {
        // Never carry media from an old/ended session into a new one.
        p.screenFrame = null;
        p.cameraFrame = null;
        p.mic = [];
      }
      p.session = payload || {};
    } else if (type === 'screen_frame') {
      if (payload.data) {
        p.screenSeq += 1;
        p.screenFrame = { seq: p.screenSeq, data: payload.data, ts: now() };
      }
    } else if (type === 'camera_frame') {
      if (payload.data) {
        p.cameraSeq += 1;
        p.cameraFrame = { seq: p.cameraSeq, data: payload.data, ts: now(), facing: payload.facing || 'front' };
      }
    } else if (type === 'mic') {
      if (payload.data) {
        p.micSeq += 1;
        p.mic.push({ seq: p.micSeq, data: payload.data, rate: payload.rate || 16000, ts: now() });
        if (p.mic.length > 40) p.mic.splice(0, p.mic.length - 40);
      }
    } else if (type === 'event') {
      p.eventSeq += 1;
      p.events.push({ seq: p.eventSeq, message: String(payload.message || ''), level: String(payload.level || 'info'), ts: now() });
      if (p.events.length > 100) p.events.splice(0, p.events.length - 100);
    } else if (type === 'clear_frames') {
      p.screenFrame = null;
      p.cameraFrame = null;
    }
    return json(res, 200, { ok: true });
  }

  return json(res, 404, { ok: false, error: 'not_found' });
}

function handleGet(req, res, url) {
  const path = url.pathname;
  const q = url.searchParams;
  const dev = authDevice(q.get('deviceId'), q.get('token'));
  if (!dev) return json(res, 401, { ok: false, error: 'unauthorized' });
  dev.lastSeen = now();

  if (path === '/api/pair/wait') {
    if (dev.role !== 'target') return json(res, 400, { ok: false, error: 'not_target' });
    const active = pairForDevice(dev.deviceId);
    if (active && active.targetId === dev.deviceId) {
      return json(res, 200, {
        ok: true,
        paired: true,
        pairId: active.pairId,
        controllerId: active.controllerId,
        controllerName: (devices.get(active.controllerId) || {}).name || active.controllerName || 'Controller',
      });
    }
    const r = pairRequests.get(dev.deviceId);
    if (r) {
      return json(res, 200, {
        ok: true,
        hasCode: true,
        request: {
          controllerId: r.controllerId,
          controllerName: r.controllerName,
          code: r.code,
        },
      });
    }
    // hasCode=false tells the app that its displayed code is no longer valid on this
    // server instance (e.g. the relay restarted), so the target auto-creates a new one.
    let hasCode = false;
    for (const v of pairCodes.values()) {
      if (v.targetId === dev.deviceId && v.expires > now()) { hasCode = true; break; }
    }
    return json(res, 200, { ok: true, request: null, hasCode });
  }

  if (path === '/api/pair/status') {
    if (dev.role !== 'controller') return json(res, 400, { ok: false, error: 'not_controller' });
    // Idempotent: even if a previous response was lost, the controller still
    // learns about its active pair instead of waiting forever.
    const p = pairForDevice(dev.deviceId);
    if (p && p.controllerId === dev.deviceId) {
      return json(res, 200, {
        ok: true,
        status: 'paired',
        pairId: p.pairId,
        targetId: p.targetId,
        targetName: (devices.get(p.targetId) || {}).name || p.targetName,
      });
    }
    const notice = pairNotices.get(dev.deviceId);
    if (notice) {
      pairNotices.delete(dev.deviceId);
      if (now() - notice.ts < 2 * 60 * 1000) {
        return json(res, 200, { ok: true, status: notice.status || 'denied' });
      }
    }
    // No active pair, no notice: report 'pending' only while this controller really has
    // a live pairing request. Otherwise 'none' (e.g. the request was lost on a restart).
    let hasPending = false;
    for (const r of pairRequests.values()) {
      if (r.controllerId === dev.deviceId) { hasPending = true; break; }
    }
    return json(res, 200, { ok: true, status: hasPending ? 'pending' : 'none' });
  }

  if (path === '/api/target/poll') {
    const p = getPairFromReq(url, null);
    if (!p) return json(res, 404, { ok: false, error: 'pair_not_found' });
    if (p.targetId !== dev.deviceId) return json(res, 403, { ok: false, error: 'not_target' });
    p.targetLastSeen = now();
    const after = parseInt(q.get('afterCmd') || '0', 10) || 0;
    if (!p.active) {
      return json(res, 200, { ok: true, pairActive: false, commands: [] });
    }
    const cmds = p.commands.filter((c) => c.seq > after);
    return json(res, 200, {
      ok: true,
      pairActive: true,
      commands: cmds,
      controllerId: p.controllerId,
      controllerName: (devices.get(p.controllerId) || {}).name || p.controllerName || 'Controller',
    });
  }

  if (path === '/api/controller/poll') {
    const p = getPairFromReq(url, null);
    if (!p) return json(res, 404, { ok: false, error: 'pair_not_found' });
    if (p.controllerId !== dev.deviceId) return json(res, 403, { ok: false, error: 'not_controller' });
    p.controllerLastSeen = now();
    if (!p.active) {
      return json(res, 200, { ok: true, pairActive: false });
    }
    const afterMic = parseInt(q.get('afterMic') || '0', 10) || 0;
    const afterEvent = parseInt(q.get('afterEvent') || '0', 10) || 0;
    const afterScreen = parseInt(q.get('afterScreen') || '0', 10) || 0;
    const afterCamera = parseInt(q.get('afterCamera') || '0', 10) || 0;
    return json(res, 200, {
      ok: true,
      pairActive: true,
      online: (now() - p.targetLastSeen) < 15000,
      targetId: p.targetId,
      targetName: (devices.get(p.targetId) || {}).name || p.targetName,
      status: p.status,
      session: p.session,
      screen: (p.screenFrame && p.screenFrame.seq > afterScreen) ? p.screenFrame : null,
      camera: (p.cameraFrame && p.cameraFrame.seq > afterCamera) ? p.cameraFrame : null,
      mic: p.mic.filter((m) => m.seq > afterMic),
      events: p.events.filter((e) => e.seq > afterEvent),
      micSeq: p.micSeq,
      eventSeq: p.eventSeq,
      screenSeq: p.screenSeq,
      cameraSeq: p.cameraSeq,
    });
  }

  return json(res, 404, { ok: false, error: 'not_found' });
}

// periodic cleanup of expired codes / stale pairs
setInterval(() => {
  const t = now();
  for (const [code, v] of pairCodes) if (v.expires < t) pairCodes.delete(code);
  for (const [id, r] of pairRequests) if (t - r.ts > 10 * 60 * 1000) pairRequests.delete(id);
  for (const [id, a] of connectAttempts) if (a.reset < t) connectAttempts.delete(id);
  for (const [id, a] of connectIpFails) if (a.reset < t) connectIpFails.delete(id);
  for (const [id, n] of pairNotices) if (t - n.ts > 2 * 60 * 1000) pairNotices.delete(id);
  for (const [id, p] of pairs) {
    if (!p.active && t - (p.endedAt || p.createdAt) > 30 * 60 * 1000) pairs.delete(id);
  }
}, 60000).unref();

const server = http.createServer((req, res) => {
  try {
    const url = new URL(req.url, 'http://' + (req.headers.host || 'localhost'));
    if (url.pathname.startsWith('/api/')) {
      handleApi(req, res, url);
    } else if (url.pathname === '/' || url.pathname === '/health') {
      json(res, 200, { ok: true, name: 'RAUF SafeGuard relay', devices: devices.size, pairs: pairs.size });
    } else {
      json(res, 404, { ok: false, error: 'not_found' });
    }
  } catch (e) {
    log('request error', e && e.stack || e);
    try { json(res, 500, { ok: false, error: 'server_error' }); } catch (_) {}
  }
});

server.listen(PORT, HOST, () => {
  log(`RAUF SafeGuard relay listening on http://${HOST}:${PORT}`);
});
