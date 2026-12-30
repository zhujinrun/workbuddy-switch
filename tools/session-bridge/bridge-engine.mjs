import http from 'node:http';
import { spawn, execFileSync } from 'node:child_process';
import path from 'node:path';

const MAGIC = 'wb-session-bridge-v1';
export { MAGIC };
const PORT = Number(process.env.WB_SESSION_BRIDGE_PORT || 47888);

function defaultBridgeExe() {
  if (process.env.WB_BRIDGE_EXE) return process.env.WB_BRIDGE_EXE;
  const localAppData = process.env.LOCALAPPDATA || path.join(process.env.USERPROFILE || '', 'AppData', 'Local');
  return path.join(localAppData, 'workbuddy-switch', 'wb-switch-bridge.exe');
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

export async function isBridgeServerRunning() {
  try {
    const r = await fetch(`http://127.0.0.1:${PORT}/ping`);
    const j = await r.json();
    return j && j.magic === MAGIC;
  } catch { return false; }
}

/**
 * Runs Switch's own native Tauri engine commands through an isolated bridge EXE copy.
 * Safety guarantees of a bridge job:
 * - Never writes workbuddy-desktop.info (login file is only read/backed up by caller).
 * - Never calls token refresh endpoints or keepalive loops (session_only mode is enforced).
 * - Never launches WorkBuddy; the caller decides when and how to log in manually.
 */
export async function runBridgeJob(job, { timeoutMs = 20 * 60 * 1000 } = {}) {
  if (await isBridgeServerRunning()) {
    throw new Error(`端口 ${PORT} 已被另一个桥接服务占用，请稍后再试`);
  }
  // Clean up leftover bridge instances and close normal Switch GUI (single-instance lock).
  for (const img of ['wb-switch-bridge.exe', 'wb-switch-rust.exe']) {
    try {
      execFileSync('taskkill', ['/IM', img, '/T', '/F'], { stdio: 'ignore' });
    } catch {}
  }
  await sleep(800);

  let resultResolve, resultReject;
  const resultPromise = new Promise((res, rej) => { resultResolve = res; resultReject = rej; });

  const server = http.createServer((req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', '*');
    res.setHeader('Access-Control-Allow-Private-Network', 'true');
    if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }

    if (req.method === 'GET' && req.url === '/ping') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ magic: MAGIC }));
      return;
    }
    if (req.method === 'POST' && req.url === '/take-job') {
      let body = '';
      req.on('data', c => { body += c; });
      req.on('end', () => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ magic: MAGIC, ...job }));
      });
      return;
    }
    if (req.method === 'POST' && req.url === '/result') {
      let body = '';
      req.on('data', c => { body += c; });
      req.on('end', () => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        try { resultResolve(JSON.parse(body)); } catch (e) { resultReject(e); }
      });
      return;
    }
    res.writeHead(404); res.end();
  });

  await new Promise((res, rej) => {
    server.once('error', rej);
    server.listen(PORT, '127.0.0.1', res);
  });

  const EXE = defaultBridgeExe();
  const child = spawn(EXE, ['--hidden'], {
    stdio: 'ignore',
    detached: false,
    cwd: path.dirname(EXE),
  });

  let timer;
  try {
    const timeoutPromise = new Promise((_, rej) => {
      timer = setTimeout(() => rej(new Error(`桥接超时（${Math.round(timeoutMs / 60000)} 分钟）未返回结果`)), timeoutMs);
    });
    return await Promise.race([resultPromise, timeoutPromise]);
  } finally {
    clearTimeout(timer);
    try { server.close(); } catch {}
    try {
      execFileSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
    } catch {}
    try {
      execFileSync('taskkill', ['/IM', 'wb-switch-bridge.exe', '/T', '/F'], { stdio: 'ignore' });
    } catch {}
  }
}
