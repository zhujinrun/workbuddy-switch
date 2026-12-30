#!/usr/bin/env node
/**
 * Build an isolated bridge EXE copy of WorkBuddy Switch (zhujinrun/workbuddy-switch).
 *
 * What it does:
 * - Reads the local installed Switch exe (default %LOCALAPPDATA%\workbuddy-switch\wb-switch-rust.exe).
 * - Decompresses its embedded main frontend JS (brotli), appends a tiny local bridge hook.
 * - Writes a SEPARATE exe (default wb-switch-bridge.exe in the same folder) and NEVER modifies
 *   the original wb-switch-rust.exe. All original UI patches in your installed exe are preserved.
 *
 * The bridge hook ONLY activates when a local HTTP server on 127.0.0.1:47888 responds with
 * the magic token "wb-session-bridge-v1". Otherwise it exits and behaves like normal Switch.
 *
 * Compatibility: offsets below are verified for workbuddy-switch v0.1.67. Override via CLI flags
 * if needed: --src <path> --out <path> --table-off <hex> --slot-cap <bytes>
 */
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { execFileSync } = require('child_process');

function argVal(flag) {
  const i = process.argv.indexOf(flag);
  return i >= 0 ? process.argv[i + 1] : null;
}

const defaultDir = process.env.WB_SWITCH_DIR || path.join(process.env.LOCALAPPDATA || '', 'workbuddy-switch');
const SRC_EXE = argVal('--src') || path.join(defaultDir, 'wb-switch-rust.exe');
const OUT_EXE = argVal('--out') || path.join(defaultDir, 'wb-switch-bridge.exe');
const TABLE_LEN_OFF = argVal('--table-off') ? parseInt(argVal('--table-off'), 16) : 0x146ce68;
const SLOT_CAP = argVal('--slot-cap') ? Number(argVal('--slot-cap')) : 327037;
const WORK = __dirname;

const buf = fs.readFileSync(SRC_EXE);
// Auto-locate embedded main frontend asset path, e.g. /assets/index-xxxxxxxx.js
let markerOff = -1;
let marker = null;
for (const m of buf.toString('latin1').matchAll(/\/assets\/index-[A-Za-z0-9_-]{6,16}\.js/g)) {
  const s = m.index;
  const b = Buffer.from(m[0]);
  if (buf.subarray(s, s + b.length).equals(b)) { marker = b; markerOff = s; break; }
}
if (markerOff < 0 || !marker) throw new Error('未找到内嵌主脚本 /assets/index-*.js，无法定位资源槽位');
const dataOff = markerOff + marker.length;

const curLen = Number(buf.readBigUInt64LE(TABLE_LEN_OFF));
if (curLen <= 0 || curLen > SLOT_CAP) {
  throw new Error(`资源表长度字段校验失败（读到 ${curLen}），当前脚本仅默认适配 v0.1.67；可传 --table-off 与 --slot-cap 指定新版本的槽位参数`);
}
const js = zlib.brotliDecompressSync(buf.subarray(dataOff, dataOff + curLen)).toString('utf8');
if (!js.includes('copy_sessions_cross') || !js.includes('list_account_sessions')) {
  throw new Error('解压出的脚本不含预期的会话命令，请确认是 workbuddy-switch v0.1.67');
}
if (js.includes('__WB_SESSION_BRIDGE_HOOK__')) {
  throw new Error('源 EXE 已包含桥接 hook，请从未修改的原版 wb-switch-rust.exe 重新构建');
}

const hook = `
;(() => {
  if (window.__WB_SESSION_BRIDGE_HOOK__) return;
  window.__WB_SESSION_BRIDGE_HOOK__ = true;
  const BASE = "http://127.0.0.1:47888";
  const MAGIC = "wb-session-bridge-v1";
  function buildSyncSelections(groups) {
    const yd = (e) => (e.availableModes && e.availableModes.length > 0 ? e.availableModes[0] : null);
    const ph = (e) => e.archiveAction === "statusOnly";
    const Us = (e) => e.previewToken ? (yd(e) !== null || ph(e)) : false;
    const c6 = (e) => Us(e) && yd(e) === "fastForward";
    const ids = new Set(groups.filter(c6).map((g) => g.groupId));
    const out = [];
    for (const n of groups) {
      if (!ids.has(n.groupId) || !n.previewToken) continue;
      const r = yd(n);
      if (r) out.push({ groupId: n.groupId, previewToken: n.previewToken, mode: r });
      else if (ph(n)) out.push({ groupId: n.groupId, previewToken: n.previewToken, mode: "statusOnly" });
    }
    return out;
  }
  async function post(path, body) {
    const r = await fetch(BASE + path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    });
    return r.json();
  }
  async function processTarget(inv, sourceAccountId, sourceList, targetAccountId, dryRun) {
    const entry = { ok: true, targetAccountId };
    try {
      if (dryRun) {
        const pv = await inv("session_links_preview_cross", { sourceAccountId, targetAccountId });
        const groups = (pv && pv.groups) || [];
        entry.dryRun = true;
        entry.candidateCount = sourceList.length;
        entry.wouldSyncFastForward = buildSyncSelections(groups).length;
        entry.previewGroups = groups.length;
        return entry;
      }
      const copyReport = await inv("copy_sessions_cross", {
        sourceAccountId, targetAccountId, sessionIds: sourceList.map((s) => s.id)
      });
      entry.copy = copyReport;
      try {
        const pv = await inv("session_links_preview_cross", { sourceAccountId, targetAccountId });
        const groups = (pv && pv.groups) || [];
        const syncSelections = buildSyncSelections(groups);
        if (syncSelections.length > 0) {
          entry.sync = await inv("session_sync_cross", { sourceAccountId, targetAccountId, syncSelections });
        } else {
          entry.sync = { skipped: true, reason: "no_fastForward_groups", totalGroups: groups.length };
        }
      } catch (se) {
        entry.sync = { error: String(se && se.message ? se.message : se) };
      }
    } catch (te) {
      entry.ok = false;
      entry.error = String(te && te.stack ? te.stack : te);
    }
    return entry;
  }
  async function runBridge() {
    let tries = 0;
    while (!window.__TAURI_INTERNALS__ && tries < 150) {
      await new Promise((r) => setTimeout(r, 200));
      tries++;
    }
    if (!window.__TAURI_INTERNALS__) return;
    let job = null;
    try {
      const r = await fetch(BASE + "/ping", { method: "GET" });
      if (!r.ok) return;
      const p = await r.json();
      if (!p || p.magic !== MAGIC) return;
      job = await post("/take-job", { magic: MAGIC });
    } catch (_) { return; }
    if (!job || job.magic !== MAGIC) return;
    const inv = (cmd, args) => window.__TAURI_INTERNALS__.invoke(cmd, args);
    const out = { ok: false, action: job.action };
    try {
      const sourceAccountId = job.sourceAccountId;
      const targetIds = Array.isArray(job.targetAccountIds) && job.targetAccountIds.length
        ? job.targetAccountIds
        : (job.targetAccountId ? [job.targetAccountId] : []);
      if (job.action === "selftest" || job.action === "run") {
        const ls = await inv("list_account_sessions", { accountId: sourceAccountId, client: "workbuddy" });
        const arr = ls.sessions || ls || [];
        const sourceList = arr.filter((s) => s.hasHistory !== false);
        const results = [];
        for (const tid of targetIds) {
          results.push(await processTarget(inv, sourceAccountId, sourceList, tid, job.action === "selftest"));
        }
        out.ok = results.every((r) => r.ok);
        out.sessionOnly = await inv("get_session_only_mode");
        out.sourceCount = sourceList.length;
        out.totalCount = arr.length;
        out.results = results;
      } else {
        out.error = "unknown action: " + job.action;
      }
    } catch (err) {
      out.ok = false;
      out.fatalError = String(err && err.stack ? err.stack : err);
    }
    try { await post("/result", out); } catch (_) {}
  }
  setTimeout(() => { runBridge(); }, 800);
})();
`;

const outJs = js + '\n' + hook;
fs.writeFileSync(path.join(WORK, 'bridge-check.mjs'), outJs);
execFileSync(process.execPath, ['--check', path.join(WORK, 'bridge-check.mjs')], { stdio: 'inherit' });
fs.unlinkSync(path.join(WORK, 'bridge-check.mjs'));

const params = [
  { q: 11, lgwin: 22, mode: zlib.constants.BROTLI_MODE_TEXT },
  { q: 11, lgwin: 24, mode: zlib.constants.BROTLI_MODE_TEXT },
];
let best = null;
for (const p of params) {
  const opts = { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: p.q, [zlib.constants.BROTLI_PARAM_LGWIN]: p.lgwin, [zlib.constants.BROTLI_PARAM_MODE]: p.mode, [zlib.constants.BROTLI_PARAM_SIZE_HINT]: Buffer.byteLength(outJs, 'utf8') } };
  const comp = zlib.brotliCompressSync(Buffer.from(outJs, 'utf8'), opts);
  if (comp.length <= SLOT_CAP && (!best || comp.length < best.length)) best = comp;
}
if (!best) throw new Error('压缩后的脚本超出原槽位容量，请提高 Node 压缩参数或检查版本');

const out = Buffer.from(buf);
best.copy(out, dataOff);
out.fill(0, dataOff + best.length, dataOff + SLOT_CAP);
out.writeBigUInt64LE(BigInt(best.length), TABLE_LEN_OFF);
fs.writeFileSync(OUT_EXE, out);
console.log('已生成独立桥接副本（原文件未改动）：', OUT_EXE, '压缩大小:', best.length);
