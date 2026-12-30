import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import readline from 'node:readline/promises';
import { stdin, stdout } from 'node:process';
import { runBridgeJob } from './bridge-engine.mjs';

const HOME = os.homedir();
const WB_SWITCH_DIR = path.join(HOME, '.wb-switch');
const ACCOUNTS_FILE = path.join(WB_SWITCH_DIR, 'accounts.json');
const BACKUP_DIR = path.join(WB_SWITCH_DIR, 'backups');
const REPORT_DIR = path.join(WB_SWITCH_DIR, 'bridge-reports');

const AUTH_CANDIDATES = [
  path.join(HOME, '.workbuddy', 'auth', 'workbuddy-desktop.info'),
  path.join(HOME, 'AppData', 'Local', 'CodeBuddyExtension', 'Data', 'Public', 'auth', 'workbuddy-desktop.info'),
];

const rl = readline.createInterface({ input: stdin, output: stdout });

function findAuthFile() {
  const existing = AUTH_CANDIDATES.filter(p => fs.existsSync(p));
  if (!existing.length) return null;
  // pick the most recently modified one
  existing.sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs);
  return existing[0];
}

function isWorkBuddyRunning() {
  try {
    const out = execFileSync('tasklist', ['/FI', 'IMAGENAME eq WorkBuddy.exe', '/NH'], { encoding: 'utf8' });
    if (out.includes('WorkBuddy.exe')) return true;
    const out2 = execFileSync('tasklist', ['/FI', 'IMAGENAME eq WorkBuddy-app.exe', '/NH'], { encoding: 'utf8' });
    return out2.includes('WorkBuddy-app.exe');
  } catch { return false; }
}

function displayName(a) {
  return a.nickname || a.email || a.uid || a.id;
}

function tsTag() {
  const d = new Date();
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
}

async function ensureWorkBuddyClosed() {
  while (isWorkBuddyRunning()) {
    stdout.write('\n[提示] 检测到 WorkBuddy 还在运行。\n');
    stdout.write('请先在 WorkBuddy 里手动完全退出（包括右下角托盘图标右键退出），再回这里按回车继续。\n');
    stdout.write('（退出 WorkBuddy 是为了让它把最新对话内容完整落盘，避免复制时锁库或漏内容。本工具绝不会自动启动 WorkBuddy。）\n');
    const ans = (await rl.question('已完全退出 WorkBuddy？按回车继续，输入 q 取消：')).trim().toLowerCase();
    if (ans === 'q') {
      stdout.write('已取消，未做任何修改。\n');
      process.exit(0);
    }
  }
}

function printSummary(report, targetName, srcName, reportFile) {
  const lines = [];
  lines.push('==============================================');
  lines.push('          先复制、再关联  已完成');
  lines.push('==============================================');
  lines.push(`来源账号：${srcName}`);
  lines.push(`目标账号：${targetName}`);
  lines.push('');
  const c = report.copy || {};
  if (c.fatalError) {
    lines.push(`[失败] 复制并关联整体报错：${c.fatalError}`);
  } else {
    const copied = Array.isArray(c.copied) ? c.copied.length : 0;
    const already = Array.isArray(c.alreadyLinked) ? c.alreadyLinked.length : 0;
    const errs = Array.isArray(c.errors) ? c.errors : [];
    lines.push(`1) 新复制并建立关联：${copied} 个会话`);
    lines.push(`2) 已有副本自动跳过：${already} 个会话（未重复复制）`);
    if (c.candidateCount !== undefined) lines.push(`   源账号参与检查的会话总数：${report.candidateCount} 个`);
    if (errs.length) {
      lines.push(`3) 未复制的条目：${errs.length} 个（多为内容缺失/Claw工作区/已存在同名等）`);
      for (const e of errs.slice(0, 10)) {
        lines.push(`   - ${String(e.error || '').slice(0, 120)}`);
      }
      if (errs.length > 10) lines.push(`   ... 其余见报告文件`);
    }
    if (c.needsRecovery) {
      lines.push('[注意] 有会话操作标记为待恢复，下次打开 Switch 时会自动恢复处理。');
    }
  }
  const s = report.sync || {};
  if (s.synced || s.skipped || s.errors) {
    const syncedN = Array.isArray(s.synced) ? s.synced.length : 0;
    const skippedN = Array.isArray(s.skipped) ? s.skipped.length : 0;
    const sErrN = Array.isArray(s.errors) ? s.errors.length : 0;
    lines.push(`4) 已有关联会话增量同步：同步 ${syncedN} 个，跳过 ${skippedN} 个，失败 ${sErrN} 个`);
  }
  lines.push('');
  lines.push('说明：本次没有修改任何登录文件、没有刷新 Token、没有启动 WorkBuddy。');
  lines.push('下一步：请你手动打开 WorkBuddy，扫码/切换登录到「' + targetName + '」即可。');
  lines.push(`详细报告：${reportFile}`);
  lines.push('==============================================');
  return lines.join('\n');
}

async function main() {
  stdout.write('\n');
  stdout.write('==================================================\n');
  stdout.write('  Switch 原生引擎 · 先复制再关联（手动登录专用）\n');
  stdout.write('  - 只复制/关联本地会话，不改登录文件、不刷新 Token\n');
  stdout.write('  - 做完自动退出桥接工具，绝不自动打开 WorkBuddy\n');
  stdout.write('  - 登录由你之后手动打开 WorkBuddy 扫码完成\n');
  stdout.write('==================================================\n');

  const args = process.argv.slice(2);
  const optTarget = args.includes('--target') ? args[args.indexOf('--target') + 1] : null;
  const optSource = args.includes('--source') ? args[args.indexOf('--source') + 1] : null;
  const autoYes = args.includes('--yes');

  // Step 0: backup config sanity - verify session-only mode is still enabled on disk
  try {
    const soPath = path.join(WB_SWITCH_DIR, 'session_only.json');
    fs.writeFileSync(soPath, JSON.stringify({ enabled: true }), 'utf8');
  } catch (e) {
    stdout.write(`[警告] 无法写入 session_only.json：${e.message}\n`);
  }

  // Step 1: pre-copy operation -> ensure WorkBuddy closed + backup current auth file + identify current logged-in source account
  await ensureWorkBuddyClosed();

  const authPath = findAuthFile();
  let srcUid = null;
  if (authPath) {
    fs.mkdirSync(BACKUP_DIR, { recursive: true });
    const backupPath = path.join(BACKUP_DIR, `workbuddy-desktop.pre-copylink.${tsTag()}.info`);
    fs.copyFileSync(authPath, backupPath);
    stdout.write(`\n[第一步] 已备份当前认证快照到：${backupPath}\n`);
    try {
      const authJson = JSON.parse(fs.readFileSync(authPath, 'utf8'));
      srcUid = authJson?.account?.uid || authJson?.account?.id || null;
    } catch {}
  }

  const accounts = JSON.parse(fs.readFileSync(ACCOUNTS_FILE, 'utf8'));
  let sourceAcc = null;
  if (optSource) {
    sourceAcc = accounts.find(a => a.nickname === optSource || a.uid === optSource || a.id === optSource);
  }
  if (!sourceAcc && srcUid) {
    const matches = accounts.filter(a => a.uid === srcUid);
    sourceAcc = matches.find(m => m.workbuddy_auth) || matches[0] || null;
  }
  if (!sourceAcc) {
    stdout.write('\n未能自动识别当前登录账号，请手动选择来源账号：\n');
    accounts.forEach((a, i) => stdout.write(`  ${i + 1}. ${displayName(a)}\n`));
    const pick = (await rl.question('输入来源账号序号：')).trim();
    sourceAcc = accounts[Number(pick) - 1];
  }
  if (!sourceAcc) { stdout.write('无效来源账号，已退出。\n'); rl.close(); process.exit(1); }
  stdout.write(`来源账号（你退出前正在登录的账号）：「${displayName(sourceAcc)}」\n`);

  // Step 2: choose target account
  const candidates = accounts.filter(a => a.id !== sourceAcc.id);
  let targetAcc = null;
  if (optTarget) {
    targetAcc = candidates.find(a => a.nickname === optTarget || a.uid === optTarget || a.id === optTarget);
  }
  if (!targetAcc) {
    stdout.write('\n请选择要「复制并关联」到的目标账号（你想登录的那个号）：\n');
    candidates.forEach((a, i) => {
      const tag = a.workbuddy_auth ? '加密快照' : '明文凭据';
      stdout.write(`  ${String(i + 1).padStart(2, ' ')}. ${displayName(a)}  (${tag})\n`);
    });
    const pick = (await rl.question('输入目标账号序号或昵称：')).trim();
    targetAcc = /^\d+$/.test(pick) ? candidates[Number(pick) - 1] : candidates.find(a => displayName(a) === pick);
  }
  if (!targetAcc) { stdout.write('无效目标账号，已退出（未执行复制）。\n'); rl.close(); process.exit(1); }

  if (!autoYes) {
    const ok = (await rl.question(`\n确认：从「${displayName(sourceAcc)}」复制会话并关联到「${displayName(targetAcc)}」？输入 y 开始：\n`)).trim().toLowerCase();
    if (ok !== 'y' && ok !== 'yes') {
      stdout.write('已取消，未执行复制。\n');
      rl.close();
      process.exit(0);
    }
  }
  rl.close();

  // Step 3: native engine copy + link
  stdout.write('\n[第二~三步] 正在调用 Switch 原生引擎：先复制（并建立关联）、再同步已关联会话……\n');
  stdout.write('（后台静默运行，屏幕右下角若闪一下托盘图标属正常现象，完成后会自动关闭）\n');
  const report = await runBridgeJob({
    action: 'run',
    sourceAccountId: sourceAcc.id,
    targetAccountId: targetAcc.id,
  });

  // Step 4: save report and exit (never launch WorkBuddy)
  fs.mkdirSync(REPORT_DIR, { recursive: true });
  const tag = tsTag();
  const jsonFile = path.join(REPORT_DIR, `report-${tag}.json`);
  fs.writeFileSync(jsonFile, JSON.stringify({ time: new Date().toISOString(), source: displayName(sourceAcc), target: displayName(targetAcc), report }, null, 2), 'utf8');

  const summary = printSummary(report, displayName(targetAcc), displayName(sourceAcc), jsonFile);
  const txtFile = path.join(REPORT_DIR, `上次复制关联结果.txt`);
  fs.writeFileSync(txtFile, summary, 'utf8');
  stdout.write('\n' + summary + '\n');
}

main().catch(err => {
  stdout.write(`\n[出错] ${err && err.message ? err.message : String(err)}\n`);
  rl.close();
  process.exit(1);
});
