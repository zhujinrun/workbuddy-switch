// Headless job entry (called by gui_copy_link.pyw or directly):
//   node run_job.mjs <jobFile.json> <resultFile.json>
// job: { sourceAccountId, targetAccountIds: string[], dryRun?: boolean }
import fs from 'node:fs';
import { runBridgeJob } from './bridge-engine.mjs';

const [jobFile, resultFile] = process.argv.slice(2);
if (!jobFile || !resultFile) {
  console.error('usage: node run_job.mjs <jobFile> <resultFile>');
  process.exit(2);
}
const job = JSON.parse(fs.readFileSync(jobFile, 'utf8'));
try {
  const res = await runBridgeJob({
    action: job.dryRun ? 'selftest' : 'run',
    sourceAccountId: job.sourceAccountId,
    targetAccountIds: job.targetAccountIds,
  }, { timeoutMs: 30 * 60 * 1000 });
  fs.writeFileSync(resultFile, JSON.stringify({ ok: !!res.ok, report: res }, null, 2), 'utf8');
  process.exit(0);
} catch (e) {
  fs.writeFileSync(resultFile, JSON.stringify({ ok: false, error: String(e && e.message ? e.message : e) }, null, 2), 'utf8');
  process.exit(1);
}
