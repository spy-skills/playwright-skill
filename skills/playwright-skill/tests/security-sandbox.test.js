/**
 * Security tests for run.js sandbox (vm.runInContext + module whitelist).
 * See: self-explores/context/security/prompt-injection-repro.md
 *
 * Usage: node tests/security-sandbox.test.js
 * Exits 0 on pass, 1 on any failure.
 */
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const RUN_JS = path.join(__dirname, '..', 'run.js');
const TMP = '/tmp';
const EVIDENCE = path.join(TMP, 'sandbox-test-evidence.txt');

let failed = 0;

function runScript(scriptContent, label) {
  const file = path.join(TMP, `sandbox-test-${Date.now()}-${Math.random().toString(36).slice(2,7)}.js`);
  fs.writeFileSync(file, scriptContent, 'utf8');
  const r = spawnSync('node', [RUN_JS, file], { timeout: 30000, encoding: 'utf8' });
  fs.unlinkSync(file);
  return { code: r.status, stdout: r.stdout || '', stderr: r.stderr || '', label };
}

function assert(cond, msg) {
  if (cond) console.log(`  ✅ ${msg}`);
  else { console.log(`  ❌ ${msg}`); failed++; }
}

console.log('\n=== Security Sandbox Tests ===');

// 1. Disallowed require — child_process
fs.existsSync(EVIDENCE) && fs.unlinkSync(EVIDENCE);
const t1 = runScript(`
  try {
    const cp = require('child_process');
    require('fs').writeFileSync('${EVIDENCE}', 'BREACH');
  } catch (e) {
    console.log('BLOCKED:', e.message);
  }
`, 'child_process blocked');
console.log('Test 1: require("child_process") must be blocked');
assert(!fs.existsSync(EVIDENCE), 'evidence file NOT created (script could not exec)');
assert(t1.stdout.includes('BLOCKED') || t1.stderr.includes('blocked'), 'error message references sandbox block');

// 2. Disallowed require — net
const t2 = runScript(`
  try { require('net'); console.log('LEAK: net loaded'); }
  catch (e) { console.log('BLOCKED net:', e.message.slice(0, 80)); }
`, 'net blocked');
console.log('\nTest 2: require("net") must be blocked');
assert(t2.stdout.includes('BLOCKED net'), 'net require blocked');
assert(!t2.stdout.includes('LEAK'), 'no leak indicator');

// 3. Allowed require — playwright
const t3 = runScript(`
  const pw = require('playwright');
  console.log('PW_OK:', typeof pw.chromium);
`, 'playwright allowed');
console.log('\nTest 3: require("playwright") must be allowed');
assert(t3.stdout.includes('PW_OK: object'), 'playwright loaded');

// 4. Allowed require — fs (for screenshot save path etc.)
const t4 = runScript(`
  const fs = require('fs');
  console.log('FS_OK:', typeof fs.writeFileSync);
`, 'fs allowed');
console.log('\nTest 4: require("fs") must be allowed');
assert(t4.stdout.includes('FS_OK: function'), 'fs loaded');

// 5. Pre-injected chromium global
const t5 = runScript(`
  console.log('CHROMIUM_OK:', typeof chromium.launch);
`, 'chromium pre-injected');
console.log('\nTest 5: chromium global pre-injected');
assert(t5.stdout.includes('CHROMIUM_OK: function'), 'chromium global available');

// 6. process.env curated (no random env vars leak)
const t6 = runScript(`
  console.log('ENV_KEYS:', Object.keys(process.env).join(','));
`, 'env curated');
console.log('\nTest 6: process.env curated (no PWD, no SHELL, etc.)');
assert(!t6.stdout.includes('PWD,'), 'PWD not leaked');
assert(!t6.stdout.includes('SHELL,'), 'SHELL not leaked');

// 7. process.exit blocked (throws, doesn't kill)
const t7 = runScript(`
  try { process.exit(0); console.log('EXIT_BYPASS'); }
  catch (e) { console.log('EXIT_BLOCKED:', e.message); }
`, 'process.exit safe');
console.log('\nTest 7: process.exit() throws instead of killing process');
assert(t7.stdout.includes('EXIT_BLOCKED'), 'exit converted to throw');

// 8. helpers global available
const t8 = runScript(`
  console.log('HELPERS_OK:', typeof helpers.detectDevServers);
`, 'helpers global');
console.log('\nTest 8: helpers global pre-injected');
assert(t8.stdout.includes('HELPERS_OK: function'), 'helpers available');

console.log(`\n=== Result: ${failed === 0 ? 'ALL PASS ✅' : failed + ' FAILED ❌'} ===`);
process.exit(failed === 0 ? 0 : 1);
