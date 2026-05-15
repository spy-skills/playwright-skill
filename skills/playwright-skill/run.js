#!/usr/bin/env node
/**
 * Universal Playwright Executor for Claude Code
 *
 * Executes Playwright automation code from:
 * - File path: node run.js script.js
 * - Inline code: node run.js 'await page.goto("...")'
 * - Stdin: cat script.js | node run.js
 *
 * Ensures proper module resolution by running from skill directory.
 */

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { execSync } = require('child_process');

// Change to skill directory for proper module resolution
process.chdir(__dirname);

/**
 * Check if Playwright is installed
 */
function checkPlaywrightInstalled() {
  try {
    require.resolve('playwright');
    return true;
  } catch (e) {
    return false;
  }
}

/**
 * Install Playwright if missing
 */
function installPlaywright() {
  console.log('📦 Playwright not found. Installing...');
  try {
    execSync('npm install', { stdio: 'inherit', cwd: __dirname });
    execSync('npx playwright install chromium', { stdio: 'inherit', cwd: __dirname });
    console.log('✅ Playwright installed successfully');
    return true;
  } catch (e) {
    console.error('❌ Failed to install Playwright:', e.message);
    console.error('Please run manually: cd', __dirname, '&& npm run setup');
    return false;
  }
}

/**
 * Get code to execute from various sources
 */
function getCodeToExecute() {
  const args = process.argv.slice(2);

  // Case 1: File path provided
  if (args.length > 0 && fs.existsSync(args[0])) {
    const filePath = path.resolve(args[0]);
    console.log(`📄 Executing file: ${filePath}`);
    return fs.readFileSync(filePath, 'utf8');
  }

  // Case 2: Inline code provided as argument
  if (args.length > 0) {
    console.log('⚡ Executing inline code');
    return args.join(' ');
  }

  // Case 3: Code from stdin
  if (!process.stdin.isTTY) {
    console.log('📥 Reading from stdin');
    return fs.readFileSync(0, 'utf8');
  }

  // No input
  console.error('❌ No code to execute');
  console.error('Usage:');
  console.error('  node run.js script.js          # Execute file');
  console.error('  node run.js "code here"        # Execute inline');
  console.error('  cat script.js | node run.js    # Execute from stdin');
  process.exit(1);
}

/**
 * Clean up old temporary execution files from previous runs
 */
function cleanupOldTempFiles() {
  try {
    const files = fs.readdirSync(__dirname);
    const tempFiles = files.filter(f => f.startsWith('.temp-execution-') && f.endsWith('.js'));

    if (tempFiles.length > 0) {
      tempFiles.forEach(file => {
        const filePath = path.join(__dirname, file);
        try {
          fs.unlinkSync(filePath);
        } catch (e) {
          // Ignore errors - file might be in use or already deleted
        }
      });
    }
  } catch (e) {
    // Ignore directory read errors
  }
}

/**
 * Wrap code in async IIFE if not already wrapped
 */
function wrapCodeIfNeeded(code) {
  // Check if code already has require() and async structure
  const hasRequire = code.includes('require(');
  const hasAsyncIIFE = code.includes('(async () => {') || code.includes('(async()=>{');

  // If it's already a complete script, return as-is
  if (hasRequire && hasAsyncIIFE) {
    return code;
  }

  // If it's just Playwright commands, wrap in full template
  if (!hasRequire) {
    return `
const { chromium, firefox, webkit, devices } = require('playwright');
const helpers = require('./lib/helpers');
const gpm = require('./lib/gpm-bridge');
const gpmParallel = require('./lib/gpm-bridge-parallel');

// Extra headers from environment variables (if configured)
const __extraHeaders = helpers.getExtraHeadersFromEnv();

/**
 * Utility to merge environment headers into context options.
 * Use when creating contexts with raw Playwright API instead of helpers.createContext().
 * @param {Object} options - Context options
 * @returns {Object} Options with extraHTTPHeaders merged in
 */
function getContextOptionsWithHeaders(options = {}) {
  if (!__extraHeaders) return options;
  return {
    ...options,
    extraHTTPHeaders: {
      ...__extraHeaders,
      ...(options.extraHTTPHeaders || {})
    }
  };
}

/**
 * Read launch options from environment (HEADLESS={true|1|false|0}).
 * Spread into your launch() call so CI / no-display can flip headless without code changes:
 *   await chromium.launch({ headless: false, ...getLaunchOptionsFromEnv() })
 * @returns {{headless?: boolean}}
 */
const getLaunchOptionsFromEnv = helpers.getLaunchOptionsFromEnv;

(async () => {
  try {
    ${code}
  } catch (error) {
    console.error('❌ Automation error:', error.message);
    if (error.stack) {
      console.error(error.stack);
    }
    process.exit(1);
  }
})();
`;
  }

  // If has require but no async wrapper
  if (!hasAsyncIIFE) {
    return `
(async () => {
  try {
    ${code}
  } catch (error) {
    console.error('❌ Automation error:', error.message);
    if (error.stack) {
      console.error(error.stack);
    }
    process.exit(1);
  }
})();
`;
  }

  return code;
}

/**
 * Whitelist of modules safe to require from inside the sandbox.
 * Anything else throws a clear error. See:
 * self-explores/context/security/prompt-injection-repro.md
 */
const ALLOWED_MODULES = new Set([
  'playwright',
  'fs',
  'path',
  'crypto',
  'url',
  'util',
  'os',
  './lib/helpers',
  './lib/gpm-bridge',
  './lib/gpm-bridge-parallel',
]);

/**
 * Filter env vars exposed to user scripts. Only known-safe prefixes.
 */
function curatedEnv() {
  const out = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (/^(PW_|GPM_|HEADLESS|SLOW_MO|NODE_ENV|TZ|LANG|HOME|USER|USERNAME|PATH)$/i.test(k)) {
      out[k] = v;
    }
  }
  return out;
}

/**
 * Run wrapped user code inside a restricted vm context.
 * Pre-injects safe globals; rejects require() of non-whitelisted modules.
 *
 * Note: vm is NOT a hard security boundary (per Node docs). It blocks the
 * most common prompt-injection payloads (child_process, net, http exfil)
 * but determined attackers can still escape via prototype tricks. Defense
 * in depth: don't run obviously hostile code.
 */
function runInSandbox(code, sourceFilename) {
  // Pre-require trusted modules in main process so paths resolve correctly.
  const playwright = require('playwright');
  const helpers = require('./lib/helpers');
  let gpm, gpmParallel;
  try { gpm = require('./lib/gpm-bridge'); } catch (_) { gpm = undefined; }
  try { gpmParallel = require('./lib/gpm-bridge-parallel'); } catch (_) { gpmParallel = undefined; }

  function sandboxRequire(modName) {
    if (!ALLOWED_MODULES.has(modName)) {
      throw new Error(
        `require('${modName}') blocked by playwright-skill sandbox. ` +
        `Allowed: [${[...ALLOWED_MODULES].join(', ')}]. ` +
        `See self-explores/context/security/prompt-injection-repro.md`
      );
    }
    if (modName.startsWith('./lib/')) {
      return require(path.join(__dirname, modName));
    }
    return require(modName);
  }

  const sandbox = {
    // Pre-injected so wrapped template (chromium etc.) works without require
    chromium: playwright.chromium,
    firefox: playwright.firefox,
    webkit: playwright.webkit,
    devices: playwright.devices,
    helpers,
    gpm,
    gpmParallel,
    // Safe require
    require: sandboxRequire,
    // Runtime essentials
    console,
    setTimeout, setInterval, clearTimeout, clearInterval,
    setImmediate, clearImmediate,
    Buffer,
    Promise,
    URL, URLSearchParams,
    TextEncoder, TextDecoder,
    __dirname,
    __filename: sourceFilename,
    // Curated process (no exit, no full env, no argv)
    process: {
      env: curatedEnv(),
      cwd: () => process.cwd(),
      platform: process.platform,
      version: process.version,
      versions: process.versions,
      nextTick: process.nextTick.bind(process),
      // exit throws so caller can catch instead of killing process unconditionally
      exit: (code) => { throw new Error(`process.exit(${code}) called from sandboxed script`); },
    },
  };

  vm.createContext(sandbox);
  const result = vm.runInContext(code, sandbox, { filename: sourceFilename });

  // If the wrapped code is an async IIFE it returns a Promise; surface rejection.
  if (result && typeof result.then === 'function') {
    result.catch((err) => {
      console.error('❌ Script error (in sandbox):', err.message);
      if (err.stack) console.error(err.stack);
      process.exitCode = 1;
    });
  }
}

/**
 * Main execution
 */
async function main() {
  console.log('🎭 Playwright Skill - Universal Executor\n');

  // Clean up old temp files from previous runs
  cleanupOldTempFiles();

  // Check Playwright installation
  if (!checkPlaywrightInstalled()) {
    const installed = installPlaywright();
    if (!installed) {
      process.exit(1);
    }
  }

  // Get code to execute
  const rawCode = getCodeToExecute();
  const code = wrapCodeIfNeeded(rawCode);

  // Create temporary file for execution
  const tempFile = path.join(__dirname, `.temp-execution-${Date.now()}.js`);

  try {
    // Write code to temp file
    fs.writeFileSync(tempFile, code, 'utf8');

    // Execute the code in a restricted vm.Context (NOT raw require — was CVE-94 risk)
    // See: self-explores/context/security/prompt-injection-repro.md
    console.log('🚀 Starting automation...\n');
    runInSandbox(code, tempFile);

    // Note: Temp file will be cleaned up on next run
    // This allows long-running async operations to complete safely

  } catch (error) {
    console.error('❌ Execution failed:', error.message);
    if (error.stack) {
      console.error('\n📋 Stack trace:');
      console.error(error.stack);
    }
    process.exit(1);
  }
}

// Run main function
main().catch(error => {
  console.error('❌ Fatal error:', error.message);
  process.exit(1);
});
