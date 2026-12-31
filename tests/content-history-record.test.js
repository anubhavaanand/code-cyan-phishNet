// Regression test for #146 / #145: scan-history records used Date.now() as
// their id (two scans in the same millisecond collided) and stored a
// clock-time string as the timestamp (entries from different days were
// indistinguishable).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { runInNewContext } = require('node:vm');
const { TextEncoder } = require('node:util');
const path = require('node:path');

function loadWithChrome(chrome) {
  const source = readFileSync(path.resolve(__dirname, '../src/content.js'), 'utf8');
  const anchor = '  /**\n   * Extract and scan email content';
  assert.ok(source.includes(anchor), 'content-script test hook insertion point');
  const withHook = source.replace(anchor, `
  root.__testLogScanRecord = logScanRecord;
${anchor}`);
  const root = { PhishNet: {}, chrome };
  runInNewContext(withHook, {
    globalThis: root,
    chrome,
    window: { addEventListener() {} },
    document: { readyState: 'loading', addEventListener() {} },
    location: { href: 'https://mail.google.com/' },
    TextEncoder,
    crypto: { randomUUID: () => 'test-uuid-1234' },
    console
  });
  return root.__testLogScanRecord;
}

test('history record uses a unique id and an ISO timestamp', async () => {
  let stored;
  const chrome = {
    storage: {
      local: {
        get: (_keys, cb) => cb({ scanHistory: [], scanStats: {} }),
        set: (obj) => { stored = obj; return Promise.resolve(); }
      }
    }
  };
  const logScanRecord = loadWithChrome(chrome);
  logScanRecord(
    { subject: 'Monthly receipt', sender: { email: 'a@b.com' } },
    { label: 'phishing_email', confidence: 0.91 }
  );
  // The write is queued (see #46), so let the microtask queue drain first.
  await new Promise((resolve) => setImmediate(resolve));
  assert.ok(stored, 'storage.local.set was called');
  const rec = stored.scanHistory[0];
  assert.equal(rec.id, 'test-uuid-1234', 'id comes from crypto.randomUUID, not Date.now()');
  assert.ok(/^\d{4}-\d{2}-\d{2}T/.test(rec.timestamp),
    `timestamp must be ISO, got ${rec.timestamp}`);
});

test('concurrent scans do not lose increments', async () => {
  // #46: get -> set with no lock. Two scans finishing together both read the
  // same counter and one overwrite is lost. The queue must serialise them.
  //
  // The mock snapshots the store when get() is CALLED (not when its callback
  // runs), which is what the real chrome.storage does — a read in flight does
  // not see a write that lands after it was issued.
  const store = { scanHistory: [], scanStats: { total: 0, phishing: 0, safe: 0, uncertain: 0, trusted: 0 } };
  const chrome = {
    storage: {
      local: {
        get: (_keys, cb) => {
          const snapshot = JSON.parse(JSON.stringify(store));
          setImmediate(() => cb(snapshot));
        },
        set: (obj) => {
          Object.assign(store, obj);
          return Promise.resolve();
        }
      }
    }
  };
  const logScanRecord = loadWithChrome(chrome);
  for (let i = 0; i < 5; i++) {
    logScanRecord(
      { subject: `receipt ${i}`, sender: { email: 'a@b.com' } },
      { label: 'phishing_email', confidence: 0.9 }
    );
  }
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(store.scanStats.total, 5, 'all five scans must be counted');
  assert.equal(store.scanHistory.length, 5, 'all five records must survive');
});
