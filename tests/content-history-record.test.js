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

test('history record uses a unique id and an ISO timestamp', () => {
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
  assert.ok(stored, 'storage.local.set was called');
  const rec = stored.scanHistory[0];
  assert.equal(rec.id, 'test-uuid-1234', 'id comes from crypto.randomUUID, not Date.now()');
  assert.ok(/^\d{4}-\d{2}-\d{2}T/.test(rec.timestamp),
    `timestamp must be ISO, got ${rec.timestamp}`);
});
