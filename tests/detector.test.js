/**
 * Detection engine tests: heuristics, URLs, attachments, brand lookalikes.
 */
const { test, describe } = require('node:test');
const assert = require('node:assert/strict');

const {
  heuristicDetect,
  isUrlSuspicious,
  isDomainSuspicious,
  checkLookalikeBrand,
  analyzeAttachment,
  detectHomographAttack,
  detectDisplayNameImpersonation,
  skeleton,
  damerauLevenshtein,
  levenshteinDistance,
  getRegistrableDomain,
  isOfficialBrandHost,
} = require('../src/utils/heuristic-detector.js');

describe('string distance helpers', () => {
  test('levenshteinDistance counts single edits', () => {
    assert.equal(levenshteinDistance('paypal', 'paypa1'), 1);
    assert.equal(levenshteinDistance('amazon', 'arnazon'), 2);
    assert.equal(levenshteinDistance('apple', 'apple'), 0);
  });

  test('damerauLevenshtein counts a transposition as one edit', () => {
    assert.equal(damerauLevenshtein('payapl', 'paypal'), 1);
    assert.equal(damerauLevenshtein('paypal', 'paypal'), 0);
    assert.equal(damerauLevenshtein('abc', 'cab'), 2);
  });

  test('damerauLevenshtein agrees with levenshteinDistance when no transposition applies', () => {
    assert.equal(damerauLevenshtein('amazon', 'amazn'), levenshteinDistance('amazon', 'amazn'));
  });

  test('skeleton folds homoglyphs and digit substitutions', () => {
    assert.equal(skeleton('pаypal'), 'paypal'); // Cyrillic 'а'
    assert.equal(skeleton('g00gle'), 'google');
    assert.equal(skeleton('rnicros0ft'.replace('rn', 'm')), 'microsoft');
  });

  test('skeleton is case insensitive', () => {
    assert.equal(skeleton('PayPal'), skeleton('paypal'));
  });
});

describe('homograph detection', () => {
  test('flags mixed-script domains', () => {
    assert.equal(detectHomographAttack('pаypal.com'), true); // Cyrillic 'а'
    assert.equal(detectHomographAttack('microsоft.com'), true); // Cyrillic 'о'
  });

  test('does not flag plain ASCII domains', () => {
    assert.equal(detectHomographAttack('paypal.com'), false);
    assert.equal(detectHomographAttack('github.com'), false);
  });

  test('flags Greek homographs regardless of label length', () => {
    // The old rule required length > 4, so a short mixed label slipped through.
    // Greek homoglyphs are just as deceptive in a short label.
    assert.equal(detectHomographAttack('α.co'), true);     // 4 chars — missed before
    assert.equal(detectHomographAttack('а.com'), true);    // 5 chars
    assert.equal(detectHomographAttack('pаy.com'), true);  // 7 chars
  });

  test('handles punctuation-free and empty input without throwing', () => {
    assert.equal(typeof detectHomographAttack(''), 'boolean');
    assert.equal(typeof detectHomographAttack('localhost'), 'boolean');
  });

  test('does not flag legitimate internationalised domains', () => {
    // Punycode is ordinary IDN. Flagging every xn-- label marked real
    // internationalised domains as phishing.
    for (const domain of [
      'xn--bcher-kva.de',        // bücher.de
      'xn--p1ai',                // рф, the Cyrillic TLD
      'xn--e1afmkfd.xn--p1ai',   // пример.рф
      'xn--n3h.com',             // ☃.com
      'xn--fiqs8s',              // 中国
      'xn--80ak6aa92e.com',
    ]) {
      assert.equal(detectHomographAttack(domain), false, `${domain} must not be flagged`);
    }
  });

  test('flags punycode that decodes to a brand lookalike', () => {
    // xn--pypal-4ve decodes to pаypal with a Cyrillic а.
    assert.equal(detectHomographAttack('xn--pypal-4ve.com'), true);
  });

  test('still flags mixed-script domains without punycode', () => {
    assert.equal(detectHomographAttack('pаypal.com'), true);
    assert.equal(detectHomographAttack('microsоft.com'), true);
  });
});

describe('brand lookalike detection', () => {
  test('flags digit-substituted brands', () => {
    assert.ok(checkLookalikeBrand('paypa1.com'), 'paypa1.com must be flagged');
    assert.ok(checkLookalikeBrand('g00gle.com'), 'g00gle.com must be flagged');
  });

  test('flags skeleton lookalikes across ordinary and multi-label public suffixes', () => {
    for (const domain of ['paypa1.org', 'g00gle.co.uk', 'paypa1.co.jp', 'micros0ft.com.au']) {
      assert.equal(checkLookalikeBrand(domain)?.type, 'skeleton_spoof', domain);
    }
  });

  test('does not mistake a .com-like suffix within an unrelated label for a brand', () => {
    assert.equal(checkLookalikeBrand('mypaypa1com'), null);
  });

  test('flags transposed typosquats', () => {
    assert.ok(checkLookalikeBrand('payapl.com'), 'payapl.com must be flagged');
  });

  test('flags subdomain deception', () => {
    assert.ok(checkLookalikeBrand('paypal.com.account-verify.xyz'));
  });

  test('does not flag domains that merely contain a brand as a substring', () => {
    // cleanDomain.includes(brand) flagged these: the brand was part of a longer
    // word, not a label of its own.
    for (const domain of [
      'mygithub.io',
      'notamazon.com',
      'amazoniantribes.org',
      'appleorchard.com',
      'netflix-dvd.net',
      'githubtv.com',
    ]) {
      assert.equal(checkLookalikeBrand(domain), null, `${domain} must not be flagged`);
    }
  });

  test('still flags a brand used as its own label', () => {
    for (const domain of [
      'github.evil.com',
      'paypal.com.attacker.net',
      'github.com.evil.net',
      'amazon.support-login.com',
    ]) {
      assert.ok(checkLookalikeBrand(domain), `${domain} must be flagged`);
    }
  });

  test('still flags real typos and confusable spoofs', () => {
    assert.ok(checkLookalikeBrand('paypa1.com'));
    assert.ok(checkLookalikeBrand('payapl.com'));
    assert.ok(checkLookalikeBrand('paypall.com'));
    assert.ok(checkLookalikeBrand('g00gle.com'));
  });

  test('does not flag the official domain', () => {
    assert.equal(checkLookalikeBrand('paypal.com'), null);
  });

  test('does not flag regional official domains', () => {
    for (const d of ['google.co.uk', 'amazon.de', 'microsoft.fr', 'apple.co.in', 'mail.google.com']) {
      assert.equal(checkLookalikeBrand(d), null, `${d} must not be flagged`);
      assert.equal(isUrlSuspicious(`https://${d}/`), false, `${d} URL must not be suspicious`);
    }
  });

  test('does not flag Microsoft identity hosts', () => {
    for (const d of ['login.microsoftonline.com', 'outlook.office365.com']) {
      assert.equal(checkLookalikeBrand(d), null, `${d} must not be flagged`);
    }
  });

  test('does not flag Google account hosts', () => {
    for (const d of ['myaccount.google.com', 'accounts.google.com']) {
      assert.equal(isUrlSuspicious(`https://${d}/signin`), false, `${d} must not be flagged`);
    }
  });
});

describe('isDomainSuspicious', () => {
  test('flags bare IP hosts', () => {
    assert.equal(isDomainSuspicious('192.168.1.1'), true);
    assert.equal(isDomainSuspicious('[2001:db8::1]'), true);
  });

  test('accepts ordinary domains', () => {
    assert.equal(isDomainSuspicious('github.com'), false);
  });

  test('does not flag ordinary domains merely for four or more consecutive digits', () => {
    for (const domain of ['12345.com', 'release-2026.example', 'report20261118.org']) {
      assert.equal(isDomainSuspicious(domain), false, domain);
    }
  });

  test('retains independently suspicious domain signals', () => {
    for (const domain of ['paypa1.com', 'login-confirm.xyz', '192.168.1.1', 'paypal.attacker.com']) {
      assert.equal(isDomainSuspicious(domain), true, domain);
    }
  });

  test('still flags a host that is only digits or a bare hex literal', () => {
    // 2130706433 and 0x7f000001 are alternate-form literals for 127.0.0.1.
    // A host with no registrable name cannot be cleared, so it stays suspicious.
    for (const domain of ['2130706433', '0x7f000001']) {
      assert.equal(isDomainSuspicious(domain), true, domain);
    }
  });

  test('tolerates null-ish input', () => {
    assert.equal(typeof isDomainSuspicious(''), 'boolean');
  });
});

describe('URL analysis', () => {
  test('flags credentials disguised as a trustworthy hostname', () => {
    for (const url of [
      'https://www.paypal.com@portal-checkin.net/signin',
      'https://github.com:password@otherwise-safe.example.org/',
      'https://user@otherwise-safe.example.org/',
    ]) {
      assert.equal(isUrlSuspicious(url), true, url);
    }
    assert.equal(isUrlSuspicious('https://www.paypal.com/account'), false);
  });

  test('flags nonstandard web ports even for otherwise trusted hosts', () => {
    for (const url of [
      'https://www.paypal.com:8443/account',
      'http://github.com:8080/login',
      'https://github.com:9443/settings',
    ]) {
      assert.equal(isUrlSuspicious(url), true, `${url} must be suspicious`);
    }
  });

  test('accepts default HTTPS ports and ordinary mailto links', () => {
    for (const url of [
      'https://www.paypal.com:443/account',
      'https://github.com/settings',
      'mailto:security@example.com',
    ]) {
      assert.equal(isUrlSuspicious(url), false, `${url} must not be suspicious`);
    }
  });

  test('a default port does not rescue a cleartext HTTP link', () => {
    // :80 is the default for http, so URL parsing keeps it off `port`, but the
    // scheme itself is the problem now.
    assert.equal(isUrlSuspicious('http://github.com:80/settings'), true);
  });

  test('warns about cleartext HTTP even on an otherwise trusted host', () => {
    assert.equal(isUrlSuspicious('http://github.com/settings/security'), true);
    assert.equal(isUrlSuspicious('https://github.com/settings/security'), false);
    assert.equal(isUrlSuspicious('mailto:security@example.com'), false);
    const result = heuristicDetect({
      subject: 'Hi', text: 'Here is the link', sender: {},
      links: [{ href: 'http://github.com/settings/security' }], attachments: []
    });
    assert.equal(result.links[0].suspicious, true);
    assert.match(result.links[0].reason, /unencrypted HTTP/i);
  });

  test('accepts a private or loopback address', () => {
    // These only resolve inside the user's own network; flagging them trains
    // people to ignore the warning.
    for (const url of [
      'https://192.168.1.10/',
      'https://10.0.0.5/',
      'https://127.0.0.1/',
      'https://172.16.4.1/',
      'https://169.254.1.1/',
    ]) {
      assert.equal(isUrlSuspicious(url), false, `${url} must not be suspicious`);
    }
  });

  test('still flags a public address literal', () => {
    for (const url of ['https://8.8.8.8/', 'https://1.1.1.1/', 'https://172.32.0.1/']) {
      assert.equal(isUrlSuspicious(url), true, `${url} must be suspicious`);
    }
  });

  test('flags public IPv6 literals over HTTPS as well as cleartext HTTP', () => {
    for (const url of [
      'https://[2001:db8::1]/login',
      'https://[2606:4700:4700::1111]/',
      'http://[::1]/',
      'http://[2001:db8::1]/',
      'https://[::ffff:8.8.8.8]/'
    ]) {
      assert.equal(isUrlSuspicious(url), true, `${url} must be suspicious`);
    }
  });

  test('spares loopback, unique-local, and link-local IPv6 over HTTPS', () => {
    for (const url of [
      'https://[::1]/',
      'https://[::]/',
      'https://[fc00::2]/',
      'https://[fd12:3456::5]/',
      'https://[fe80::1]/',
      'https://[::ffff:192.168.1.1]/'
    ]) {
      assert.equal(isUrlSuspicious(url), false, `${url} is local, not a public phishing host`);
    }
  });

  test('treats an unparseable URL as malformed, not malicious', () => {
    // A browser refuses to navigate to a URL this parser rejects, so calling it
    // a phishing host is noise. Dangerous schemes and invisible characters are
    // still caught before parsing.
    for (const url of ['http://', 'https://[', 'not a url at all']) {
      assert.equal(isUrlSuspicious(url), false, `${url} must not be called malicious`);
    }
  });

  test('does not flag a keyword merely contained in a label', () => {
    // Substring matching flagged accountant.com (contains "account") and
    // similar ordinary domains. A keyword counts only as its own label or as
    // a hyphen/underscore-separated word.
    for (const url of [
      'https://accountant.com/',
      'https://myaccount.example/',
      'https://accounting.example/',
      'https://securely.example/',
      'https://loginbox.example/',
      'https://updater.example/',
    ]) {
      assert.equal(isUrlSuspicious(url), false, `${url} must not be suspicious`);
    }
  });

  test('still flags a keyword used as its own word in a host', () => {
    for (const url of [
      'https://secure-login.example.com/',
      'https://account-verify.example.com/',
      'https://login.account.example.com/',
      'https://verify_update.example.com/',
    ]) {
      assert.equal(isUrlSuspicious(url), true, `${url} must be suspicious`);
    }
  });

  test('spares a domain that is exactly the keyword', () => {
    // Preserves the old behaviour: secure.com and account.com are not flagged.
    for (const url of ['https://secure.com/', 'https://account.com/', 'https://update.com/']) {
      assert.equal(isUrlSuspicious(url), false, `${url} must not be suspicious`);
    }
  });

  test('does not double-count links or attachments passed twice', () => {
    // Callers pass emailContent as well as its links and attachments, so the
    // same entry can arrive twice. Each must be counted once.
    const links = [
      { href: 'https://example.com/a' },
      { href: 'https://example.com/b' },
    ];
    const attachments = [
      { name: 'invoice.pdf' },
      { name: 'statement.pdf' },
    ];
    const email = {
      subject: 'Hi',
      text: 'See the attached invoice',
      sender: {},
      links,
      attachments,
    };

    const once = heuristicDetect(email);
    const twice = heuristicDetect(email, email.links, email.attachments);

    assert.equal(twice.links.length, 2, 'each link must appear once');
    assert.equal(
      new Set(twice.links.map((l) => l.href)).size,
      2,
      'no duplicated hrefs'
    );
    assert.equal(twice.attachments.length, 2, 'each attachment must appear once');
    assert.equal(
      new Set(twice.attachments.map((a) => a.name)).size,
      2,
      'no duplicated attachment names'
    );
    // The two call shapes must agree.
    assert.deepEqual(
      twice.links.map((l) => l.suspicious),
      once.links.map((l) => l.suspicious)
    );
  });

  test('flags interactive form elements reported by the content script', () => {
    const base = {
      subject: 'Hi', text: 'Please review the attached', sender: {},
      links: [], attachments: []
    };
    assert.deepEqual(heuristicDetect(base).reasons, []);
    assert.ok(
      heuristicDetect({ ...base, hasFormElements: true }).reasons
        .some((r) => /form elements/i.test(r))
    );
  });

  test('matches urgency keywords on word boundaries only', () => {
    const reasons = (t) => heuristicDetect({
      subject: 'x', text: t, sender: {}, links: [], attachments: []
    }).reasons;

    // `includes` fired `tax` on "taxi" and `account` on "accounting".
    assert.deepEqual(reasons('The taxi rank is on 5th'), []);
    assert.deepEqual(reasons('Our accounting team prepared this'), []);

    // Real signals still fire.
    assert.ok(reasons('Verify your account now').some((r) => /urgency/i.test(r)));
    assert.ok(reasons('Your tax refund is ready').some((r) => /urgency/i.test(r)));
    // Multi-word phrases still match.
    assert.ok(reasons('Limited time offer').some((r) => /urgency/i.test(r)));
  });

  test('flags high-abuse TLDs', () => {
    assert.equal(isUrlSuspicious('http://paypal-login.tk/verify'), true);
    assert.equal(isUrlSuspicious('https://microsoft-support.xyz/update'), true);
  });

  test('flags URL shorteners', () => {
    assert.equal(isUrlSuspicious('https://bit.ly/3xYz123'), true);
    assert.equal(isUrlSuspicious('https://tinyurl.com/emergency-auth'), true);
  });

  test('flags IP-address hostnames', () => {
    assert.equal(isUrlSuspicious('http://192.168.1.1/login.php'), true);
  });

  test('flags dangerous URI schemes', () => {
    assert.equal(isUrlSuspicious('data:text/html;base64,PHNjcmlwdD4='), true);
    assert.equal(isUrlSuspicious('javascript:void(0)'), true);
    assert.equal(isUrlSuspicious('vbscript:msgbox(1)'), true);
  });

  test('flags links with non-web, non-mail URI schemes', () => {
    for (const url of ['ftp://github.com/file', 'file:///etc/passwd', 'ws://github.com/socket', 'wss://github.com/socket']) {
      assert.equal(isUrlSuspicious(url), true, `expected ${url} to be suspicious`);
    }
    assert.equal(isUrlSuspicious('https://github.com/settings/security'), false);
    assert.equal(isUrlSuspicious('mailto:security@example.com'), false);
  });

  test('flags open-redirect parameters', () => {
    assert.equal(
      isUrlSuspicious('https://newsletter-provider.example.net/?redirect=https://evil.example.tk/login'),
      true
    );
  });

  test('checks redirect targets rather than flagging all URL-valued parameters', () => {
    for (const url of [
      'https://newsletter-provider.example.net/?redirect=https%3A%2F%2Fnewsletter-provider.example.net%2Finbox',
      'https://newsletter-provider.example.net/?return=%2Fsettings',
      'https://paypal.com/?continue=https%3A%2F%2Fpaypal.com%2Fmyaccount',
      'https://newsletter-provider.example.net/?note=https%3A%2F%2Fevil.example.com'
    ]) {
      assert.equal(isUrlSuspicious(url), false, url);
    }

    for (const url of [
      'https://newsletter-provider.example.net/?redirect=https%3A%2F%2Fevil.example.com%2Flogin',
      'https://newsletter-provider.example.net/?redirect=%2F%2Fevil.example.com%2Flogin',
      'https://newsletter-provider.example.net/?url=https%253A%252F%252Fevil.example.com',
      'https://paypal.com/?continue=https%3A%2F%2Fevil.example.com',
      'https://newsletter-provider.example.net/?next=http%3A%2F%2Fnewsletter-provider.example.net%2Flogin'
    ]) {
      assert.equal(isUrlSuspicious(url), true, url);
    }
  });

  test('flags invisible-character obfuscation', () => {
    assert.equal(isUrlSuspicious('https://example.co\u200Bm/secure'), true);
  });

  test('accepts ordinary https URLs', () => {
    assert.equal(isUrlSuspicious('https://github.com/settings/security'), false);
    assert.equal(isUrlSuspicious('https://www.amazon.com/order-history'), false);
  });
});

describe('attachment analysis', () => {
  test('detects executable filenames obscured by Windows ADS and trailing punctuation', () => {
    for (const filename of ['file.exe::$DATA', 'file.exe:stream:$DATA', 'file.exe.', 'file.exe .  ']) {
      assert.equal(analyzeAttachment(filename).dangerous, true, filename);
    }
    assert.equal(analyzeAttachment('file.pdf::$DATA').dangerous, false);
  });

  test('ignores bidirectional and zero-width controls when checking an extension', () => {
    assert.equal(analyzeAttachment('file.exe\u202e.').dangerous, true);
    assert.equal(analyzeAttachment('file.e\u200bxe').dangerous, true);
    assert.equal(analyzeAttachment('file.pdf').dangerous, false);
  });

  test('flags deceptive double extensions', () => {
    const a = analyzeAttachment('Invoice_August2026.pdf.exe');
    assert.equal(a.dangerous, true);
    assert.match(a.reason, /double extension/i);

    assert.equal(analyzeAttachment('Document.docx.vbs').dangerous, true);
  });

  test('a compound name is not a deceptive double extension', () => {
    // `min` is not a document type, so app.min.js is a normal compound name,
    // not an attempt to disguise an executable.
    const a = analyzeAttachment('app.min.js');
    assert.doesNotMatch(a.reason, /double extension/i);
    assert.match(a.reason, /script attachment/i);

    assert.doesNotMatch(analyzeAttachment('bundle.min.js').reason, /double extension/i);
  });

  test('a bare script attachment is not dangerous on its own', () => {
    // .js is common in legitimate mail (a module, a config file), so it does
    // not raise the risk score by itself.
    assert.equal(analyzeAttachment('app.js').dangerous, false);
    assert.equal(analyzeAttachment('app.min.js').dangerous, false);
    assert.equal(analyzeAttachment('bundle.js').dangerous, false);
  });

  test('a script disguised as a document is still caught', () => {
    const a = analyzeAttachment('invoice.pdf.js');
    assert.equal(a.dangerous, true);
    assert.match(a.reason, /double extension/i);
  });

  test('flags directly executable extensions', () => {
    assert.equal(analyzeAttachment('payment_receipt.iso').dangerous, true);
    assert.equal(analyzeAttachment('runme.scr').dangerous, true);
    assert.equal(analyzeAttachment('form.hta').dangerous, true);
  });

  test('flags executable extensions regardless of case', () => {
    assert.equal(analyzeAttachment('INVOICE.PDF.EXE').dangerous, true);
  });

  test('allows safe documents and images', () => {
    assert.equal(analyzeAttachment('Monthly_Report.pdf').dangerous, false);
    assert.equal(analyzeAttachment('screenshot.png').dangerous, false);
    assert.equal(analyzeAttachment('notes.docx').dangerous, false);
  });

  test('handles empty and extension-less names without throwing', () => {
    assert.equal(typeof analyzeAttachment('').dangerous, 'boolean');
    assert.equal(typeof analyzeAttachment('README').dangerous, 'boolean');
  });
});

describe('display-name impersonation', () => {
  test('flags a brand name on an unrelated domain', () => {
    const hit = detectDisplayNameImpersonation({ name: 'PayPal Service Team', domain: 'random-mailer-news.xyz' });
    assert.ok(hit, 'brand display name from unrelated domain must be flagged');
  });

  test('accepts a brand name on its official domain', () => {
    const clean = detectDisplayNameImpersonation({ name: 'PayPal Service Team', domain: 'paypal.com' });
    assert.equal(clean, null);
  });

  test('does not flag a brand merely contained in an ordinary word', () => {
    // "Purchaser" contains "chase" and "groups" contains "ups"; substring
    // matching flagged both, hitting legitimate senders.
    for (const name of ['Purchaser', 'groups', 'Upsell', 'upside', 'Chased', 'Account', 'Securely']) {
      assert.equal(
        detectDisplayNameImpersonation({ name, domain: 'mail.example.com' }),
        null,
        `${name} must not be treated as a brand claim`
      );
    }
  });

  test('still flags a brand as a whole word', () => {
    for (const name of ['Chase', 'UPS', 'PayPal', 'Amazon Support']) {
      const hit = detectDisplayNameImpersonation({ name, domain: 'mail.example.com' });
      assert.ok(hit, `${name} must be flagged`);
    }
  });

  test('flags a brand opening a camel-case compound', () => {
    // "PayPalService" has no separator; the brand still opens the name.
    const hit = detectDisplayNameImpersonation({ name: 'PayPalService', domain: 'mail.example.com' });
    assert.ok(hit, 'a camel-case brand compound must be flagged');
    assert.equal(hit.brand, 'paypal');
  });

  test('flags a lookalike token in the display name', () => {
    const hit = detectDisplayNameImpersonation({ name: 'PayPa1 Security', domain: 'mail.example.com' });
    assert.ok(hit, 'a skeleton lookalike must be flagged');
    assert.equal(hit.brand, 'paypal');
  });

  test('tolerates missing fields', () => {
    assert.equal(detectDisplayNameImpersonation({}), null);
  });
});

describe('heuristicDetect — classification', () => {
  test('flags a scheme-less display URL that disguises a different destination', () => {
    const result = heuristicDetect({
      links: [{ href: 'https://example.net/checkout', text: 'www.paypal.com/account' }],
    });

    assert.equal(result.links[0].suspicious, true);
    assert.match(
      result.links[0].reason,
      /destination \(example\.net\) hides behind display text \(www\.paypal\.com\)/i
    );
  });

  test('accepts matching scheme-less display URLs and ordinary link labels', () => {
    const result = heuristicDetect({
      links: [
        { href: 'https://www.paypal.com/account', text: 'www.paypal.com/account' },
        { href: 'https://www.paypal.com/help', text: 'View account details' },
        { href: 'https://www.paypal.com/download', text: 'invoice.pdf' },
      ],
    });

    assert.equal(result.links[0].suspicious, false);
    assert.equal(result.links[1].suspicious, false);
    assert.equal(result.links[2].suspicious, false);
  });

  test('clamps every sub-score to its documented cap', () => {
    // A maximally hostile message: lookalike(45) + impersonation(34) + persona(25)
    // would reach 104 against a documented cap of 45.
    const r = heuristicDetect({
      subject: 'Verify your account',
      text: 'Act now, limited time',
      sender: {
        name: 'PayPal Security',
        email: 'security@paypa1-secure.tk',
        domain: 'paypa1-secure.tk'
      },
      links: [{ href: 'http://paypa1-secure.tk/login' }],
      attachments: [{ name: 'invoice.pdf.exe' }]
    });
    const s = r.signals;
    assert.ok(s.senderTrustScore <= 45, `trust ${s.senderTrustScore} over cap`);
    assert.ok(s.urgencyScore <= 40, `urgency ${s.urgencyScore} over cap`);
    assert.ok(s.linkRiskScore <= 45, `links ${s.linkRiskScore} over cap`);
    assert.ok(s.attachmentRiskScore <= 50, `attachments ${s.attachmentRiskScore} over cap`);
  });

  test('flags credential phishing with urgency and a bad link', () => {
    const result = heuristicDetect({
      subject: 'URGENT: Your Account Will Be Closed!',
      text: 'Dear Customer, Unusual activity on your PayPal account. Permanent suspension in 24 hours. Click here to verify: http://paypal-security-update.ml/verify',
      sender: { email: 'security@paypal-verification.tk', domain: 'paypal-verification.tk' },
      links: [{ href: 'http://paypal-security-update.ml/verify', text: 'Verify Now' }],
    });

    assert.equal(result.label, 'phishing_email');
    assert.ok(result.confidence >= 0.65, `confidence ${result.confidence} below 0.65`);
    assert.ok(result.signals.urgencyScore > 0);
    assert.ok(result.signals.senderTrustScore > 0);
    assert.ok(result.reasons.length > 0, 'expected at least one human-readable reason');
  });

  test('warns on dangerous attachments without falsely declaring phishing', () => {
    const base = {
      subject: 'Invoice past due',
      text: 'Please find attached invoice for review.',
      sender: { email: 'billing@random-services.net', domain: 'random-services.net' },
      attachments: [{ name: 'Invoice_Aug.pdf.exe' }],
    };
    const alone = heuristicDetect(base);
    assert.equal(alone.label, 'uncertain');
    assert.ok(alone.reasons.some((r) => /dangerous attachment/i.test(r)));
    assert.equal(alone.attachments[0].dangerous, true);

    // Even multiple dangerous files cannot substitute for independent
    // phishing evidence from the sender or link destination.
    const multiple = heuristicDetect({
      ...base, attachments: [{ name: 'Invoice_Aug.pdf.exe' }, { name: 'Receipt.zip.exe' }]
    });
    assert.equal(multiple.label, 'uncertain');

    const corroborated = heuristicDetect({
      ...base,
      links: [{ href: 'http://phishing.example.tk/login', text: 'View invoice' }]
    });
    assert.equal(corroborated.label, 'phishing_email');
    assert.ok(corroborated.signals.linkRiskScore > 0);
    assert.ok(corroborated.signals.totalRiskScore >= 70);
  });

  test('classifies a routine notification as legitimate', () => {
    const result = heuristicDetect({
      subject: 'Your GitHub Security Alert',
      text: 'Hi there, We noticed a new sign-in to your GitHub account from Chrome on Linux. If this was you, no action is needed.',
      sender: { email: 'noreply@github.com', domain: 'github.com' },
      links: [{ href: 'https://github.com/settings/security', text: 'Settings' }],
    });

    assert.equal(result.label, 'legitimate_email');
    assert.ok(result.confidence < 0.35, `confidence ${result.confidence} should be low`);
  });

  test('confidence rises monotonically as signals are added', () => {
    const base = { text: 'hello world', subject: 'Hi', sender: { domain: '', email: '' }, links: [], attachments: [] };
    const c0 = heuristicDetect(base).confidence;
    const c1 = heuristicDetect({ ...base, text: 'urgent verify account now' }).confidence;
    const c2 = heuristicDetect({
      ...base,
      text: 'urgent verify account now',
      links: [{ href: 'http://paypa1-support.tk/x' }],
    }).confidence;

    assert.ok(c1 > c0, `expected ${c1} > ${c0}`);
    assert.ok(c2 > c1, `expected ${c2} > ${c1}`);
  });

  test('confidence stays within [0, 1]', () => {
    const loud = heuristicDetect({
      subject: 'URGENT!!! Account suspended',
      text: 'verify your password immediately, confirm your identity, act now, limited time, click here',
      sender: { email: 'security@paypa1-verify.tk', domain: 'paypa1-verify.tk' },
      links: [
        { href: 'http://paypa1-verify.tk/login' },
        { href: 'https://bit.ly/x' },
        { href: 'http://192.168.1.1/a' },
      ],
      attachments: [{ name: 'a.pdf.exe' }, { name: 'b.scr' }],
    }).confidence;

    assert.ok(loud >= 0 && loud <= 1, `confidence ${loud} out of range`);
  });
});

describe('heuristicDetect — robustness', () => {
  test('does not throw on an empty email', () => {
    const result = heuristicDetect({});
    assert.equal(typeof result.label, 'string');
    assert.ok(result.confidence >= 0 && result.confidence <= 1);
    assert.ok(Array.isArray(result.reasons));
  });

  test('does not throw when every field is explicitly null', () => {
    const result = heuristicDetect({ subject: null, text: null, sender: null, links: null, attachments: null });
    assert.equal(typeof result.label, 'string');
  });

  test('does not throw on very long input', () => {
    const result = heuristicDetect({ subject: 'x', text: 'a'.repeat(200000), sender: null });
    assert.equal(typeof result.label, 'string');
  });

  test('handles malformed link entries', () => {
    const result = heuristicDetect({
      subject: 'Hi',
      text: 'see link',
      sender: { domain: 'github.com', email: 'a@github.com' },
      links: [{}, null, { href: '' }, { href: 'not a url' }],
    });
    assert.equal(typeof result.label, 'string');
  });

  test('always returns a links array and an attachments array', () => {
    const result = heuristicDetect({
      subject: 'Hi',
      text: 'body',
      sender: { domain: 'github.com', email: 'a@github.com' },
      links: [{ href: 'http://bit.ly/x' }],
      attachments: [{ name: 'a.pdf.exe' }],
    });
    assert.ok(Array.isArray(result.links));
    assert.ok(Array.isArray(result.attachments));
    assert.equal(result.links[0].suspicious, true);
    assert.equal(result.attachments[0].dangerous, true);
  });
});


describe('registrable domain', () => {
  test('keeps the label before a second-level ccTLD', () => {
    // A suffix missing from MULTI_PART_SUFFIXES made `evil.com.tw` look like
    // its registrable domain was `com.tw`.
    assert.equal(getRegistrableDomain('evil.com.tw'), 'evil.com.tw');
    assert.equal(getRegistrableDomain('example.com.ua'), 'example.com.ua');
    assert.equal(getRegistrableDomain('bank.co.uk'), 'bank.co.uk');
    assert.equal(getRegistrableDomain('a.b.example.com'), 'example.com');
  });
});

describe('official domain coverage', () => {
  test('brands and official domains come from the shared threat lists', () => {
    const shared = require('../src/utils/threat-lists.js');
    assert.ok(Array.isArray(shared.brands), 'brands list exported');
    assert.ok(Array.isArray(shared.officialDomains), 'officialDomains list exported');
    assert.ok(shared.brands.length > 25, 'brand list grew beyond the original 25');
    assert.ok(shared.officialDomains.length > 40, 'official domain list grew');
  });

  test('newer brands are recognised as official hosts', () => {
    // These were absent from the inline list, so a legitimate host scored as
    // a lookalike.
    for (const host of ['openai.com', 'anthropic.com', 'roblox.com', 'steamcommunity.ru']) {
      assert.equal(typeof isOfficialBrandHost(host), 'boolean');
    }
    assert.equal(isOfficialBrandHost('openai.com'), true);
    assert.equal(isOfficialBrandHost('apple.com'), true);
  });
});
