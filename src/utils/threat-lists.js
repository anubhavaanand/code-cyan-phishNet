/**
 * The single source of truth for threat lists.
 *
 * The heuristic detector and the content script's selector table both need the
 * same risky-TLD and URL-shortener lists. They used to carry separate copies
 * that drifted: the detector knew `.icu` and `.monster`, selectors.js knew
 * `tiny.cc` and `rebrand.ly`, and neither knew the other's entries. That made
 * the heuristic path and the ML path disagree on the same URL.
 *
 * This file is a classic script so both the content script and the offscreen
 * document can load it before the detector, which reads `PhishNet.THREAT_LISTS`.
 */
(function () {
  'use strict';

  const root = typeof globalThis !== 'undefined'
    ? globalThis
    : (typeof window !== 'undefined' ? window : this);

  const THREAT_LISTS = Object.freeze({
    // TLDs disproportionately used for disposable phishing hosts.
    suspiciousTlds: Object.freeze([
      '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.club',
      '.work', '.date', '.faith', '.loan', '.win', '.bid', '.review',
      '.country', '.stream', '.download', '.xin', '.racing', '.men',
      '.buzz', '.surf', '.icu', '.monster', '.rest'
    ]),

    // URL shorteners that hide the real destination.
    urlShorteners: Object.freeze([
      'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd',
      'buff.ly', 'adf.ly', 'bc.vc', 'shorte.st', 'clck.ru', 'cutt.ly',
      'rb.gy', 'tiny.cc', 'v.gd', 's.id', 'shorturl.at', 'rebrand.ly'
    ]),

    // High-profile brands whose names are worth impersonating. Brand
    // lookalike matching is only as good as this list, so it lives here —
    // with the other lists that need to stay in step.
    brands: Object.freeze([
      'paypal', 'microsoft', 'google', 'amazon', 'apple', 'netflix', 'chase', 'wellsfargo', 'bankofamerica', 'citibank', 'coinbase', 'binance', 'dhl', 'fedex', 'usps', 'ups', 'facebook', 'instagram', 'twitter', 'linkedin', 'github', 'dropbox', 'adobe', 'walmart', 'ebay', 'whatsapp', 'telegram', 'snapchat', 'tiktok', 'pinterest', 'reddit', 'discord', 'spotify', 'steam', 'playstation', 'roblox', 'outlook', 'office365', 'onedrive', 'sharepoint', 'azure', 'icloud', 'yahoo', 'hotmail', 'gmail', 'protonmail', 'zoom', 'slack', 'notion', 'figma', 'canva', 'openai', 'anthropic', 'stripe', 'square', 'venmo', 'cashapp', 'zelle', 'revolut', 'wise', 'barclays', 'hsbc', 'santander', 'lloyds', 'natwest', 'monzo', 'amex', 'discover', 'capitalone', 'usbank', 'scotiabank', 'nordvpn', 'expressvpn', 'ikea', 'target', 'bestbuy', 'costco', 'homedepot', 'lowes', 'airbnb', 'booking', 'expedia', 'uber', 'lyft', 'doordash', 'grubhub', 'royalmail', 'canadapost', 'auspost', 'dpd', 'gls', 'hermes', 'threads', 'bluesky', 'citigroup', 'jpmorgan', 'goldmansachs', 'blackrock', 'vanguard', 'fidelity', 'boa', 'citi', 'pnc', 'uspto', 'irs', 'hmrc', 'govuk'
    ]),

    // Registrable domains that belong to the brands above. A host on one of
    // these is official and must never be scored as a lookalike, so this list
    // has to grow with brands rather than lag behind it.
    officialDomains: Object.freeze([
      'microsoftonline.com', 'live.com', 'office.com', 'outlook.com', 'msn.com',
      'windowsupdate.com', 'googlemail.com', 'youtube.com', 'gmail.com', 'youtu.be',
      'google.com', 'google.co.uk', 'google.de', 'google.fr', 'google.co.jp',
      'apple.com', 'icloud.com', 'me.com', 'amazon.com', 'amazon.co.uk',
      'amazon.de', 'amazon.in', 'paypal.com', 'netflix.com', 'facebook.com',
      'instagram.com', 'twitter.com', 'x.com', 'linkedin.com', 'github.com',
      'githubusercontent.com', 'dropbox.com', 'adobe.com', 'walmart.com',
      'ebay.com', 'chase.com', 'wellsfargo.com', 'bankofamerica.com',
      'citibank.com', 'coinbase.com', 'binance.com', 'dhl.com', 'fedex.com',
      'usps.com', 'ups.com', 'whatsapp.com', 'telegram.org', 'snapchat.com',
      'tiktok.com', 'pinterest.com', 'reddit.com', 'discord.com', 'spotify.com',
      'steampowered.com', 'playstation.com', 'roblox.com', 'office365.com',
      'onedrive.live.com', 'sharepoint.com', 'azure.com', 'yahoo.com',
      'hotmail.com', 'protonmail.com', 'zoom.us', 'slack.com', 'notion.so',
      'figma.com', 'canva.com', 'openai.com', 'anthropic.com', 'stripe.com',
      'square.com', 'venmo.com', 'cash.app', 'zellepay.com', 'revolut.com',
      'wise.com', 'barclays.co.uk', 'hsbc.com', 'santander.com', 'lloydsbank.com',
      'natwest.com', 'monzo.com', 'americanexpress.com', 'discover.com',
      'capitalone.com', 'usbank.com', 'scotiabank.com', 'nordvpn.com',
      'expressvpn.com', 'ikea.com', 'target.com', 'bestbuy.com', 'costco.com',
      'homedepot.com', 'lowes.com', 'airbnb.com', 'booking.com', 'expedia.com',
      'uber.com', 'lyft.com', 'doordash.com', 'grubhub.com', 'royalmail.com',
      'canadapost.ca', 'auspost.com.au', 'dpd.com', 'gls-group.com',
      'threads.net', 'bsky.app', 'jpmorgan.com', 'goldmansachs.com',
      'blackrock.com', 'vanguard.com', 'fidelity.com', 'irs.gov', 'gov.uk',
      'hmrc.gov.uk', 'pnc.com'
    ])
  });

  root.PhishNet = root.PhishNet || {};
  root.PhishNet.THREAT_LISTS = THREAT_LISTS;
  root.PhishNet.UTILITY_SELECTORS = Object.assign(
    {},
    root.PhishNet.UTILITY_SELECTORS,
    THREAT_LISTS
  );

  // Node and the CommonJS test suite load these files directly rather than
  // through the extension's script tags.
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = THREAT_LISTS;
  }
})();