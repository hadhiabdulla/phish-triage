/*
 * signals.js - the checks run against a parsed message.
 *
 * Every check returns an object, never throws, and explains itself in plain
 * words. A signal is a reason to look closer, not proof of anything.
 */
(function (root, factory) {
  var api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.MailSignals = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var BRANDS = [
    { name: 'Microsoft', domains: ['microsoft.com', 'microsoftonline.com', 'office.com', 'live.com', 'outlook.com'] },
    { name: 'Google', domains: ['google.com', 'gmail.com', 'googlemail.com'] },
    { name: 'Apple', domains: ['apple.com', 'icloud.com'] },
    { name: 'Amazon', domains: ['amazon.com', 'amazon.in', 'amazon.co.uk'] },
    { name: 'PayPal', domains: ['paypal.com', 'paypal.me'] },
    { name: 'Netflix', domains: ['netflix.com'] },
    { name: 'ICICI Bank', domains: ['icicibank.com', 'icicibank.co.in'] },
    { name: 'HDFC Bank', domains: ['hdfcbank.com', 'hdfc.com'] },
    { name: 'State Bank of India', domains: ['onlinesbi.sbi', 'sbi.co.in', 'onlinesbi.com'] },
    { name: 'Axis Bank', domains: ['axisbank.com'] },
    { name: 'IRCTC', domains: ['irctc.co.in', 'irctc.com'] },
    { name: 'Flipkart', domains: ['flipkart.com'] },
    { name: 'Myntra', domains: ['myntra.com'] },
    { name: 'Swiggy', domains: ['swiggy.com', 'swiggy.in'] },
    { name: 'Zomato', domains: ['zomato.com'] },
    { name: 'WhatsApp', domains: ['whatsapp.com'] },
    { name: 'Instagram', domains: ['instagram.com', 'mail.instagram.com'] },
    { name: 'Facebook', domains: ['facebook.com', 'fb.com', 'metamail.com'] },
    { name: 'LinkedIn', domains: ['linkedin.com'] },
    { name: 'GitHub', domains: ['github.com'] },
    { name: 'Coinbase', domains: ['coinbase.com'] },
    { name: 'Binance', domains: ['binance.com'] }
  ];

  var SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'rb.gy', 'shorturl.at', 'tiny.cc'];

  var RISKY_TLDS = ['zip', 'mov', 'top', 'click', 'rest', 'country', 'gq', 'tk', 'ml', 'cf', 'work', 'support', 'live', 'cam', 'sbs'];

  var URGENCY = [
    'verify your account', 'verify your identity', 'confirm your account', 'account will be suspended',
    'account will be closed', 'within 24 hours', 'within 48 hours', 'immediately', 'urgent action',
    'unusual sign-in', 'unusual activity', 'unauthorized login', 'your account has been locked',
    'final notice', 'last warning', 'act now', 'update your payment', 're-verify', 'reverify'
  ];

  var CREDENTIALS = [
    'password', 'one-time password', 'otp', 'pin', 'cvv', 'card number', 'net banking',
    'netbanking', 'aadhaar', 'pan card', 'upi id', 'upi pin', 'recovery code'
  ];

  var RISKY_EXT = ['exe', 'scr', 'js', 'jse', 'vbs', 'vbe', 'wsf', 'hta', 'iso', 'img', 'lnk', 'jar', 'bat', 'cmd', 'com', 'ps1', 'msi'];

  function levenshtein(a, b) {
    a = String(a); b = String(b);
    var m = a.length, n = b.length;
    if (!m) return n;
    if (!n) return m;
    var prev = new Array(n + 1);
    var cur = new Array(n + 1);
    for (var j = 0; j <= n; j++) prev[j] = j;
    for (var i = 1; i <= m; i++) {
      cur[0] = i;
      for (var k = 1; k <= n; k++) {
        var cost = a[i - 1] === b[k - 1] ? 0 : 1;
        cur[k] = Math.min(prev[k] + 1, cur[k - 1] + 1, prev[k - 1] + cost);
      }
      var swap = prev; prev = cur; cur = swap;
    }
    return prev[n];
  }

  function registrable(domain) {
    var d = String(domain || '').toLowerCase().replace(/\.$/, '');
    if (!d) return '';
    var parts = d.split('.');
    if (parts.length <= 2) return d;
    var twoLevel = ['co.in', 'co.uk', 'com.au', 'co.jp', 'org.in', 'net.in', 'ac.in', 'gov.in', 'co.za'];
    var tail = parts.slice(-2).join('.');
    if (twoLevel.indexOf(tail) !== -1) return parts.slice(-3).join('.');
    return tail;
  }

  function sameSite(a, b) {
    var ra = registrable(a), rb = registrable(b);
    return ra !== '' && ra === rb;
  }

  function brandClaimed(text) {
    var t = String(text || '').toLowerCase();
    for (var i = 0; i < BRANDS.length; i++) {
      if (t.indexOf(BRANDS[i].name.toLowerCase()) !== -1) return BRANDS[i];
    }
    return null;
  }

  function brandForDomain(domain) {
    var d = String(domain || '').toLowerCase();
    for (var i = 0; i < BRANDS.length; i++) {
      if (BRANDS[i].domains.indexOf(d) !== -1) return BRANDS[i];
    }
    return null;
  }

  // --- individual checks -------------------------------------------------

  function checkDisplayName(msg) {
    var out = [];
    var from = msg.from;
    if (!from.address) return out;
    var embedded = from.name.match(/[\w.+-]+@[\w.-]+\.\w+/);
    if (embedded) {
      var inner = embedded[0].toLowerCase();
      if (inner !== from.address) {
        out.push({
          id: 'display-name-address',
          title: 'The display name contains a different address',
          severity: 'high',
          why: 'The name shown in your inbox says ' + inner + ' but the message actually comes from ' + from.address + '. The visible name is free text and proves nothing.',
          evidence: from.name
        });
      }
    }
    var brand = brandClaimed(from.name);
    if (brand && !brandForDomain(from.domain)) {
      out.push({
        id: 'display-name-brand',
        title: 'The display name claims ' + brand.name + ' but the domain does not',
        severity: 'high',
        why: 'The sender calls itself ' + brand.name + ', yet the address is at ' + (from.domain || 'an unknown domain') + '. A real message from ' + brand.name + ' would come from ' + brand.domains[0] + '.',
        evidence: from.address
      });
    }
    return out;
  }

  function checkReplyTo(msg) {
    var out = [];
    if (!msg.replyTo.address || !msg.from.address) return out;
    if (!sameSite(msg.replyTo.domain, msg.from.domain)) {
      out.push({
        id: 'reply-to-mismatch',
        title: 'Replies go somewhere else',
        severity: 'high',
        why: 'The message is from ' + msg.from.domain + ' but Reply-To points at ' + msg.replyTo.domain + '. If you answer it, the reply goes to the second address, not the sender you think you are writing to.',
        evidence: msg.replyTo.address
      });
    }
    return out;
  }

  function checkReturnPath(msg) {
    var out = [];
    var rp = msg.returnPath.address;
    if (!rp || !msg.from.address) return out;
    if (rp.indexOf('@') === -1) return out; // null return path is normal for bounces
    if (!sameSite(msg.returnPath.domain, msg.from.domain)) {
      out.push({
        id: 'return-path-mismatch',
        title: 'The envelope sender disagrees with the From address',
        severity: 'medium',
        why: 'Return-Path is ' + msg.returnPath.domain + ' while From is ' + msg.from.domain + '. Bulk senders often differ, so on its own this is only a hint, but it is what a spoofed message usually looks like.',
        evidence: rp
      });
    }
    return out;
  }

  function checkAuth(msg) {
    var out = [];
    if (!msg.authResults.length) {
      out.push({
        id: 'auth-missing',
        title: 'No authentication results in the headers',
        severity: 'low',
        why: 'Nothing here records an SPF, DKIM or DMARC verdict. Many mail providers strip these headers before you see them, so this is weak evidence either way.',
        evidence: ''
      });
      return out;
    }
    var bad = msg.authResults.filter(function (r) {
      return ['fail', 'softfail', 'permerror', 'temperror', 'none'].indexOf(r.result) !== -1;
    });
    var hardFail = bad.filter(function (r) { return r.result === 'fail' || r.result === 'permerror'; });
    if (hardFail.length) {
      out.push({
        id: 'auth-fail',
        title: 'Authentication failed: ' + hardFail.map(function (r) { return r.method + '=' + r.result; }).join(', '),
        severity: 'high',
        why: 'The receiving mail server recorded that the message did not pass the sender domain\'s own checks. That is the strongest header-level sign that the sender is not who it claims to be.',
        evidence: hardFail[0].header
      });
    } else if (bad.length) {
      out.push({
        id: 'auth-weak',
        title: 'Authentication is weak: ' + bad.map(function (r) { return r.method + '=' + r.result; }).join(', '),
        severity: 'medium',
        why: 'A softfail, temporary error or missing result means the domain was not properly verified. Legitimate senders usually pass all three.',
        evidence: bad[0].header
      });
    }
    return out;
  }

  function checkLookalikeDomain(msg) {
    var out = [];
    var domain = registrable(msg.from.domain);
    if (!domain) return out;
    if (domain.indexOf('xn--') !== -1) {
      out.push({
        id: 'punycode-domain',
        title: 'The domain uses non-Latin characters',
        severity: 'high',
        why: 'A punycode domain (xn--) can render as ordinary letters in your inbox while being a completely different name underneath. Check the address, not the name.',
        evidence: msg.from.domain
      });
    }
    for (var i = 0; i < BRANDS.length; i++) {
      var brand = BRANDS[i];
      if (brand.domains.indexOf(domain) !== -1) return out; // genuine
      for (var j = 0; j < brand.domains.length; j++) {
        var real = brand.domains[j];
        var distance = levenshtein(domain, real);
        if (domain !== real && distance > 0 && distance <= 2 && domain.length > 4) {
          out.push({
            id: 'lookalike-domain',
            title: 'The domain is one or two letters away from ' + real,
            severity: 'high',
            why: domain + ' is not ' + real + ', but it is close enough to be read as it at a glance. This is the standard trick for a fake login page.',
            evidence: msg.from.domain
          });
          return out;
        }
      }
    }
    return out;
  }

  function checkLinks(msg) {
    var out = [];
    var links = msg.links || [];
    var ipLink = null, anchorMismatch = null, shortener = null, badTld = null, credentials = null;
    for (var i = 0; i < links.length; i++) {
      var link = links[i];
      var m = String(link.href || '').match(/^[a-z]+:\/\/([^/?#]+)/i);
      var host = m ? m[1].toLowerCase().replace(/:\d+$/, '') : '';
      var at = host.lastIndexOf('@');
      if (at !== -1) host = host.slice(at + 1);
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) && !ipLink) ipLink = link;
      if (SHORTENERS.indexOf(host) !== -1 && !shortener) shortener = link;
      var tld = host.split('.').pop();
      if (RISKY_TLDS.indexOf(tld) !== -1 && !badTld) badTld = link;
      if (/^[a-z]+:\/\/[^/]*@/i.test(link.href) && !credentials) credentials = link;
      var labelHost = String(link.text || '').match(/^(?:https?:\/\/)?([\w.-]+\.[a-z]{2,})(?:\/|$)/i);
      if (labelHost && !anchorMismatch) {
        var shown = labelHost[1].toLowerCase();
        if (!sameSite(shown, host)) anchorMismatch = { link: link, shown: shown, host: host };
      }
    }
    if (ipLink) {
      out.push({
        id: 'link-ip-literal',
        title: 'A link points at a bare IP address',
        severity: 'high',
        why: 'Real organisations link to their own domain name. A raw address like ' + ipLink.href.slice(0, 60) + ' is a server, not a brand, and it cannot be checked in a browser bar.',
        evidence: ipLink.href
      });
    }
    if (anchorMismatch) {
      out.push({
        id: 'link-text-mismatch',
        title: 'A link shows one address but goes to another',
        severity: 'high',
        why: 'The text says ' + anchorMismatch.shown + ' while the link actually opens ' + anchorMismatch.host + '. The text is what you read; the destination is what runs.',
        evidence: anchorMismatch.link.href
      });
    }
    if (shortener) {
      out.push({
        id: 'link-shortener',
        title: 'A link is behind a shortener',
        severity: 'medium',
        why: 'Shorteners hide the real destination until you click. Legitimate mail usually links to its own domain.',
        evidence: shortener.href
      });
    }
    if (badTld) {
      out.push({
        id: 'link-risky-tld',
        title: 'A link uses a TLD that is cheap to register and often abused',
        severity: 'medium',
        why: 'The host ends in .' + badTld.href.split('.').pop().split(/[\/?#]/)[0] + ', a cheap namespace that sees a lot of throwaway phishing domains.',
        evidence: badTld.href
      });
    }
    if (credentials) {
      out.push({
        id: 'link-credentials',
        title: 'A link carries a login before the host name',
        severity: 'high',
        why: 'Text before the @ in a URL is ignored by the browser, so a link like account@evil.example opens evil.example. It is built to look like a trusted address.',
        evidence: credentials.href
      });
    }
    return out;
  }

  function checkBody(msg) {
    var out = [];
    var text = (String(msg.subject || '') + ' ' + String(msg.text || '') + ' ' + String(msg.html || '')).toLowerCase();
    var urgency = URGENCY.filter(function (phrase) { return text.indexOf(phrase) !== -1; });
    if (urgency.length) {
      out.push({
        id: 'urgency-language',
        title: 'Pressure to act now',
        severity: 'medium',
        why: 'The message uses ' + urgency.length + ' phrase' + (urgency.length === 1 ? '' : 's') + ' that push you to act before checking: "' + urgency.slice(0, 3).join('", "') + '". Urgency is the oldest lever in social engineering.',
        evidence: urgency.join(', ')
      });
    }
    var creds = CREDENTIALS.filter(function (word) { return text.indexOf(word) !== -1; });
    if (creds.length >= 2) {
      out.push({
        id: 'credentials-request',
        title: 'It asks for something a sender should never need',
        severity: 'high',
        why: 'The body mentions ' + creds.slice(0, 3).join(', ') + '. No bank, courier or platform needs your password, PIN or OTP by email.',
        evidence: creds.join(', ')
      });
    }
    return out;
  }

  function checkAttachments(msg) {
    var out = [];
    var names = (msg.attachmentNames || []).slice();
    if (!names.length) {
      var values = msg.headers.filter(function (h) { return h.name === 'content-disposition' || h.name === 'content-type'; });
      for (var i = 0; i < values.length; i++) {
        var m = values[i].value.match(/filename\*?=\s*"?([^";]+)"?/i);
        if (m) names.push(m[1].trim());
      }
    }
    var risky = names.filter(function (name) {
      var parts = name.toLowerCase().split('.');
      if (parts.length < 2) return false;
      return RISKY_EXT.indexOf(parts[parts.length - 1]) !== -1;
    });
    if (risky.length) {
      out.push({
        id: 'risky-attachment',
        title: 'The attachment is a program, not a document',
        severity: 'high',
        why: 'Files ending in ' + risky.map(function (n) { return n.split('.').pop(); }).join(', ') + ' run code when opened. Invoices, receipts and statements are PDFs.',
        evidence: risky.join(', ')
      });
    }
    return out;
  }

  function checkRoute(msg) {
    var out = [];
    if (!msg.received.length) {
      out.push({
        id: 'no-received',
        title: 'There is no delivery route in the headers',
        severity: 'medium',
        why: 'A normal message carries Received headers from each server that handled it. None are present, which happens with mail injected straight into a mailbox.',
        evidence: ''
      });
    } else if (msg.received.length === 1 && msg.from.address) {
      out.push({
        id: 'single-hop',
        title: 'The message took a single hop',
        severity: 'low',
        why: 'Only one Received header is present. Direct-to-MX delivery is not wrong, but combined with other signals it is worth noting.',
        evidence: msg.received[0].raw.slice(0, 120)
      });
    }
    var fromTld = String(msg.from.domain || '').split('.').pop();
    if (fromTld && RISKY_TLDS.indexOf(fromTld) !== -1) {
      out.push({
        id: 'sender-risky-tld',
        title: 'The sender domain ends in .' + fromTld,
        severity: 'medium',
        why: '.' + fromTld + ' is a cheap or throwaway namespace. Established companies send from their own long-standing domain, not from one of these.',
        evidence: msg.from.domain
      });
    }
    var fromDomain = msg.from.domain;
    if (fromDomain && ['gmail.com', 'outlook.com', 'hotmail.com', 'yahoo.com', 'proton.me', 'rediffmail.com'].indexOf(fromDomain) !== -1) {
      var brand = brandClaimed(msg.from.name) || brandClaimed(msg.subject);
      if (brand) {
        out.push({
          id: 'free-mail-impersonation',
          title: 'A free mailbox is claiming to be ' + brand.name,
          severity: 'high',
          why: brand.name + ' writes from its own domain. A message from a free mailbox at ' + fromDomain + ' using the name ' + brand.name + ' is someone with a free account, not the organisation.',
          evidence: msg.from.address
        });
      }
    }
    return out;
  }

  function run(msg) {
    var signals = [];
    var checks = [checkDisplayName, checkReplyTo, checkReturnPath, checkAuth, checkLookalikeDomain, checkLinks, checkBody, checkAttachments, checkRoute];
    for (var i = 0; i < checks.length; i++) {
      try {
        signals = signals.concat(checks[i](msg) || []);
      } catch (err) {
        signals.push({
          id: 'check-error',
          title: 'A check could not run',
          severity: 'low',
          why: 'One of the checks failed on this message. That is a bug in the tool, not a fact about the email: ' + (err && err.message ? err.message : 'unknown error'),
          evidence: ''
        });
      }
    }
    return signals;
  }

  return {
    run: run,
    levenshtein: levenshtein,
    registrable: registrable,
    sameSite: sameSite,
    brandClaimed: brandClaimed,
    BRANDS: BRANDS,
    SHORTENERS: SHORTENERS,
    RISKY_TLDS: RISKY_TLDS,
    URGENCY: URGENCY,
    CREDENTIALS: CREDENTIALS,
    RISKY_EXT: RISKY_EXT
  };
});
