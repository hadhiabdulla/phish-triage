/*
 * tests.js - run with: node tests.js
 *
 * Plain assertions, no framework. Each test names the behaviour it protects so
 * a failure tells you what broke rather than which line moved.
 */
'use strict';

var parse = require('./core/parse.js');
var signals = require('./core/signals.js');
var score = require('./core/score.js');

var passed = 0;
var failed = 0;
var failures = [];

function ok(name, condition, detail) {
  if (condition) {
    passed++;
  } else {
    failed++;
    failures.push(name + (detail ? ' (' + detail + ')' : ''));
  }
}

function eq(name, actual, expected) {
  ok(name, actual === expected, 'got ' + JSON.stringify(actual) + ', wanted ' + JSON.stringify(expected));
}

function hasSignal(list, id) {
  return list.some(function (s) { return s.id === id; });
}

// --- parsing ------------------------------------------------------------

var SIMPLE = [
  'From: Support Team <help@example.com>',
  'To: you@example.net',
  'Subject: Your invoice',
  'Date: Mon, 1 Dec 2026 10:00:00 +0530',
  'Message-ID: <abc@example.com>',
  'Received: from mx.example.net by inbox.example.net; Mon, 1 Dec 2026 10:00:01 +0530',
  'Received: from mail.example.com by mx.example.net; Mon, 1 Dec 2026 10:00:00 +0530',
  'Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=example.com; dkim=pass; dmarc=pass',
  '',
  'Hello, your invoice is attached.'
].join('\r\n');

var msg = parse.parse(SIMPLE);
eq('header count survives splitting', msg.headers.length, 8);
eq('from name parsed', msg.from.name, 'Support Team');
eq('from address parsed', msg.from.address, 'help@example.com');
eq('from domain lowercased', msg.from.domain, 'example.com');
eq('subject parsed', msg.subject, 'Your invoice');
eq('body separated from headers', msg.text.trim(), 'Hello, your invoice is attached.');
eq('received headers collected', msg.received.length, 2);
eq('received sender-first order', msg.received[0].from, 'mail.example.com');
eq('spf verdict parsed', msg.authResults.filter(function (r) { return r.method === 'spf'; })[0].result, 'pass');

// folded header
var folded = parse.parse('From: a@b.com\r\nSubject: a very long\r\n subject line\r\n\r\nbody');
eq('folded header unfolded', folded.subject, 'a very long subject line');

// address without a display name
eq('bare address parsed', parse.parseAddress('billing@shop.example').address, 'billing@shop.example');
eq('quoted display name stripped', parse.parseAddress('"Bank Alerts" <alerts@bank.example>').name, 'Bank Alerts');
eq('empty address is safe', parse.parseAddress('').domain, '');

// multipart body
var multipart = [
  'From: a@example.com',
  'Content-Type: multipart/alternative; boundary="BOUND"',
  '',
  '--BOUND',
  'Content-Type: text/plain',
  '',
  'plain version',
  '--BOUND',
  'Content-Type: text/html',
  '',
  '<p>html version <a href="https://example.com/x">https://example.com/x</a></p>',
  '--BOUND--'
].join('\r\n');
var multi = parse.parse(multipart);
ok('plain part extracted from multipart', multi.text.indexOf('plain version') !== -1);
ok('html part extracted from multipart', multi.html.indexOf('html version') !== -1);
eq('link extracted from html', multi.links[0].href, 'https://example.com/x');
eq('anchor text kept', multi.links[0].text, 'https://example.com/x');

// link extraction and hosts
var links = parse.extractLinks('see https://plain.example/path.', '<a href="http://hidden.example/login">https://shown.example</a>');
ok('bare url found in text', links.some(function (l) { return l.href === 'https://plain.example/path'; }));
ok('anchor found', links.some(function (l) { return l.href === 'http://hidden.example/login'; }));
eq('host of url', parse.hostOf('https://user@evil.example:8443/x'), 'evil.example');
eq('host of bare hostname', parse.hostOf('example.com/path'), '');

// quoted-printable
eq('quoted printable decoded', parse.decodeQuotedPrintable('caf=C3=A9'), 'café');

// --- signal checks ------------------------------------------------------

var spoof = parse.parse([
  'From: "ICICI Bank" <alerts@icici-secure-login.top>',
  'Reply-To: collect@drop.example',
  'Return-Path: <bounce@other.example>',
  'Subject: Urgent: verify your account within 24 hours',
  'Authentication-Results: mx.example.net; spf=fail smtp.mailfrom=icici-secure-login.top; dkim=none; dmarc=fail',
  'Content-Type: text/html',
  '',
  '<p>Dear customer, <a href="http://203.0.113.9/login">https://icicibank.com/login</a></p>',
  '<p>Please confirm your password and OTP.</p>'
].join('\r\n'));

var found = signals.run(spoof);
ok('brand in display name flagged', hasSignal(found, 'display-name-brand'));
ok('reply-to mismatch flagged', hasSignal(found, 'reply-to-mismatch'));
ok('return-path mismatch flagged', hasSignal(found, 'return-path-mismatch'));
ok('authentication failure flagged', hasSignal(found, 'auth-fail'));
ok('bare ip link flagged', hasSignal(found, 'link-ip-literal'));
ok('anchor text mismatch flagged', hasSignal(found, 'link-text-mismatch'));
ok('risky sender tld flagged', hasSignal(found, 'sender-risky-tld'));
ok('urgency language flagged', hasSignal(found, 'urgency-language'));
ok('credential request flagged', hasSignal(found, 'credentials-request'));
ok('every signal carries an explanation', found.every(function (s) { return typeof s.why === 'string' && s.why.length > 20; }));
ok('every signal carries a severity', found.every(function (s) { return ['high', 'medium', 'low'].indexOf(s.severity) !== -1; }));

var scored = score.score(found);
eq('score capped at 100', scored.score, 100);
eq('band is likely phishing', scored.band, 'likely-phishing');
eq('counts add up', scored.counts.high + scored.counts.medium + scored.counts.low, scored.total);

// a clean message should stay quiet
var clean = parse.parse([
  'From: Hadhi <hadhi@example.com>',
  'Reply-To: hadhi@example.com',
  'Return-Path: <hadhi@example.com>',
  'Subject: Notes from class',
  'Authentication-Results: mx.example.net; spf=pass; dkim=pass; dmarc=pass',
  'Received: from a.example.com by b.example.com; Mon, 1 Dec 2026 10:00:00 +0530',
  'Received: from c.example.com by a.example.com; Mon, 1 Dec 2026 09:59:59 +0530',
  '',
  'Here are the notes we discussed.'
].join('\r\n'));
var cleanSignals = signals.run(clean);
eq('clean message produces no signals', cleanSignals.length, 0);
eq('clean message scores zero', score.score(cleanSignals).score, 0);
eq('clean message band', score.score(cleanSignals).band, 'clean');

// lookalike domain
var lookalike = parse.parse('From: Security <security@micros0ft.com>\r\n\r\nhi');
ok('lookalike domain flagged', hasSignal(signals.run(lookalike), 'lookalike-domain'));

var genuine = parse.parse('From: Microsoft <security@microsoft.com>\r\n\r\nhi');
ok('genuine domain not flagged as lookalike', !hasSignal(signals.run(genuine), 'lookalike-domain'));

// punycode
var puny = parse.parse('From: Apple <no-reply@xn--pple-43d.com>\r\n\r\nhi');
ok('punycode domain flagged', hasSignal(signals.run(puny), 'punycode-domain'));

// display name carrying another address
var embedded = parse.parse('From: "billing@yourbank.com" <invoice@attacker.example>\r\n\r\nhi');
ok('embedded address in display name flagged', hasSignal(signals.run(embedded), 'display-name-address'));

// free mailbox claiming a brand
var freeMail = parse.parse('From: "Netflix Support" <netflix.helpdesk@gmail.com>\r\n\r\nhi');
ok('free mailbox impersonation flagged', hasSignal(signals.run(freeMail), 'free-mail-impersonation'));

// shortener
var short = parse.parse('From: a@example.com\r\n\r\n<a href="https://bit.ly/abc123">click</a>');
ok('shortener flagged', hasSignal(signals.run(short), 'link-shortener'));

// risky attachment
var attach = parse.parse([
  'From: a@example.com',
  'Content-Type: multipart/mixed; boundary="M"',
  '',
  '--M',
  'Content-Type: application/octet-stream',
  'Content-Disposition: attachment; filename="invoice.pdf.exe"',
  '',
  'MZ...',
  '--M--'
].join('\r\n'));
ok('executable attachment flagged', hasSignal(signals.run(attach), 'risky-attachment'));
ok('attachment name extracted', parse.extractAttachmentNames('filename="invoice.pdf.exe"')[0] === 'invoice.pdf.exe');

// missing authentication header
var noAuth = parse.parse('From: a@example.com\r\n\r\nhi');
ok('missing authentication results noted', hasSignal(signals.run(noAuth), 'auth-missing'));

// no received headers
ok('missing route noted', hasSignal(signals.run(noAuth), 'no-received'));

// a check that throws must not take the tool down
var broken = { headers: [], from: { name: null, address: null, domain: null }, links: null, authResults: [], received: [] };
var brokenSignals = signals.run(broken);
ok('broken input still returns a list', Array.isArray(brokenSignals));
ok('broken input reports a check error', hasSignal(brokenSignals, 'check-error'));

// --- helpers ------------------------------------------------------------

eq('levenshtein distance', signals.levenshtein('paypal', 'paypa1'), 1);
eq('registrable domain keeps co.in', signals.registrable('mail.icicibank.co.in'), 'icicibank.co.in');
eq('registrable domain plain', signals.registrable('a.b.example.com'), 'example.com');
ok('sameSite matches subdomains', signals.sameSite('mail.example.com', 'example.com'));
ok('sameSite rejects different sites', !signals.sameSite('example.com', 'example.net'));
eq('brand lookup by domain', signals.brandClaimed('PayPal Security').name, 'PayPal');

// --- scoring ------------------------------------------------------------

eq('high weight', score.WEIGHTS.high, 25);
eq('band for 25', score.score([{ severity: 'high' }]).band, 'suspicious');
eq('band for 24', score.score([{ severity: 'medium' }, { severity: 'medium' }]).band, 'few-signals');
eq('unknown severity ignored', score.score([{ severity: 'nonsense' }]).score, 0);
eq('sorting puts high first', score.sortSignals([{ severity: 'low' }, { severity: 'high' }, { severity: 'medium' }])[0].severity, 'high');
eq('score handles empty input', score.score([]).score, 0);

// --- report -------------------------------------------------------------

console.log('');
if (failed) {
  console.log('FAILED ' + failed + ' of ' + (passed + failed));
  failures.forEach(function (f) { console.log('  - ' + f); });
  process.exit(1);
}
console.log('All ' + passed + ' tests passed.');
