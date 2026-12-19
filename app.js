/*
 * app.js - wire the page to the three core modules.
 *
 * Nothing here makes a network request. The raw message never leaves the tab.
 */
(function () {
  'use strict';

  var source = document.getElementById('source');
  var result = document.getElementById('result');
  var count = document.getElementById('count');

  var SAMPLE = [
    'Return-Path: <bounce@mail-relay-9.top>',
    'Received: from smtp.mail-relay-9.top (mail-relay-9.top [203.0.113.9])',
    '\tby mx.yourprovider.net with SMTP id 4f2a1c; Tue, 15 Dec 2026 02:14:07 +0530',
    'Authentication-Results: mx.yourprovider.net; spf=softfail smtp.mailfrom=mail-relay-9.top;',
    '\tdkim=none; dmarc=fail header.from=icicibank.com',
    'From: "ICICI Bank Alert" <alerts@icici-verify.top>',
    'Reply-To: recovery-desk@mail-relay-9.top',
    'To: you@yourprovider.net',
    'Subject: Urgent: verify your account within 24 hours',
    'Date: Tue, 15 Dec 2026 02:13:58 +0530',
    'Message-ID: <20261215021358.4f2a1c@mail-relay-9.top>',
    'Content-Type: multipart/alternative; boundary="B1"',
    '',
    '--B1',
    'Content-Type: text/plain; charset="utf-8"',
    '',
    'Dear customer,',
    '',
    'We detected unusual activity on your account. Your account will be suspended',
    'unless you confirm your identity within 24 hours.',
    '',
    'Verify now: http://203.0.113.9/icici/login',
    '',
    'You will need your net banking password and the OTP sent to your phone.',
    '',
    'ICICI Bank Customer Care',
    '--B1',
    'Content-Type: text/html; charset="utf-8"',
    '',
    '<p>Dear customer,</p>',
    '<p>We detected unusual activity on your account. Your account will be suspended unless you confirm your identity within 24 hours.</p>',
    '<p><a href="http://203.0.113.9/icici/login">https://www.icicibank.com/login</a></p>',
    '<p>You will need your net banking password and the OTP sent to your phone.</p>',
    '--B1--'
  ].join('\r\n');

  var CLEAN = [
    'Return-Path: <notes@example.edu>',
    'Received: from mail.example.edu (mail.example.edu [198.51.100.20])',
    '\tby mx.yourprovider.net with ESMTPS id 91bb2e; Mon, 14 Dec 2026 18:02:11 +0530',
    'Received: from laptop.example.edu (laptop.example.edu [198.51.100.44])',
    '\tby mail.example.edu with ESMTPSA id 77aa10; Mon, 14 Dec 2026 18:02:09 +0530',
    'Authentication-Results: mx.yourprovider.net; spf=pass smtp.mailfrom=example.edu;',
    '\tdkim=pass header.d=example.edu; dmarc=pass header.from=example.edu',
    'From: Priya <priya@example.edu>',
    'Reply-To: priya@example.edu',
    'To: you@yourprovider.net',
    'Subject: Notes from Friday, and the lab sheet',
    'Date: Mon, 14 Dec 2026 18:02:07 +0530',
    'Message-ID: <77aa10@example.edu>',
    'Content-Type: text/plain; charset="utf-8"',
    '',
    'Here are the notes we discussed, and the lab sheet for next week.',
    'The reading is chapter 4, pages 90 to 118.'
  ].join('\r\n');

  function escapeHtml(text) {
    return String(text === undefined || text === null ? '' : text)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function severityLabel(severity) {
    if (severity === 'high') return 'Strong';
    if (severity === 'medium') return 'Worth a look';
    return 'Weak';
  }

  function renderSignals(list) {
    var items = list.map(function (signal) {
      var evidence = signal.evidence
        ? '<code>' + escapeHtml(String(signal.evidence).slice(0, 300)) + '</code>'
        : '';
      return '<li class="sev-' + escapeHtml(signal.severity) + '">' +
        '<h3><span class="chip">' + escapeHtml(severityLabel(signal.severity)) + '</span>' + escapeHtml(signal.title) + '</h3>' +
        '<p>' + escapeHtml(signal.why) + '</p>' +
        evidence +
        '</li>';
    });
    return '<ul class="signals">' + items.join('') + '</ul>';
  }

  function render(raw) {
    if (!raw || !raw.trim()) {
      result.innerHTML = '<p class="empty">Nothing to read yet. Paste the message source first.</p>';
      count.textContent = '';
      return;
    }
    var parsed = window.MailParse.parse(raw);
    var found = window.MailScore.sortSignals(window.MailSignals.run(parsed));
    var verdict = window.MailScore.score(found);

    var subject = parsed.subject || '(no subject)';
    var from = parsed.from.address || '(no From header)';
    var linkCount = parsed.links.length;

    var verdictHtml =
      '<div class="verdict band-' + escapeHtml(verdict.band) + '">' +
        '<div class="band">' + escapeHtml(verdict.label) + '</div>' +
        '<div class="meter"><span style="width:' + verdict.score + '%"></span></div>' +
        '<div class="meta">' +
          '<span><strong>' + verdict.score + '</strong> / 100</span>' +
          '<span><strong>' + verdict.counts.high + '</strong> strong</span>' +
          '<span><strong>' + verdict.counts.medium + '</strong> worth a look</span>' +
          '<span><strong>' + verdict.counts.low + '</strong> weak</span>' +
        '</div>' +
        '<p class="advice">' + escapeHtml(verdict.advice) + '</p>' +
      '</div>' +
      '<div class="meta" style="margin-bottom:14px">' +
        '<span>From <strong>' + escapeHtml(from) + '</strong></span>' +
        '<span>Subject <strong>' + escapeHtml(subject) + '</strong></span>' +
        '<span><strong>' + linkCount + '</strong> link' + (linkCount === 1 ? '' : 's') + '</span>' +
      '</div>';

    var body = found.length
      ? renderSignals(found)
      : '<p class="empty">No checks fired on this message. See the note below on what that does and does not mean.</p>';

    result.innerHTML = verdictHtml + body;
    count.textContent = found.length + ' signal' + (found.length === 1 ? '' : 's');
  }

  document.getElementById('analyse').addEventListener('click', function () {
    render(source.value);
  });

  document.getElementById('sample').addEventListener('click', function () {
    source.value = SAMPLE;
    render(source.value);
  });

  document.getElementById('clear').addEventListener('click', function () {
    source.value = '';
    render('');
    source.focus();
  });

  source.addEventListener('keydown', function (event) {
    if ((event.metaKey || event.ctrlKey) && event.key === 'Enter') {
      render(source.value);
    }
  });

  // expose both samples, and let a link open straight into one of them
  window.PhishTriageSample = { suspicious: SAMPLE, clean: CLEAN };

  var wanted = (location.search.match(/[?&]sample=([a-z]+)/) || [])[1];
  if (wanted === 'clean') {
    source.value = CLEAN;
    render(source.value);
  } else if (wanted === 'suspicious') {
    source.value = SAMPLE;
    render(source.value);
  }
})();
