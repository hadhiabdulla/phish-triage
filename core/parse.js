/*
 * parse.js - turn a raw email source into the facts the analyser reasons over.
 *
 * No dependencies, no network. Everything here is string handling so it can be
 * tested directly with node.
 */
(function (root, factory) {
  var api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.MailParse = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // Split the raw source into the header block and the body at the first
  // empty line. Returns unfolded headers as ordered pairs.
  function splitHeaders(raw) {
    var text = String(raw || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    var idx = text.indexOf('\n\n');
    var head = idx === -1 ? text : text.slice(0, idx);
    var body = idx === -1 ? '' : text.slice(idx + 2);
    var lines = head.split('\n');
    var unfolded = [];
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      if (/^[ \t]/.test(line) && unfolded.length) {
        unfolded[unfolded.length - 1] += ' ' + line.trim();
      } else if (line.trim() !== '') {
        unfolded.push(line);
      }
    }
    var headers = [];
    for (var j = 0; j < unfolded.length; j++) {
      var at = unfolded[j].indexOf(':');
      if (at === -1) continue;
      headers.push({
        name: unfolded[j].slice(0, at).trim().toLowerCase(),
        value: unfolded[j].slice(at + 1).trim()
      });
    }
    return { headers: headers, body: body };
  }

  function get(headers, name) {
    var wanted = String(name).toLowerCase();
    for (var i = 0; i < headers.length; i++) {
      if (headers[i].name === wanted) return headers[i].value;
    }
    return '';
  }

  function getAll(headers, name) {
    var wanted = String(name).toLowerCase();
    var out = [];
    for (var i = 0; i < headers.length; i++) {
      if (headers[i].name === wanted) out.push(headers[i].value);
    }
    return out;
  }

  // "Support Team <help@example.com>" -> { name, address, domain }
  function parseAddress(value) {
    var v = String(value || '').trim();
    if (!v) return { name: '', address: '', domain: '' };
    var name = '';
    var address = '';
    var angle = v.match(/^(.*)<([^>]+)>\s*$/);
    if (angle) {
      name = angle[1].trim().replace(/^"|"$/g, '').trim();
      address = angle[2].trim();
    } else {
      address = v;
    }
    var at = address.lastIndexOf('@');
    var domain = at === -1 ? '' : address.slice(at + 1).trim().toLowerCase().replace(/[.,;>]+$/, '');
    return { name: name, address: address.toLowerCase(), domain: domain };
  }

  // Received headers read bottom-up: the last one is the hop nearest the
  // sender. We keep both the raw order and the sender-first order.
  function parseReceived(values) {
    var hops = [];
    for (var i = values.length - 1; i >= 0; i--) {
      var raw = values[i];
      var from = raw.match(/from\s+([^\s;()]+)/i);
      var by = raw.match(/by\s+([^\s;()]+)/i);
      var ip = raw.match(/\[([0-9a-fA-F:.]+)\]/);
      hops.push({
        raw: raw,
        from: from ? from[1] : '',
        by: by ? by[1] : '',
        ip: ip ? ip[1] : ''
      });
    }
    return hops;
  }

  // Authentication-Results can appear more than once (one per hop). Collect
  // every spf/dkim/dmarc verdict we can see, newest first.
  function parseAuthResults(values) {
    var results = [];
    for (var i = 0; i < values.length; i++) {
      var v = values[i];
      var methods = ['spf', 'dkim', 'dmarc'];
      for (var m = 0; m < methods.length; m++) {
        var re = new RegExp(methods[m] + '\\s*=\\s*([a-z]+)', 'i');
        var hit = v.match(re);
        if (hit) results.push({ method: methods[m], result: hit[1].toLowerCase(), header: v });
      }
    }
    return results;
  }

  function decodeQuotedPrintable(text) {
    return String(text)
      .replace(/=\n/g, '')
      .replace(/(?:=[0-9A-Fa-f]{2})+/g, function (chunk) {
        var bytes = chunk.split('=').slice(1).map(function (hex) { return parseInt(hex, 16); });
        var escaped = bytes.map(function (b) { return '%' + ('0' + b.toString(16)).slice(-2); }).join('');
        try {
          return decodeURIComponent(escaped);
        } catch (err) {
          return chunk;
        }
      });
  }

  // Split a multipart body into parts by boundary. Deliberately shallow: we
  // only need the text and html parts.
  function splitMultipart(body, boundary) {
    if (!boundary) return [];
    var marker = '--' + boundary;
    var pieces = String(body).split(marker);
    var parts = [];
    for (var i = 1; i < pieces.length; i++) {
      var piece = pieces[i];
      if (/^--/.test(piece)) break; // closing boundary
      var trimmed = piece.replace(/^\n/, '');
      var split = splitHeaders(trimmed);
      parts.push({
        headers: split.headers,
        body: split.body,
        type: get(split.headers, 'content-type').toLowerCase(),
        encoding: get(split.headers, 'content-transfer-encoding').toLowerCase()
      });
    }
    return parts;
  }

  function bodyText(body, headers) {
    var contentType = get(headers, 'content-type');
    var boundaryMatch = contentType.match(/boundary="?([^";]+)"?/i);
    if (!boundaryMatch) {
      var encoding = get(headers, 'content-transfer-encoding').toLowerCase();
      if (encoding === 'base64') return { text: '', html: '' };
      var flat = encoding === 'quoted-printable' ? decodeQuotedPrintable(body) : body;
      var isHtml = contentType.toLowerCase().indexOf('text/html') === 0;
      return { text: isHtml ? '' : flat, html: isHtml ? flat : '' };
    }
    var parts = splitMultipart(body, boundaryMatch[1]);
    var out = { text: '', html: '' };
    for (var i = 0; i < parts.length; i++) {
      var part = parts[i];
      if (part.type.indexOf('multipart/') === 0) {
        var nested = bodyText(part.body, part.headers);
        out.text += nested.text;
        out.html += nested.html;
        continue;
      }
      var content = part.encoding === 'quoted-printable' ? decodeQuotedPrintable(part.body) : part.body;
      if (part.encoding === 'base64') continue;
      if (part.type.indexOf('text/html') === 0) out.html += content;
      else if (part.type.indexOf('text/plain') === 0 || part.type === '') out.text += content;
    }
    return out;
  }

  // Every link we can see, with the visible text kept separate from the
  // destination so a mismatch can be reported.
  function extractLinks(text, html) {
    var links = [];
    var seen = {};
    var anchor = /<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
    var m;
    while ((m = anchor.exec(html || '')) !== null) {
      var href = m[1].trim();
      var label = m[2].replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
      var key = href + '|' + label;
      if (seen[key]) continue;
      seen[key] = true;
      links.push({ href: href, text: label, source: 'anchor' });
    }
    var bare = /https?:\/\/[^\s<>"'()]+/gi;
    var combined = String(text || '') + ' ' + String(html || '');
    while ((m = bare.exec(combined)) !== null) {
      var url = m[0].replace(/[.,;:]+$/, '');
      var already = links.some(function (l) { return l.href === url; });
      if (!already) links.push({ href: url, text: '', source: 'text' });
    }
    return links;
  }

  function hostOf(url) {
    var m = String(url || '').match(/^[a-z]+:\/\/([^/?#]+)/i);
    if (!m) return '';
    var host = m[1].toLowerCase();
    var at = host.lastIndexOf('@');
    if (at !== -1) host = host.slice(at + 1);
    host = host.replace(/:\d+$/, '');
    return host;
  }

  // Attachment names can sit in the top-level headers or inside a part, so we
  // scan the whole source rather than just the header block.
  function extractAttachmentNames(raw) {
    var names = [];
    var re = /filename\*?=\s*"?([^";\r\n]+)"?/gi;
    var m;
    while ((m = re.exec(String(raw || ''))) !== null) {
      var name = m[1].trim();
      if (name && names.indexOf(name) === -1) names.push(name);
    }
    return names;
  }

  function parse(raw) {
    var split = splitHeaders(raw);
    var headers = split.headers;
    var bodies = bodyText(split.body, headers);
    return {
      headers: headers,
      raw: String(raw || ''),
      from: parseAddress(get(headers, 'from')),
      replyTo: parseAddress(get(headers, 'reply-to')),
      returnPath: parseAddress(get(headers, 'return-path')),
      sender: parseAddress(get(headers, 'sender')),
      subject: get(headers, 'subject'),
      date: get(headers, 'date'),
      messageId: get(headers, 'message-id'),
      received: parseReceived(getAll(headers, 'received')),
      authResults: parseAuthResults(getAll(headers, 'authentication-results')),
      text: bodies.text,
      html: bodies.html,
      links: extractLinks(bodies.text, bodies.html),
      attachmentNames: extractAttachmentNames(raw)
    };
  }

  return {
    parse: parse,
    splitHeaders: splitHeaders,
    parseAddress: parseAddress,
    parseReceived: parseReceived,
    parseAuthResults: parseAuthResults,
    extractLinks: extractLinks,
    hostOf: hostOf,
    extractAttachmentNames: extractAttachmentNames,
    decodeQuotedPrintable: decodeQuotedPrintable
  };
});
