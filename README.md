# PhishTriage

Paste a raw email source and see, one reason at a time, why it might be a phishing attempt. Every signal names the evidence it used, and the tool says plainly what it cannot see.

No build step, no dependencies, no server, no network calls. Open `index.html` in a browser and paste a message.

## Why

People are told "check the sender" and "hover the link", but a suspicious email does not announce which detail is wrong. The visible name is free text; the address, the Reply-To, the envelope sender, the authentication results and the real destination of a link are all in the headers, and almost nobody reads them. PhishTriage reads them and explains the mismatch in ordinary words, so the next message is easier to judge without the tool.

It is built for the case where someone forwards you "is this real?" and you have thirty seconds: paste the source, read the list, see which link actually goes where.

## What it checks

| Check | What it means |
| --- | --- |
| Display name claims a brand, domain does not | `"ICICI Bank" <alerts@icici-verify.top>` |
| Display name contains a different address | `"billing@yourbank.com" <invoice@attacker.example>` |
| Reply-To goes to another site | answering the message writes to someone else |
| Return-Path disagrees with From | the envelope sender is not the visible sender |
| SPF, DKIM, DMARC results | `fail`, `softfail`, `none` from the receiving server |
| Lookalike domain | one or two characters from a brand domain (`micros0ft.com`) |
| Punycode domain | `xn--` names that render as ordinary letters |
| Link to a bare IP address | `http://203.0.113.9/login` |
| Link text shows one host, opens another | `icicibank.com` in the text, `evil.example` in the href |
| URL credentials | `https://bank.com@evil.example/` |
| Shortener | bit.ly, tinyurl and friends hide the destination |
| Cheap TLD | `.top`, `.zip`, `.tk`, `.click` and similar |
| Free mailbox claiming a brand | `Netflix Support <netflix.helpdesk@gmail.com>` |
| Urgency language | "within 24 hours", "account will be suspended" |
| Credential request | password, OTP, PIN, CVV, net banking |
| Executable attachment | `.exe`, `.js`, `.lnk`, `.iso`, double extensions |
| Route anomalies | no Received headers, or a single hop |

Each signal is weighted (strong, worth a look, weak) and the total is capped at 100. The bands are **looks like phishing** (50+), **suspicious** (25+), **few signals** (1+) and **no signals found**.

## What it cannot do

It reads headers, body text and links. It cannot see sender reputation, whether the domain was registered last week, whether you have written to this person before, or what a page does after you click. A low score is not a clean bill of health and a high score is not proof. The scoring is a sorting aid, not a probability.

Rule-based detection also has a ceiling: a well-written phish from a compromised but legitimate account will pass the authentication checks and may show few signals. That limitation is real and it is why every result says what it does not know.

## Run it

```
open index.html
```

Or serve the folder with any static server. To see the demo message without pasting anything, open `index.html?sample=suspicious` or `index.html?sample=clean`.

## Tests

```
node tests.js
```

63 assertions over the parser, each signal, the scoring bands and the helper functions: header unfolding, address parsing, multipart bodies, quoted-printable decoding, link extraction, lookalike and punycode detection, anchor-text mismatch, attachment names, the "a check threw and the tool survived" path, and the band boundaries.

The tests are automated checks of the code's own behaviour on synthetic input. They are not user testing.

## Layout

```
index.html          the page
styles.css          the styles
app.js              wiring and rendering
core/parse.js       header, address, multipart and link parsing
core/signals.js     the checks
core/score.js       weights and bands
tests.js            node tests.js
```

## How this was made

The code was written by an AI assistant (Claude) working under my direction. I set what the tool should check and what it should refuse to claim; the assistant wrote the code and the tests. No licence has been added to this repository.
