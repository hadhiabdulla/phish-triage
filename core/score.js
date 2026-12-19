/*
 * score.js - turn a list of signals into one number and a plain band.
 *
 * The score is a sorting aid, not a probability. It exists so a person can
 * decide what to open first, and it is capped so that many weak signals
 * cannot outweigh a strong one.
 */
(function (root, factory) {
  var api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.MailScore = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var WEIGHTS = { high: 25, medium: 12, low: 5 };

  var BANDS = [
    { min: 50, key: 'likely-phishing', label: 'Looks like phishing', advice: 'Do not click anything, do not reply, and do not open attachments. If it claims to be a company you use, open their site yourself by typing the address, and check the account there.' },
    { min: 25, key: 'suspicious', label: 'Suspicious', advice: 'Several things do not add up. Treat links and attachments as unsafe until you have confirmed the sender another way, for example by phoning the number on your own card or statement.' },
    { min: 1, key: 'few-signals', label: 'Few signals', advice: 'Nothing decisive here, but this is a heuristic check on headers and text. If the message asks you to log in or pay, open the site yourself rather than through the email.' },
    { min: 0, key: 'clean', label: 'No signals found', advice: 'No checks fired. That is not a clean bill of health: this tool only reads headers, text and links, and it cannot see reputation, history or whether the sender knows you.' }
  ];

  function score(signals) {
    var list = signals || [];
    var total = 0;
    var counts = { high: 0, medium: 0, low: 0 };
    for (var i = 0; i < list.length; i++) {
      var severity = list[i].severity;
      if (WEIGHTS[severity]) {
        total += WEIGHTS[severity];
        counts[severity] += 1;
      }
    }
    if (total > 100) total = 100;
    var band = BANDS[BANDS.length - 1];
    for (var j = 0; j < BANDS.length; j++) {
      if (total >= BANDS[j].min) { band = BANDS[j]; break; }
    }
    return {
      score: total,
      band: band.key,
      label: band.label,
      advice: band.advice,
      counts: counts,
      total: list.length
    };
  }

  function sortSignals(signals) {
    var order = { high: 0, medium: 1, low: 2 };
    function rank(severity) {
      return Object.prototype.hasOwnProperty.call(order, severity) ? order[severity] : 9;
    }
    return (signals || []).slice().sort(function (a, b) {
      return rank(a.severity) - rank(b.severity);
    });
  }

  return { score: score, sortSignals: sortSignals, WEIGHTS: WEIGHTS, BANDS: BANDS };
});
