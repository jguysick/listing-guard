'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { JSDOM, VirtualConsole, requestInterceptor } = require('jsdom');

const INDEX = path.join(__dirname, '..', 'dist', 'index.html');

// The page test loads the scripts from dist/ but skips the stylesheet.
// Styles are checked by eye in a browser; the test checks structure and behavior.
const resources = {
  interceptors: [
    requestInterceptor((request) => {
      const pathname = new URL(request.url).pathname;
      if (pathname.endsWith('.css')) {
        return new Response('', { status: 200, headers: { 'Content-Type': 'text/css' } });
      }
      return undefined;
    })
  ]
};

async function loadPage(t) {
  const errors = [];
  const network = [];
  const virtualConsole = new VirtualConsole();
  virtualConsole.on('jsdomError', (error) => errors.push(error));

  const dom = await JSDOM.fromFile(INDEX, {
    runScripts: 'dangerously',
    resources,
    pretendToBeVisual: true,
    virtualConsole,
    beforeParse(window) {
      window.fetch = (...args) => {
        network.push(['fetch', args]);
        return Promise.reject(new Error('Network calls are not allowed.'));
      };
      window.XMLHttpRequest = function BlockedXHR() {
        network.push(['xhr']);
        throw new Error('Network calls are not allowed.');
      };
      window.navigator.sendBeacon = (...args) => {
        network.push(['sendBeacon', args]);
        return false;
      };
    }
  });

  t.after(() => dom.window.close());

  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Page did not finish loading.')), 4000);
    function done() {
      clearTimeout(timer);
      resolve();
    }
    if (dom.window.document.readyState === 'complete') {
      done();
    } else {
      dom.window.addEventListener('load', done, { once: true });
    }
  });

  return { window: dom.window, document: dom.window.document, errors, network };
}

function click(window, element) {
  element.dispatchEvent(new window.MouseEvent('click', { bubbles: true, cancelable: true }));
}

function analyzeSample(window, document, sampleId) {
  const sampleButton = document.querySelector('[data-sample="' + sampleId + '"]');
  assert.ok(sampleButton, 'missing sample button ' + sampleId);
  click(window, sampleButton);
  assert.ok(document.getElementById('listing-input').value.length > 40, 'sample should fill the text box');
  click(window, document.getElementById('analyze-button'));
}

test('the built page loads locally, uses no network, and shows the limits', async (t) => {
  const { document, errors, network } = await loadPage(t);

  assert.deepEqual(errors, []);
  assert.deepEqual(network, []);
  assert.match(document.title, /Listing Guard/);
  assert.ok(document.querySelector('#hero-title'));
  assert.equal(document.querySelectorAll('#sample-buttons .sample-button').length, 3);
  assert.ok(document.querySelectorAll('#rule-preview .rule-item').length >= 10);

  const assets = Array.from(document.querySelectorAll('script[src], link[rel="stylesheet"]'));
  assert.ok(assets.length >= 5);
  assets.forEach((asset) => {
    const url = asset.getAttribute('src') || asset.getAttribute('href');
    assert.match(url, /^\.\//, 'asset should be local: ' + url);
  });

  const limits = document.getElementById('limits-note');
  assert.equal(limits.hidden, false);
  assert.match(limits.textContent, /What this does not tell you:/);
  assert.match(limits.textContent, /does not prove a listing is real or fake/);
  assert.match(limits.textContent, /not legal advice/);
  assert.match(document.querySelector('.footer').textContent, /not legal advice/);

  assert.equal(document.getElementById('result-empty').hidden, false);
  assert.equal(document.getElementById('result-content').hidden, true);
});

test('a clean listing gives a low risk result on the page', async (t) => {
  const { window, document, errors, network } = await loadPage(t);

  analyzeSample(window, document, 'clean');

  assert.equal(document.getElementById('result-empty').hidden, true);
  assert.equal(document.getElementById('result-content').hidden, false);
  assert.equal(document.getElementById('result-panel').dataset.risk, 'low');
  assert.equal(document.getElementById('result-risk').textContent, 'Low risk');
  assert.ok(Number(document.getElementById('result-score').textContent) < 12);
  assert.match(document.getElementById('result-summary').textContent, /not a guarantee/);
  assert.match(document.getElementById('findings-count').textContent, /No signs found/);
  assert.match(document.getElementById('findings-list').textContent, /No common scam signs matched/);
  assert.equal(document.getElementById('limits-note').hidden, false);
  assert.match(document.getElementById('result-limits').textContent, /does not prove/);
  assert.deepEqual(errors, []);
  assert.deepEqual(network, []);
});

test('a wire-transfer scam gives a high risk result with quoted lines and reasons', async (t) => {
  const { window, document, errors, network } = await loadPage(t);

  analyzeSample(window, document, 'wire');

  assert.equal(document.getElementById('result-panel').dataset.risk, 'high');
  assert.equal(document.getElementById('result-risk').textContent, 'High risk');
  assert.equal(document.getElementById('result-score').textContent, '100');
  assert.equal(document.getElementById('result-meter').getAttribute('aria-valuenow'), '100');
  assert.equal(document.getElementById('result-meter-fill').style.width, '100%');
  assert.match(document.getElementById('result-summary').textContent, /Do not send money/);
  assert.match(document.getElementById('findings-count').textContent, /[0-9]+ signs found/);

  const inputText = document.getElementById('listing-input').value;
  const cards = Array.from(document.querySelectorAll('#findings-list .finding'));
  assert.ok(cards.length >= 8, 'expected at least 8 finding cards');

  cards.forEach((card) => {
    const quote = card.querySelector('.finding__quote-text');
    const reason = card.querySelector('.finding__reason');
    const title = card.querySelector('.finding__title');
    const weight = card.querySelector('.finding__weight');
    const tip = card.querySelector('.finding__tip');
    assert.ok(title && title.textContent.length > 3, 'finding needs a title');
    assert.ok(quote && quote.textContent.length > 3, 'finding needs the line it came from');
    assert.ok(inputText.includes(quote.textContent), 'quoted line must be in the pasted text');
    assert.ok(reason && reason.textContent.length > 20, 'finding needs a reason');
    assert.match(reason.textContent, /\.$/, 'reason should be a full sentence');
    assert.ok(weight && /^\+\d+$/.test(weight.textContent), 'finding needs a weight');
    assert.ok(tip && /Safer move:/.test(tip.textContent), 'finding needs a safer move');
  });

  const wireCard = cards.find((card) => card.dataset.rule === 'wire-gift-card-payment');
  assert.ok(wireCard, 'expected the wire-transfer finding');
  assert.equal(wireCard.querySelector('.finding__title').textContent, 'Wire or gift-card payment');
  assert.match(wireCard.querySelector('.finding__quote-text').textContent, /wire the first month's rent/);
  assert.match(wireCard.querySelector('.finding__quote-label').textContent, /^Line \d+$/);
  assert.equal(wireCard.querySelector('.finding__weight').textContent, '+40');

  assert.match(document.getElementById('result-status').textContent, /High risk/);
  assert.equal(document.getElementById('limits-note').hidden, false);
  assert.match(document.querySelector('.result-reminder').textContent, /What this does not tell you:/);
  assert.match(document.getElementById('result-limits').textContent, /does not prove a listing is real or fake/);
  assert.equal(document.getElementById('result-limits').hidden, false);
  assert.deepEqual(errors, []);
  assert.deepEqual(network, []);
});

test('a pasted text-message scam is checked and a phone-code sign is shown', async (t) => {
  const { window, document, errors, network } = await loadPage(t);
  const input = document.getElementById('listing-input');

  input.value = 'Hi, I have a place for $650 a month, no credit check. Send me the code you just got on your phone and I will hold it for you.';
  input.dispatchEvent(new window.Event('input', { bubbles: true }));
  click(window, document.getElementById('analyze-button'));

  assert.equal(document.getElementById('result-content').hidden, false);
  const cards = Array.from(document.querySelectorAll('#findings-list .finding'));
  const codeCard = cards.find((card) => card.dataset.rule === 'phone-code-request');
  assert.ok(codeCard, 'expected the phone-code finding');
  assert.equal(codeCard.querySelector('.finding__title').textContent, 'Asks for a code from your phone');
  assert.ok(input.value.includes(codeCard.querySelector('.finding__quote-text').textContent));
  assert.ok(cards.some((card) => card.dataset.rule === 'too-good-price'));
  assert.ok(['caution', 'high'].includes(document.getElementById('result-panel').dataset.risk));
  assert.deepEqual(errors, []);
  assert.deepEqual(network, []);
});

test('empty input shows an error, and Clear resets the page', async (t) => {
  const { window, document, errors, network } = await loadPage(t);

  click(window, document.getElementById('analyze-button'));
  assert.equal(document.getElementById('input-error').hidden, false);
  assert.match(document.getElementById('input-error').textContent, /Paste a listing or message first/);
  assert.equal(document.getElementById('listing-input').getAttribute('aria-invalid'), 'true');
  assert.equal(document.getElementById('result-content').hidden, true);

  analyzeSample(window, document, 'text');
  assert.equal(document.getElementById('result-content').hidden, false);
  assert.equal(document.getElementById('result-panel').dataset.risk, 'high');

  click(window, document.getElementById('clear-button'));
  assert.equal(document.getElementById('listing-input').value, '');
  assert.equal(document.getElementById('input-error').hidden, true);
  assert.equal(document.getElementById('listing-input').hasAttribute('aria-invalid'), false);
  assert.equal(document.getElementById('result-content').hidden, true);
  assert.equal(document.getElementById('result-empty').hidden, false);
  assert.equal(document.getElementById('char-count').textContent, '0 / 12,000');
  assert.equal(document.querySelectorAll('.sample-button.is-loaded').length, 0);
  assert.match(document.getElementById('result-status').textContent, /Cleared/);
  assert.deepEqual(errors, []);
  assert.deepEqual(network, []);
});
