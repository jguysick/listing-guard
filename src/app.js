/*
 * Listing Guard page code.
 * Uses the rule engine and the generated rules file. No network calls.
 */
(function () {
  'use strict';

  function byId(id) {
    return document.getElementById(id);
  }

  var engine = window.ListingGuardEngine;
  var rules = window.LISTING_GUARD_RULES;
  var samples = Array.isArray(window.LISTING_GUARD_SAMPLES) ? window.LISTING_GUARD_SAMPLES : [];

  var els = {
    input: byId('listing-input'),
    charCount: byId('char-count'),
    error: byId('input-error'),
    sampleButtons: byId('sample-buttons'),
    analyze: byId('analyze-button'),
    clear: byId('clear-button'),
    panel: byId('result-panel'),
    empty: byId('result-empty'),
    content: byId('result-content'),
    risk: byId('result-risk'),
    score: byId('result-score'),
    meter: byId('result-meter'),
    meterFill: byId('result-meter-fill'),
    summary: byId('result-summary'),
    heading: byId('result-heading'),
    findingsCount: byId('findings-count'),
    findingsList: byId('findings-list'),
    edit: byId('edit-button'),
    status: byId('result-status'),
    limitsText: byId('limits-text'),
    resultLimits: byId('result-limits'),
    rulePreview: byId('rule-preview')
  };

  if (!engine || !rules || !els.input) {
    if (els.error) {
      els.error.textContent = 'Listing Guard could not load. Reload the page and try again.';
      els.error.hidden = false;
    }
    if (els.analyze) {
      els.analyze.disabled = true;
    }
    return;
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined) {
      node.textContent = text;
    }
    return node;
  }

  function prefersReducedMotion() {
    return Boolean(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  }

  function scrollToNode(node, block) {
    if (node && typeof node.scrollIntoView === 'function') {
      node.scrollIntoView({
        behavior: prefersReducedMotion() ? 'auto' : 'smooth',
        block: block || 'start'
      });
    }
  }

  function focusWithoutScroll(node) {
    if (node && typeof node.focus === 'function') {
      try {
        node.focus({ preventScroll: true });
      } catch (error) {
        node.focus();
      }
    }
  }

  function showError(message) {
    els.error.textContent = message;
    els.error.hidden = false;
    els.input.setAttribute('aria-invalid', 'true');
  }

  function hideError() {
    els.error.textContent = '';
    els.error.hidden = true;
    els.input.removeAttribute('aria-invalid');
  }

  function updateCharCount() {
    var length = els.input.value.length;
    els.charCount.textContent = length.toLocaleString('en-US') + ' / 12,000';
  }

  function clearLoadedSample() {
    var buttons = els.sampleButtons.querySelectorAll('.sample-button');
    for (var i = 0; i < buttons.length; i += 1) {
      buttons[i].classList.remove('is-loaded');
    }
  }

  function resetResult() {
    els.content.hidden = true;
    els.empty.hidden = false;
    delete els.panel.dataset.risk;
    delete els.panel.dataset.state;
    els.findingsList.replaceChildren();
    els.meterFill.style.width = '0%';
    els.meter.setAttribute('aria-valuenow', '0');
    els.risk.textContent = '';
    els.score.textContent = '0';
    els.summary.textContent = '';
    els.findingsCount.textContent = '';
  }

  function renderSamples() {
    els.sampleButtons.replaceChildren();
    samples.forEach(function (sample) {
      if (!sample || !sample.id || !sample.text) {
        return;
      }
      var button = el('button', 'sample-button', sample.label || sample.id);
      button.type = 'button';
      button.dataset.sample = sample.id;
      button.addEventListener('click', function () {
        els.input.value = sample.text;
        clearLoadedSample();
        button.classList.add('is-loaded');
        hideError();
        updateCharCount();
        els.status.textContent = 'Sample loaded. Press Check for scam signs.';
        focusWithoutScroll(els.analyze);
      });
      els.sampleButtons.appendChild(button);
    });
  }

  function renderRulePreview() {
    els.rulePreview.replaceChildren();
    rules.rules.forEach(function (rule, index) {
      var item = el('li', 'rule-item');
      var number = String(index + 1);
      if (number.length < 2) {
        number = '0' + number;
      }
      item.appendChild(el('span', 'rule-item__num', number));
      item.appendChild(el('span', 'rule-item__title', rule.title));
      item.appendChild(el('span', 'rule-item__tag', rule.category));
      els.rulePreview.appendChild(item);
    });
  }

  function makeFinding(finding) {
    var item = el('li', 'finding finding--' + finding.strength);
    item.dataset.rule = finding.id;

    var top = el('div', 'finding__top');
    top.appendChild(el('p', 'finding__kicker', finding.category + ' · ' + finding.strengthLabel));
    var weight = el('span', 'finding__weight', '+' + finding.weight);
    weight.setAttribute('aria-label', 'Weight ' + finding.weight + ' out of 100');
    top.appendChild(weight);
    item.appendChild(top);

    item.appendChild(el('h4', 'finding__title', finding.title));

    var quote = el('div', 'finding__quote');
    quote.appendChild(el('span', 'finding__quote-label', 'Line ' + finding.lineNumber));
    quote.appendChild(el('p', 'finding__quote-text', finding.line));
    item.appendChild(quote);

    item.appendChild(el('p', 'finding__reason', finding.reason));

    var tip = el('p', 'finding__tip');
    tip.appendChild(el('strong', null, 'Safer move: '));
    tip.appendChild(document.createTextNode(finding.tip));
    item.appendChild(tip);

    return item;
  }

  function renderNoFindings() {
    var item = el('li', 'finding-none');
    item.appendChild(el('p', 'finding-none__title', 'No common scam signs matched.'));
    item.appendChild(el('p', 'finding-none__text', 'That is a good start, not a guarantee. Keep checking the owner, the home, and the payment details.'));
    els.findingsList.appendChild(item);
  }

  function renderResult(result) {
    els.panel.dataset.risk = result.riskKey;
    els.panel.dataset.state = 'result';
    els.risk.textContent = result.riskLabel;
    els.score.textContent = String(result.score);
    els.summary.textContent = result.summary;
    els.meter.setAttribute('aria-valuenow', String(result.score));
    els.meterFill.style.width = result.score + '%';

    var count = result.findingsCount;
    var noun = count === 1 ? 'sign' : 'signs';
    els.findingsCount.textContent = count === 0 ? 'No signs found' : count + ' ' + noun + ' found';

    els.findingsList.replaceChildren();
    if (count === 0) {
      renderNoFindings();
    } else {
      result.findings.forEach(function (finding) {
        els.findingsList.appendChild(makeFinding(finding));
      });
    }

    els.empty.hidden = true;
    els.content.hidden = false;

    els.status.textContent = 'Result: ' + result.riskLabel + '. Score ' + result.score + ' out of ' + result.maxScore + '. ' + (count === 0 ? 'No signs found.' : count + ' ' + noun + ' found.');
    focusWithoutScroll(els.heading);
    scrollToNode(els.panel, 'start');
  }

  function analyze() {
    var text = els.input.value;
    if (!text.trim()) {
      resetResult();
      showError('Paste a listing or message first.');
      els.status.textContent = 'No text to check. Paste a listing or message first.';
      focusWithoutScroll(els.input);
      return;
    }

    hideError();
    var result;
    try {
      result = engine.analyzeText(text, rules);
    } catch (error) {
      resetResult();
      showError('Listing Guard could not check this text. Reload the page and try again.');
      if (window.console && typeof window.console.error === 'function') {
        window.console.error(error);
      }
      return;
    }
    renderResult(result);
  }

  function clearAll() {
    els.input.value = '';
    clearLoadedSample();
    hideError();
    resetResult();
    updateCharCount();
    els.status.textContent = 'Cleared.';
    focusWithoutScroll(els.input);
  }

  function editText() {
    focusWithoutScroll(els.input);
    var length = els.input.value.length;
    if (typeof els.input.setSelectionRange === 'function') {
      els.input.setSelectionRange(length, length);
    }
    scrollToNode(els.panel, 'nearest');
    els.status.textContent = 'Edit the text, then press Check for scam signs again.';
  }

  function init() {
    if (rules.limits && rules.limits.whatThisDoesNotTellYou) {
      els.limitsText.textContent = rules.limits.whatThisDoesNotTellYou;
      els.resultLimits.textContent = rules.limits.whatThisDoesNotTellYou;
    }

    renderSamples();
    renderRulePreview();
    updateCharCount();

    els.analyze.addEventListener('click', analyze);
    els.clear.addEventListener('click', clearAll);
    els.edit.addEventListener('click', editText);

    els.input.addEventListener('input', function () {
      if (els.input.value.trim()) {
        hideError();
      }
      if (!els.input.value) {
        clearLoadedSample();
      }
      updateCharCount();
    });

    els.input.addEventListener('keydown', function (event) {
      if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
        event.preventDefault();
        analyze();
      }
    });
  }

  init();
})();
