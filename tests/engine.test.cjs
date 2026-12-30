'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const engine = require('../src/engine.js');

const rules = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'src', 'rules.json'), 'utf8'));

const CLEAN_LISTING = [
  '3-bedroom house at 214 Maple Street, Springfield. $1,850 per month. Available August 1.',
  'Hardwood floors, a fenced yard, and a washer and dryer. Pets are welcome with a pet deposit.',
  'Showings are available this week. Contact Dana at (555) 014-2280 or dana@riversideproperty.com to schedule a visit.',
  'We will sign a written lease and explain the deposit and repair rules before you pay anything.',
  'See the full listing at https://www.zillow.com/homedetails/214-maple-street.'
].join('\n');

const WIRE_SCAM = [
  'From: Michael Turner <michael.turner.rentals@gmail.com>',
  'My name is Mark Turner and I am currently working out of the country.',
  'I have a beautiful 2 bedroom apartment that is well below market value at only $700 a month. No credit check needed.',
  'Because I am overseas, I cannot show you the home in person. The keys will be mailed to you after payment.',
  "Please wire the first month's rent and deposit today to hold the apartment. I have several other applicants and this offer expires today.",
  "Do not call me. Email only. Send the wire transfer to my assistant's bank account, which is in her name.",
  'Reply with the six-digit code sent to your phone so I can confirm you are real.'
].join('\n');

function cloneRules() {
  return JSON.parse(JSON.stringify(rules));
}

function findingById(result, id) {
  return result.findings.find((finding) => finding.id === id);
}

test('the rule file is valid and covers the required scam signs', () => {
  assert.deepEqual(engine.validateRules(rules), []);
  const ids = rules.rules.map((rule) => rule.id);
  [
    'wire-gift-card-payment',
    'deposit-before-viewing',
    'pressure-to-decide',
    'landlord-out-of-country',
    'name-mismatch',
    'email-only-contact',
    'free-email-address',
    'non-listing-link',
    'phone-code-request',
    'too-good-price'
  ].forEach((id) => assert.ok(ids.includes(id), 'missing rule ' + id));
  rules.rules.forEach((rule) => {
    assert.ok(rule.weight > 0, rule.id + ' should have a positive weight');
    assert.ok(rule.reason.length > 10, rule.id + ' should have a plain reason');
    assert.ok(rule.tip.length > 10, rule.id + ' should have a safer move');
  });
});

test('a clean listing scores low', () => {
  const result = engine.analyzeText(CLEAN_LISTING, rules);
  assert.equal(result.riskKey, 'low');
  assert.equal(result.riskLabel, 'Low risk');
  assert.ok(result.score < rules.scoring.cautionAt, 'score was ' + result.score);
  assert.equal(result.findingsCount, 0);
  assert.deepEqual(result.findings, []);
  assert.equal(result.score, 0);
});

test('a classic wire-transfer scam scores high and lists each finding', () => {
  const result = engine.analyzeText(WIRE_SCAM, rules);
  assert.equal(result.riskKey, 'high');
  assert.equal(result.riskLabel, 'High risk');
  assert.ok(result.score >= rules.scoring.highAt, 'score was ' + result.score);
  assert.equal(result.score, 100);
  assert.ok(result.findingsCount >= 8, 'expected many findings, got ' + result.findingsCount);

  const ids = result.findings.map((finding) => finding.id);
  [
    'wire-gift-card-payment',
    'deposit-before-viewing',
    'phone-code-request',
    'landlord-out-of-country',
    'too-good-price',
    'pressure-to-decide',
    'different-payee',
    'name-mismatch',
    'email-only-contact',
    'free-email-address'
  ].forEach((id) => assert.ok(ids.includes(id), 'expected finding ' + id));

  const wire = findingById(result, 'wire-gift-card-payment');
  assert.equal(wire.weight, 40);
  assert.match(wire.line, /wire/i);
  assert.equal(wire.reason, rules.rules.find((rule) => rule.id === 'wire-gift-card-payment').reason);
  assert.match(wire.tip, /traceable payment method/i);

  const names = findingById(result, 'name-mismatch');
  assert.match(names.line, /My name is Mark Turner/i);

  result.findings.forEach((finding) => {
    assert.ok(finding.title, 'finding needs a title');
    assert.ok(finding.reason, 'finding needs a reason');
    assert.ok(finding.tip, 'finding needs a safer move');
    assert.ok(finding.weight > 0);
    assert.ok(finding.weight <= rules.scoring.max);
    assert.ok(finding.line, 'finding needs the line it came from');
    assert.ok(WIRE_SCAM.includes(finding.line), 'finding line must come from the pasted text');
    assert.ok(finding.lineNumber >= 1);
    assert.ok(['strong', 'medium', 'minor'].includes(finding.strength));
    assert.ok(finding.strengthLabel.length > 0);
  });

  const listedLine = findingById(result, 'wire-gift-card-payment').line;
  assert.match(listedLine, /^Please wire the first month's rent/);
});

test('the score is the capped sum of finding weights', () => {
  const result = engine.analyzeText(WIRE_SCAM, rules);
  const raw = result.findings.reduce((sum, finding) => sum + finding.weight, 0);
  assert.ok(raw > rules.scoring.max);
  assert.equal(result.score, rules.scoring.max);
  assert.equal(result.maxScore, rules.scoring.max);
});

test('a phone-code request is flagged on its own', () => {
  const result = engine.analyzeText('Please send me the verification code you just got by text.', rules);
  const finding = findingById(result, 'phone-code-request');
  assert.ok(finding);
  assert.match(finding.line, /verification code/i);
  assert.equal(result.riskKey, 'caution');
});

test('a free email plus email-only contact adds up to caution', () => {
  const text = 'Two bedroom for rent. Email me at owner@gmail.com. Email only, no calls.';
  const result = engine.analyzeText(text, rules);
  assert.ok(findingById(result, 'free-email-address'));
  assert.ok(findingById(result, 'email-only-contact'));
  assert.equal(result.score, 14);
  assert.equal(result.riskKey, 'caution');
});

test('an email with a phone number is not marked as email-only', () => {
  const text = 'Two bedroom for rent. Email owner@gmail.com or call (555) 014-2280.';
  const result = engine.analyzeText(text, rules);
  assert.equal(findingById(result, 'free-email-address').id, 'free-email-address');
  assert.equal(findingById(result, 'email-only-contact'), undefined);
  assert.equal(result.riskKey, 'low');
});

test('a known listing link is allowed, but a link to another site is flagged', () => {
  const allowed = engine.analyzeText('See https://www.zillow.com/homedetails/123-main-st.', rules);
  assert.equal(findingById(allowed, 'non-listing-link'), undefined);

  const other = engine.analyzeText('See https://www.apartments.com/123-main-st', rules);
  assert.equal(findingById(other, 'non-listing-link'), undefined);

  const bad = engine.analyzeText('Fill out this form first: http://tinyurl.com/rental-hold-form', rules);
  const finding = findingById(bad, 'non-listing-link');
  assert.ok(finding);
  assert.equal(finding.line, 'Fill out this form first: http://tinyurl.com/rental-hold-form');
});

test('a mismatched or misspelled name is flagged, but a consistent name is not', () => {
  const mismatch = [
    'From: Michael Turner <michael@example.com>',
    'My name is Mark Turner.',
    'Thanks,',
    'Mark Turner'
  ].join('\n');
  assert.ok(findingById(engine.analyzeText(mismatch, rules), 'name-mismatch'));

  const misspelled = [
    'From: Michael Turner <michael@example.com>',
    'My name is Micheal Turner.',
    'Thanks,',
    'Michael Turner'
  ].join('\n');
  const typoResult = engine.analyzeText(misspelled, rules);
  const typoFinding = findingById(typoResult, 'name-mismatch');
  assert.ok(typoFinding);
  assert.match(typoFinding.line, /Micheal/);

  const consistent = [
    'From: Michael Turner <michael@example.com>',
    'My name is Michael Turner.',
    'Thanks,',
    'Michael Turner'
  ].join('\n');
  assert.equal(findingById(engine.analyzeText(consistent, rules), 'name-mismatch'), undefined);
});

test('a rule fires once even when the same sign appears many times', () => {
  const result = engine.analyzeText('Wire the money. Wire it now. Western Union or wire transfer.', rules);
  const wireFindings = result.findings.filter((finding) => finding.id === 'wire-gift-card-payment');
  assert.equal(wireFindings.length, 1);
  assert.equal(wireFindings[0].weight, 40);
});

test('the rules are data: changing a weight changes the score, and weight 0 turns a rule off', () => {
  const changed = cloneRules();
  changed.rules.forEach((rule) => {
    rule.weight = 0;
  });
  changed.rules.find((rule) => rule.id === 'too-good-price').weight = 24;
  const changedResult = engine.analyzeText('The rent is well below market value.', changed);
  assert.equal(changedResult.score, 24);
  assert.equal(changedResult.riskKey, 'caution');
  assert.equal(changedResult.findingsCount, 1);
  assert.equal(changedResult.findings[0].id, 'too-good-price');

  const disabled = cloneRules();
  disabled.rules.find((rule) => rule.id === 'wire-gift-card-payment').weight = 0;
  const disabledResult = engine.analyzeText('Please wire the deposit.', disabled);
  assert.equal(findingById(disabledResult, 'wire-gift-card-payment'), undefined);
  assert.equal(disabledResult.score, 0);
  assert.equal(disabledResult.checksRun, rules.rules.length - 1);
});

test('empty text returns a low score and no findings', () => {
  const result = engine.analyzeText('   \n  ', rules);
  assert.equal(result.score, 0);
  assert.equal(result.riskKey, 'low');
  assert.equal(result.findingsCount, 0);
  assert.equal(result.checksRun, rules.rules.length);
});

test('bad rule data is rejected with a clear message', () => {
  const bad = cloneRules();
  bad.rules[0].weight = -5;
  bad.rules[1].patterns = ['[not a regex'];
  const errors = engine.validateRules(bad);
  assert.ok(errors.some((error) => /weight of 0 or more/.test(error)));
  assert.ok(errors.some((error) => /is not valid/.test(error)));
  assert.throws(() => engine.analyzeText('wire', bad), /rules are not valid/i);
});
