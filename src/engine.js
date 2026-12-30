/*
 * Listing Guard rule engine.
 *
 * This file runs in the browser as a plain script and in Node for tests.
 * All scam signs, patterns, weights, and scoring thresholds come from
 * src/rules.json. Nothing in this file is specific to one scam sign.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.ListingGuardEngine = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var KINDS = ['email-only', 'email-domain', 'link-check', 'name-check'];
  var DEFAULT_FLAGS = 'i';

  function asArray(value) {
    return Array.isArray(value) ? value : [];
  }

  function escapeError(error) {
    return error && error.message ? error.message : String(error);
  }

  function compile(source, flags) {
    return new RegExp(source, flags || '');
  }

  function validateRules(rules) {
    var errors = [];
    var seenIds = Object.create(null);

    if (!rules || typeof rules !== 'object') {
      return ['Rules must be a JSON object.'];
    }

    var scoring = rules.scoring;
    if (!scoring || typeof scoring !== 'object') {
      errors.push('Add a "scoring" section.');
    } else {
      ['max', 'cautionAt', 'highAt', 'strongAt', 'mediumAt'].forEach(function (key) {
        if (typeof scoring[key] !== 'number' || !isFinite(scoring[key]) || scoring[key] < 0) {
          errors.push('scoring.' + key + ' must be a number of 0 or more.');
        }
      });
      if (typeof scoring.max === 'number' && typeof scoring.highAt === 'number' && scoring.highAt > scoring.max) {
        errors.push('scoring.highAt must not be larger than scoring.max.');
      }
      if (typeof scoring.highAt === 'number' && typeof scoring.cautionAt === 'number' && scoring.cautionAt > scoring.highAt) {
        errors.push('scoring.cautionAt must not be larger than scoring.highAt.');
      }
      ['low', 'caution', 'high'].forEach(function (level) {
        var entry = scoring.levels && scoring.levels[level];
        if (!entry || typeof entry.label !== 'string' || typeof entry.summary !== 'string') {
          errors.push('scoring.levels.' + level + ' needs a label and a summary.');
        }
      });
    }

    if (!rules.limits || typeof rules.limits.whatThisDoesNotTellYou !== 'string') {
      errors.push('limits.whatThisDoesNotTellYou is required.');
    }
    if (!rules.formats || typeof rules.formats.email !== 'string' || typeof rules.formats.url !== 'string') {
      errors.push('formats.email and formats.url are required.');
    } else {
      try {
        compile(rules.formats.email, 'gi');
        compile(rules.formats.url, 'gi');
      } catch (error) {
        errors.push('A format pattern is not valid: ' + escapeError(error));
      }
    }

    if (!Array.isArray(rules.rules) || rules.rules.length === 0) {
      errors.push('Add at least one rule to "rules".');
      return errors;
    }

    rules.rules.forEach(function (rule, index) {
      var where = 'Rule ' + (index + 1);
      if (!rule || typeof rule !== 'object') {
        errors.push(where + ' must be an object.');
        return;
      }
      if (typeof rule.id !== 'string' || !/^[a-z0-9-]+$/.test(rule.id)) {
        errors.push(where + ' needs an id made of lowercase letters, numbers, and hyphens.');
      } else if (seenIds[rule.id]) {
        errors.push('Rule id "' + rule.id + '" is used more than once.');
      } else {
        where = 'Rule "' + rule.id + '"';
        seenIds[rule.id] = true;
      }
      ['title', 'category', 'reason', 'tip'].forEach(function (key) {
        if (typeof rule[key] !== 'string' || rule[key].trim() === '') {
          errors.push(where + ' needs a non-empty "' + key + '".');
        }
      });
      if (typeof rule.weight !== 'number' || !isFinite(rule.weight) || rule.weight < 0) {
        errors.push(where + ' needs a weight of 0 or more.');
      } else if (scoring && typeof scoring.max === 'number' && rule.weight > scoring.max) {
        errors.push(where + ' has a weight larger than scoring.max.');
      }
      if (rule.kind && KINDS.indexOf(rule.kind) === -1) {
        errors.push(where + ' has an unknown kind "' + rule.kind + '".');
      }
      if (!rule.kind && (!Array.isArray(rule.patterns) || rule.patterns.length === 0)) {
        errors.push(where + ' needs at least one pattern or a kind.');
      }
      if (rule.patterns !== undefined && !Array.isArray(rule.patterns)) {
        errors.push(where + ' patterns must be a list.');
      } else {
        asArray(rule.patterns).forEach(function (pattern, patternIndex) {
          if (typeof pattern !== 'string') {
            errors.push(where + ' pattern ' + (patternIndex + 1) + ' must be text.');
            return;
          }
          try {
            compile(pattern, (rule.flags || DEFAULT_FLAGS).replace(/g/g, ''));
          } catch (error) {
            errors.push(where + ' pattern ' + (patternIndex + 1) + ' is not valid: ' + escapeError(error));
          }
        });
      }

      if (rule.kind === 'email-only') {
        if (!Array.isArray(rule.phonePatterns) || rule.phonePatterns.length === 0) {
          errors.push(where + ' needs phonePatterns.');
        } else {
          rule.phonePatterns.forEach(function (pattern, patternIndex) {
            try {
              compile(pattern, 'i');
            } catch (error) {
              errors.push(where + ' phone pattern ' + (patternIndex + 1) + ' is not valid: ' + escapeError(error));
            }
          });
        }
      }
      if (rule.kind === 'email-domain' && (!Array.isArray(rule.domains) || rule.domains.length === 0)) {
        errors.push(where + ' needs a list of domains.');
      }
      if (rule.kind === 'link-check' && (!Array.isArray(rule.allowedDomains) || rule.allowedDomains.length === 0)) {
        errors.push(where + ' needs allowedDomains.');
      }
      if (rule.kind === 'name-check') {
        var check = rule.nameCheck;
        var lists = ['headerPatterns', 'introPatterns', 'signoffPatterns', 'signoffLeadPatterns'];
        if (!check || typeof check !== 'object') {
          errors.push(where + ' needs a nameCheck section.');
        } else {
          lists.forEach(function (key) {
            if (!Array.isArray(check[key]) || check[key].length === 0) {
              errors.push(where + ' nameCheck.' + key + ' must be a non-empty list.');
              return;
            }
            check[key].forEach(function (pattern, patternIndex) {
              try {
                compile(pattern, check.flags || '');
              } catch (error) {
                errors.push(where + ' nameCheck.' + key + ' ' + (patternIndex + 1) + ' is not valid: ' + escapeError(error));
              }
            });
          });
          if (typeof check.nextLineNamePattern !== 'string') {
            errors.push(where + ' nameCheck.nextLineNamePattern is required.');
          } else {
            try {
              compile(check.nextLineNamePattern, check.flags || '');
            } catch (error) {
              errors.push(where + ' nameCheck.nextLineNamePattern is not valid: ' + escapeError(error));
            }
          }
        }
      }
    });

    return errors;
  }

  function getLines(text) {
    return String(text == null ? '' : text)
      .replace(/\r\n?/g, '\n')
      .split('\n')
      .map(function (raw, index) {
        return {
          text: raw.replace(/\s+/g, ' ').trim(),
          number: index + 1
        };
      })
      .filter(function (line) {
        return line.text !== '';
      });
  }

  // Curly apostrophes are common in messages pasted from a phone.
  function matchable(text) {
    return text
      .replace(/[\u2018\u2019]/g, "'")
      .replace(/[\u201c\u201d]/g, '"')
      .replace(/\u00a0/g, ' ');
  }

  function patternLine(lines, rule) {
    var patterns = asArray(rule.patterns);
    if (patterns.length === 0) {
      return null;
    }
    var flags = (rule.flags || DEFAULT_FLAGS).replace(/g/g, '');
    var regexes = patterns.map(function (source) {
      return compile(source, flags);
    });
    for (var i = 0; i < lines.length; i += 1) {
      var value = matchable(lines[i].text);
      for (var j = 0; j < regexes.length; j += 1) {
        if (regexes[j].test(value)) {
          return lines[i];
        }
      }
    }
    return null;
  }

  function collectEmails(lines, rules) {
    var emailRegex = compile(rules.formats.email, 'gi');
    var found = [];
    lines.forEach(function (line) {
      emailRegex.lastIndex = 0;
      var match = emailRegex.exec(line.text);
      while (match) {
        var address = match[0];
        var at = address.lastIndexOf('@');
        if (at > 0) {
          found.push({
            address: address,
            domain: address.slice(at + 1).toLowerCase(),
            line: line
          });
        }
        match = emailRegex.exec(line.text);
      }
    });
    return found;
  }

  function hostAllowed(host, allowedDomains) {
    var cleanHost = host.toLowerCase().replace(/^www\./, '');
    return asArray(allowedDomains).some(function (domain) {
      var cleanDomain = String(domain).toLowerCase().replace(/^www\./, '');
      return cleanHost === cleanDomain || cleanHost.slice(-(cleanDomain.length + 1)) === '.' + cleanDomain;
    });
  }

  function linkLine(lines, rule, rules) {
    var urlRegex = compile(rules.formats.url, 'gi');
    for (var i = 0; i < lines.length; i += 1) {
      urlRegex.lastIndex = 0;
      var match = urlRegex.exec(lines[i].text);
      while (match) {
        var raw = match[0].replace(/[.,;:!?)\]}>"'\u201d\u2019\u00bb]+$/u, '');
        var candidate = /^www\./i.test(raw) ? 'https://' + raw : raw;
        var host = '';
        try {
          host = new URL(candidate).hostname;
        } catch (error) {
          host = '';
        }
        if (host && !hostAllowed(host, rule.allowedDomains)) {
          return lines[i];
        }
        match = urlRegex.exec(lines[i].text);
      }
    }
    return null;
  }

  function emailOnlyLine(lines, rule, rules) {
    var emails = collectEmails(lines, rules);
    if (emails.length === 0) {
      return null;
    }
    var phoneRegexes = asArray(rule.phonePatterns).map(function (source) {
      return compile(source, 'i');
    });
    var hasPhone = lines.some(function (line) {
      var value = matchable(line.text);
      return phoneRegexes.some(function (regex) {
        return regex.test(value);
      });
    });
    return hasPhone ? null : emails[0].line;
  }

  function freeEmailLine(lines, rule, rules) {
    var domains = asArray(rule.domains).map(function (domain) {
      return String(domain).toLowerCase();
    });
    var emails = collectEmails(lines, rules);
    for (var i = 0; i < emails.length; i += 1) {
      if (domains.indexOf(emails[i].domain) !== -1) {
        return emails[i].line;
      }
    }
    return null;
  }

  function cleanName(value) {
    return String(value || '').replace(/\s+/g, ' ').trim();
  }

  function nameConflict(a, b) {
    var left = cleanName(a).toLowerCase().split(' ');
    var right = cleanName(b).toLowerCase().split(' ');
    if (!left[0] || !right[0]) {
      return false;
    }
    if (left[0] !== right[0]) {
      return true;
    }
    if (left.length > 1 && right.length > 1 && left[left.length - 1] !== right[right.length - 1]) {
      return true;
    }
    return false;
  }

  function extractNames(lines, rule) {
    var check = rule.nameCheck || {};
    var flags = check.flags || '';
    var ignored = asArray(check.ignoreFirstNames).map(function (name) {
      return String(name).toLowerCase();
    });
    var groups = [
      { role: 'header', sources: asArray(check.headerPatterns) },
      { role: 'intro', sources: asArray(check.introPatterns) },
      { role: 'signoff', sources: asArray(check.signoffPatterns) }
    ].map(function (group) {
      return {
        role: group.role,
        regexes: group.sources.map(function (source) {
          return compile(source, flags);
        })
      };
    });
    var leads = asArray(check.signoffLeadPatterns).map(function (source) {
      return compile(source, flags);
    });
    var nextLineRegex = check.nextLineNamePattern ? compile(check.nextLineNamePattern, flags) : null;
    var names = [];

    function accept(name, line) {
      var cleaned = cleanName(name);
      var first = cleaned.split(' ')[0].toLowerCase();
      if (cleaned && ignored.indexOf(first) === -1) {
        names.push({ name: cleaned, line: line, position: names.length });
      }
    }

    lines.forEach(function (line, index) {
      var value = matchable(line.text);
      var matchedSignoff = false;

      groups.forEach(function (group) {
        for (var i = 0; i < group.regexes.length; i += 1) {
          var match = group.regexes[i].exec(value);
          if (match && match[1]) {
            var target = line;
            if (group.role === 'signoff') {
              matchedSignoff = true;
            }
            accept(match[1], target);
            return;
          }
        }
      });

      if (!matchedSignoff && nextLineRegex) {
        var isLead = leads.some(function (regex) {
          return regex.test(value);
        });
        if (isLead && lines[index + 1]) {
          var next = lines[index + 1];
          if (nextLineRegex.test(matchable(next.text))) {
            accept(next.text, next);
          }
        }
      }
    });

    return names;
  }

  function nameMismatchLine(lines, rule) {
    var names = extractNames(lines, rule).sort(function (a, b) {
      return a.position - b.position;
    });
    for (var i = 1; i < names.length; i += 1) {
      if (nameConflict(names[0].name, names[i].name)) {
        return names[i].line;
      }
    }
    return null;
  }

  function findingFor(rule, line, rules) {
    var scoring = rules.scoring;
    var strength = rule.weight >= scoring.strongAt ? 'strong' : (rule.weight >= scoring.mediumAt ? 'medium' : 'minor');
    return {
      id: rule.id,
      title: rule.title,
      category: rule.category,
      weight: rule.weight,
      strength: strength,
      strengthLabel: (scoring.strengthLabels && scoring.strengthLabels[strength]) || strength,
      line: line.text,
      lineNumber: line.number,
      reason: rule.reason,
      tip: rule.tip
    };
  }

  function analyzeText(text, rules) {
    var errors = validateRules(rules);
    if (errors.length > 0) {
      throw new Error('Listing Guard rules are not valid: ' + errors[0]);
    }

    var lines = getLines(text);
    var scoring = rules.scoring;
    var scored = [];
    var checksRun = 0;
    var order = 0;

    rules.rules.forEach(function (rule) {
      if (rule.weight <= 0) {
        return;
      }
      checksRun += 1;

      var line = patternLine(lines, rule);
      if (!line && rule.kind === 'email-only') {
        line = emailOnlyLine(lines, rule, rules);
      } else if (!line && rule.kind === 'email-domain') {
        line = freeEmailLine(lines, rule, rules);
      } else if (!line && rule.kind === 'link-check') {
        line = linkLine(lines, rule, rules);
      } else if (!line && rule.kind === 'name-check') {
        line = nameMismatchLine(lines, rule);
      }

      if (line) {
        var finding = findingFor(rule, line, rules);
        finding._order = order;
        order += 1;
        scored.push(finding);
      }
    });

    var total = scored.reduce(function (sum, finding) {
      return sum + finding.weight;
    }, 0);
    var score = Math.min(scoring.max, total);
    var riskKey = score >= scoring.highAt ? 'high' : (score >= scoring.cautionAt ? 'caution' : 'low');
    var level = scoring.levels[riskKey];

    scored.sort(function (a, b) {
      if (b.weight !== a.weight) {
        return b.weight - a.weight;
      }
      return a._order - b._order;
    });
    scored.forEach(function (finding) {
      delete finding._order;
    });

    return {
      version: rules.version,
      score: score,
      maxScore: scoring.max,
      riskKey: riskKey,
      riskLabel: level.label,
      summary: level.summary,
      findings: scored,
      findingsCount: scored.length,
      checksRun: checksRun
    };
  }

  return {
    analyzeText: analyzeText,
    validateRules: validateRules
  };
});
