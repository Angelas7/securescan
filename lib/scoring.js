'use strict';
// Transparent scoring: start at 100, subtract documented deductions.
// See SCORING.md for the reasoning behind every number in this file.

const CATEGORIES = [
  { id: 'transport',  name: 'HTTPS & transport security', weight: 25 }, // HTTPS in use (15) + HSTS (10)
  { id: 'certificate', name: 'TLS certificate',            weight: 20 }, // trust + expiry
  { id: 'headers',    name: 'HTTP security headers',       weight: 30 }, // CSP 10, framing 6, nosniff 5, referrer 5, permissions 4
  { id: 'exposure',   name: 'Network exposure',            weight: 20 }, // risky open ports
  { id: 'disclosure', name: 'Information disclosure',      weight: 5 },  // version numbers in headers
];

// Score bands. Chosen by working through example sites (see SCORING.md), not by tuning to any real website.
const LEVELS = [
  { min: 85, name: 'Low',      meaning: 'No significant weakness was observed by this scanner\'s checks. At most minor hardening gaps.' },
  { min: 60, name: 'Moderate', meaning: 'The basics are in place, but there are hardening gaps worth fixing. No critical problem was observed.' },
  { min: 35, name: 'High',     meaning: 'Significant weaknesses were observed. Fix the highest-severity items first.' },
  { min: 0,  name: 'Critical', meaning: 'Serious weaknesses were observed, such as missing encryption combined with other exposure.' },
];

function levelFor(score) {
  return LEVELS.find((l) => score >= l.min);
}

function computeScore(checks) {
  const state = {};
  CATEGORIES.forEach((c) => { state[c.id] = { ...c, deducted: 0 }; });

  const deductions = [];
  const excluded = [];

  for (const check of checks) {
    if (check.status === 'UNKNOWN') {
      excluded.push({ id: check.id, name: check.name, reason: check.unknownReason || 'Could not be evaluated' });
      continue; // never penalised
    }
    for (const d of check.deductions) {
      const cat = state[check.category];
      const room = cat.weight - cat.deducted;            // a category can never lose more than its weight
      const applied = Math.max(0, Math.min(d.amount, room));
      cat.deducted += applied;
      deductions.push({
        checkId: check.id, check: check.name, category: check.category,
        severity: d.severity, reason: d.reason,
        requested: d.amount, applied, capped: applied < d.amount,
      });
    }
  }

  const totalDeducted = deductions.reduce((sum, d) => sum + d.applied, 0);
  const score = 100 - totalDeducted;

  let level = levelFor(score);
  let levelNote = null;
  // A score can hide one very serious problem inside an otherwise good result,
  // so any Critical finding means the level cannot be better than "High".
  const hasCritical = checks.some((c) => c.status === 'FAIL' && c.severity === 'Critical');
  if (hasCritical && (level.name === 'Low' || level.name === 'Moderate')) {
    levelNote = `The score alone would give "${level.name}", but a Critical finding was observed, so the level is raised to "High".`;
    level = LEVELS.find((l) => l.name === 'High');
  }

  const categories = Object.values(state).map((c) => ({
    id: c.id, name: c.name, weight: c.weight, deducted: c.deducted, remaining: c.weight - c.deducted,
    checks: checks.filter((k) => k.category === c.id).map((k) => k.id),
  }));

  return {
    start: 100, deductions, totalDeducted, score, level: level.name, levelMeaning: level.meaning, levelNote,
    excluded, categories, bands: LEVELS.map((l) => ({ name: l.name, min: l.min })),
    evaluatedChecks: checks.length - excluded.length, totalChecks: checks.length,
  };
}

module.exports = { CATEGORIES, LEVELS, levelFor, computeScore };
