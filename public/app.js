const form = document.getElementById('form');
const input = document.getElementById('url');
const result = document.getElementById('result');
const historyList = document.getElementById('history');

// Everything from a scan is inserted with textContent, never as HTML,
// because header values come from other people's servers.
function el(tag, text, className) {
  const e = document.createElement(tag);
  if (text) e.textContent = text;
  if (className) e.className = className;
  return e;
}
function add(parent, ...children) { children.forEach((c) => parent.append(c)); return parent; }
function section(title) { const s = el('section'); s.append(el('h2', title)); result.append(s); return s; }

function table(headers, rows, numericColumns = []) {
  const t = el('table');
  const head = el('tr');
  headers.forEach((h) => head.append(el('th', h)));
  t.append(head);
  rows.forEach((r) => {
    const tr = el('tr', '', r.className);
    r.cells.forEach((c, i) => tr.append(el('td', c, numericColumns.includes(i) ? 'num' : '')));
    t.append(tr);
  });
  return t;
}

// A. Overall score
function showScore(d) {
  const s = d.score;
  const box = el('div', '', 'score');
  box.append(el('span', s.final + '/100', 'number ' + s.level));
  const text = el('div');
  text.append(el('div', s.level + ' risk', 'level ' + s.level));
  text.append(el('div', s.levelMeaning, 'muted'));
  if (s.levelNote) text.append(el('div', s.levelNote, 'muted'));
  box.append(text);
  result.append(box);
  if (s.evaluatedChecks < s.totalChecks) {
    result.append(el('p', 'Partial result: ' + s.evaluatedChecks + ' of ' + s.totalChecks + ' checks could be evaluated. The score only covers those, so treat it as incomplete.', 'WARN'));
  }
  result.append(el('p', 'Higher is better. The score reflects the security posture this scanner can observe from outside, not the whole website. Checks that could not be completed are marked UNKNOWN and never lower the score.', 'note'));
}

// B. Security check results
function showChecks(d) {
  const sec = section('Security check results');
  d.checks.forEach((c) => {
    const box = el('div', '', 'check ' + c.status);
    const head = el('div', '', 'head');
    head.append(el('strong', c.name));
    const badge = el('span', c.status + (c.severity !== 'None' ? ' · ' + c.severity : ''), 'badge ' + c.status);
    head.append(badge);
    box.append(head);
    box.append(add(el('div', '', 'row'), el('b', 'Detected: '), document.createTextNode(c.detected)));
    if (c.status === 'UNKNOWN') {
      box.append(add(el('div', '', 'row'), el('b', 'Why not evaluated: '), document.createTextNode(c.unknownReason)));
    } else {
      box.append(add(el('div', '', 'row'), el('b', 'Expected: '), document.createTextNode(c.expected)));
      box.append(add(el('div', '', 'row'), el('b', 'Why it matters: '), document.createTextNode(c.implication)));
    }
    if (c.notes.length) { const ul = el('ul'); c.notes.forEach((n) => ul.append(el('li', n))); box.append(ul); }
    sec.append(box);
  });
  const ports = section('Port probe details');
  ports.append(table(['Port', 'Service', 'State', 'Assessment'], d.ports.map((p) => ({ cells: [p.port, p.service, p.state, p.classification] }))));
  ports.append(el('p', 'open = connection accepted. closed = actively refused. filtered = no answer (usually a firewall). error = the probe itself failed.', 'note'));
}

// C. Risk breakdown and the exact arithmetic behind the score
function showBreakdown(d) {
  const s = d.score;
  const sec = section('Risk breakdown');
  sec.append(table(['Category', 'Weight', 'Deducted', 'Category score'],
    s.categories.map((c) => ({ cells: [c.name, c.weight, '-' + c.deducted, c.remaining + ' / ' + c.weight] })), [1, 2, 3]));

  sec.append(el('h3', 'How the score was calculated'));
  const rows = [{ cells: ['Starting score', '', '100'] }];
  s.deductions.forEach((x) => {
    rows.push({ cells: [x.reason + (x.capped ? ' (reduced to fit the category limit)' : ''), x.severity, '-' + x.applied] });
  });
  rows.push({ className: 'total', cells: ['Final score', '', s.final + ' = 100 - ' + s.totalDeducted] });
  sec.append(table(['Item', 'Severity', 'Points'], rows, [2]));
  if (!s.deductions.length) sec.append(el('p', 'No deductions were applied.', 'muted'));

  if (s.excluded.length) {
    sec.append(el('h3', 'Not scored (' + s.excluded.length + ' of ' + s.totalChecks + ' checks)'));
    const ul = el('ul');
    s.excluded.forEach((x) => ul.append(el('li', x.name + ': ' + x.reason)));
    sec.append(ul);
  }
  sec.append(el('p', 'Risk levels: ' + s.bands.map((b) => b.name + ' from ' + b.min).join(', ') + '. Any Critical finding raises the level to at least High.', 'note'));
}

// D. Recommended fixes, most serious first
function showFixes(d) {
  const sec = section('Recommended fixes');
  if (!d.fixes.length) { sec.append(el('p', 'Nothing to fix based on the checks that were completed.', 'muted')); return; }
  d.fixes.forEach((f) => {
    const box = el('div', '', 'fix');
    box.append(add(el('div'), el('strong', f.name + '  '), el('span', f.severity, 'badge ' + f.status)));
    box.append(el('div', f.problem, 'muted'));
    box.append(el('div', f.fix));
    if (f.example) box.append(el('pre', f.example));
    sec.append(box);
  });
}

// E. Scan information
function showInfo(d) {
  const sec = section('Scan information');
  const rows = [
    ['Target URL', d.target.url], ['Resolved IP', d.target.ip], ['Scan time', new Date(d.target.scannedAt).toLocaleString()],
    ['Final URL', d.finalUrl || 'Not determined (see the note below)'],
    ['Scan status', d.scan.status + ' (' + d.scan.durationMs + ' ms)'],
  ].map((r) => ({ cells: r }));
  sec.append(table(['', ''], rows));
  sec.append(el('p', d.scan.note, 'note'));
  if (d.scan.problem) sec.append(el('p', 'Redirect problem: ' + d.scan.problem, 'WARN'));

  sec.append(el('h3', 'Redirect chain'));
  sec.append(table(['Step', 'Status', 'URL', 'Security headers on this response'],
    d.redirects.map((r) => ({ cells: [r.step, r.status, r.url + (r.redirectTo ? '  →  ' + r.redirectTo : ''), r.securityHeadersPresent.join(', ') || 'none'] }))));
  sec.append(el('p', 'Header checks are judged on the final response, because that is the page a browser shows. HSTS is also accepted from earlier HTTPS responses.', 'note'));

  sec.append(el('h3', 'Limitations of this scan'));
  const ul = el('ul', '', 'limits');
  d.limitations.forEach((l) => ul.append(el('li', l)));
  sec.append(ul);
}

function showResult(d) {
  result.innerHTML = '';
  showScore(d); showChecks(d); showBreakdown(d); showFixes(d); showInfo(d);
}

// F. Scan history (saved in the browser)
function saveHistory(d) {
  const list = JSON.parse(localStorage.getItem('history') || '[]');
  list.unshift(d.target.url + '  -  ' + d.score.final + '/100 (' + d.score.level + ')  -  ' + new Date().toLocaleString());
  localStorage.setItem('history', JSON.stringify(list.slice(0, 5)));
  showHistory();
}
function showHistory() {
  historyList.innerHTML = '';
  JSON.parse(localStorage.getItem('history') || '[]').forEach((line) => historyList.append(el('li', line)));
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  result.textContent = 'Scanning...';
  try {
    const response = await fetch('/scan?url=' + encodeURIComponent(input.value));
    const data = await response.json();
    if (!response.ok) throw new Error(data.error);
    showResult(data);
    saveHistory(data);
  } catch (err) {
    result.textContent = 'Error: ' + err.message;
  }
});

showHistory();
