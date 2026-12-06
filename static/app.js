const $ = id => document.getElementById(id);
const terminal = new Set(['completed', 'partial', 'failed', 'cancelled']);
let token = sessionStorage.getItem('flame-token') || '';
let inputTypes = [], inputType = 'repository', advisories = {};
let tools = [], workflows = [], active = null, selected = null, offset = 0, total = 0, historyOffset = 0;
let events = [], eventAfter = 0, polling = false, filterTimer, requestKey = null, requestPayload = '';
const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

function notice(message, error = false) {
  $('notice').hidden = !message;
  $('notice').className = error ? 'error' : '';
  $('notice').textContent = message;
}

async function api(path, options = {}) {
  const headers = {...options.headers, Authorization: `Bearer ${token}`};
  if (options.body) headers['Content-Type'] = 'application/json';
  const response = await fetch('/api' + path, {...options, headers});
  if (response.status === 401) {
    $('auth').hidden = false; $('setup').hidden = true; $('scan-view').hidden = true;
    throw new Error('Workspace access token required.');
  }
  if (!response.ok) {
    let data;
    try { data = await response.json(); } catch { data = {}; }
    throw new Error(typeof data.detail === 'string' ? data.detail : response.status === 422 ? 'Check the repository, revision, and scanner selection.' : `Request failed (${response.status}). Please retry.`);
  }
  return options.download ? response.blob() : response.json();
}

async function action(callback) {
  try { await callback(); } catch (error) { notice(error.message, true); }
}

function tab(advanced) {
  $('basic').hidden = advanced; $('advanced').hidden = !advanced;
  $('basic-tab').setAttribute('aria-selected', String(!advanced));
  $('advanced-tab').setAttribute('aria-selected', String(advanced));
}
$('basic-tab').onclick = () => tab(false);
$('advanced-tab').onclick = () => tab(true);

function selectedChecks() {
  return [...document.querySelectorAll('[name=check]:checked')].map(x => x.value);
}

function scanChecks(scan) { return scan.analysisTypes || [scan.analysisType || 'source']; }

function renderTools(reset = false) {
  const custom = $('mode').value === 'custom';
  const previous = new Set([...document.querySelectorAll('[name=tool]:checked')].map(x => x.value));
  const types = selectedChecks();
  const semantic = types.includes('semantic');
  for (const option of $('language').options) if (['cpp','python','shell'].includes(option.value)) option.disabled = semantic && option.value !== 'python';
  if (semantic) $('language').value = 'python';
  const compatible = tools.filter(t => types.includes(t.analysisType || 'source') && (!t.language || t.language === $('language').value));
  $('language-field').hidden = !types.some(kind => ['source','semantic'].includes(kind));
  $('workflow-help').textContent = types.length ? workflows.filter(w => types.includes(w.id)).map(w => `${w.name}: ${w.description}`).join(' ') : 'Select at least one check to start an analysis.';
  $('tool-options').innerHTML = compatible.map(t => `<label><input name="tool" type="checkbox" value="${esc(t.id)}" ${!custom || reset || previous.has(t.id) ? 'checked' : ''} ${!custom || !t.available ? 'disabled' : ''}>${esc(t.name)}<small>${t.available ? 'Available' : 'Rebuild image'}</small></label>`).join('');
  selectionSummary();
}

function selectionSummary() {
  const count = [...document.querySelectorAll('[name=tool]:checked')].length;
  $('selection-summary').textContent = `${selectedChecks().length} check${selectedChecks().length === 1 ? '' : 's'} · ${count} scanner${count === 1 ? '' : 's'} · public repository`;
  const selectedIds = [...document.querySelectorAll('[name=tool]:checked')].map(x => x.value);
  $('dependency-readiness').hidden = !selectedChecks().includes('dependencies') || !!advisories.ready || inputType !== 'repository';
  $('run').disabled = inputType !== 'repository' || (selectedChecks().includes('dependencies') && !advisories.ready) || count === 0 || selectedChecks().some(kind => !selectedIds.some(id => tools.find(t => t.id === id)?.analysisType === kind)) || selectedIds.some(id => !tools.find(t => t.id === id)?.available);
}
$('mode').onchange = () => renderTools();
$('language').onchange = () => renderTools(true);
$('analysis-type').onchange = () => renderTools(true);
$('additional-checks').onchange = () => renderTools(true);
$('tool-options').onchange = selectionSummary;

function chooseInput(kind) {
  inputType = kind;
  const profile = inputTypes.find(item => item.id === kind);
  const ready = kind === 'repository';
  $('repository-options').hidden = !ready;
  $('input-prerequisites').hidden = ready;
  $('advanced-tab').disabled = !ready;
  document.querySelectorAll('[data-input-type]').forEach(button => button.setAttribute('aria-pressed', String(button.dataset.inputType === kind)));
  $('prerequisite-title').textContent = `${profile?.name || kind} — setup required`;
  $('prerequisite-description').textContent = profile?.description || '';
  $('integration-gaps').replaceChildren();
  for (const workflow of workflows.filter(item => (profile?.checks || []).includes(item.id) && !item.available)) {
    const li = document.createElement('li'); li.textContent = `${workflow.name}: ${workflow.description}`; $('integration-gaps').append(li);
  }
  renderTools();
}
$('input-types').onclick = event => { const button = event.target.closest('[data-input-type]'); if (button) chooseInput(button.dataset.inputType); };

function showAdvisories(data) {
  advisories = data;
  $('advisory-status').textContent = data.updating ? 'Updating advisory database…' : `${data.status || 'missing'}${data.updatedAt ? ' · upstream update ' + new Date(data.updatedAt).toLocaleString() : ''}${data.lastError ? ' · ' + data.lastError : ''}`;
  $('refresh-database').disabled = !!data.updating;
  selectionSummary();
}
$('manage-database').onclick = () => { tab(true); $('database-settings').open = true; $('refresh-database').focus(); };
$('refresh-database').onclick = () => action(async () => showAdvisories(await api('/advisories/refresh', {method:'POST'})));

let activityIds = new Set();
function scanButton(scan) {
  const button = document.createElement('button');
  button.dataset.scanId = scan.id;
  button.className = active?.id === scan.id ? 'selected' : '';
  button.title = `${scan.revision || 'Default branch'} · ${scan.subdirectory || 'Entire repository'}`;
  button.innerHTML = `${esc(scan.repository)}<small>${esc(scan.state)} · ${esc(scanChecks(scan).join(' + '))} · ${new Date(scan.createdAt).toLocaleDateString()}</small>`;
  button.onclick = () => action(() => openScan(scan.id));
  return button;
}

async function activity() {
  const data = await api('/scans?view=active&limit=100');
  const ids = new Set(data.items.map(scan => scan.id));
  const finished = [...activityIds].some(id => !ids.has(id));
  activityIds = ids;
  $('activity').replaceChildren(...data.items.map(scanButton));
  $('activity').hidden = $('activity-label').hidden = data.items.length === 0;
  return finished;
}

async function history(append = false) {
  if (!append) historyOffset = 0;
  await activity();
  const data = await api(`/scans?view=latest&limit=20&offset=${historyOffset}`);
  if (!append) $('history').replaceChildren();
  if (!data.items.length && !append) $('history').innerHTML = '<p class="muted">Final results will appear here after an analysis finishes.</p>';
  for (const scan of data.items) $('history').append(scanButton(scan));
  historyOffset += data.items.length;
  $('more-history').hidden = data.items.length < 20;
}
$('more-history').onclick = () => action(() => history(true));

function newScan() {
  active = null; selected = null; location.hash = '';
  $('setup').hidden = false; $('scan-view').hidden = true; notice('');
  $('new-scan').classList.add('active');
  document.querySelectorAll('.history .selected').forEach(x => x.classList.remove('selected'));
}
$('new-scan').onclick = newScan;

$('load-revisions').onclick = () => action(async () => {
  $('load-revisions').disabled = true;
  try {
    const data = await api('/revisions?repository=' + encodeURIComponent($('repository').value));
    $('revisions').replaceChildren();
    for (const revision of [...new Set([...data.branches, ...data.tags])]) {
      const option = document.createElement('option'); option.value = revision; $('revisions').append(option);
    }
    $('revision').value = data.defaultBranch;
    notice(`Loaded branches and tags. ${data.note}`);
  } finally { $('load-revisions').disabled = false; }
});

$('scan-form').onsubmit = event => {
  event.preventDefault();
  if (!$('scan-form').checkValidity()) { tab(false); $('scan-form').reportValidity(); return; }
  action(async () => {
    const data = {repository: $('repository').value.trim(), revision: $('revision').value.trim(), subdirectory: $('subdirectory').value.trim(),
      inputType, analysisTypes: selectedChecks(), language: $('language').value, mode: $('mode').value, toolIds: [...document.querySelectorAll('[name=tool]:checked')].map(x => x.value), groupBy: $('group-by').value};
    const serialized = JSON.stringify(data);
    if (!requestKey || serialized !== requestPayload) { requestKey = crypto.randomUUID(); requestPayload = serialized; }
    $('run').disabled = true; notice('Submitting analysis…');
    try {
      const scan = await api('/scans', {method: 'POST', headers: {'Idempotency-Key': requestKey}, body: serialized});
      requestKey = null; notice('');
      await openScan(scan.id);
    } finally { selectionSummary(); }
  });
};

async function openScan(id) {
  const scan = await api('/scans/' + id);
  active = scan; selected = null; offset = 0; events = []; eventAfter = 0;
  location.hash = id;
  $('auth').hidden = true; $('setup').hidden = true; $('scan-view').hidden = false;
  $('new-scan').classList.remove('active'); $('result-group').value = scan.groupBy;
  $('tool-filter').innerHTML = '<option value="">All scanners</option>' + scan.toolIds.map(id => `<option value="${esc(id)}">${esc(tools.find(t => t.id === id)?.name || id)}</option>`).join('');
  $('search').value = ''; $('review-filter').value = ''; $('tool-filter').value = '';
  renderScan();
  await Promise.all([loadFindings(), loadEvents(), history(), loadSavedReports()]);
}

function renderScan() {
  const scan = active, done = terminal.has(scan.state);
  $('scan-title').textContent = scan.repository;
  $('scan-meta').textContent = `${scan.revision || 'Default branch'} · ${scan.commit ? scan.commit.slice(0, 12) : 'Resolving commit'} · ${scan.subdirectory || 'Entire repository'}`;
  const kinds = scanChecks(scan);
  const workflow = workflows.find(w => w.id === kinds[0]);
  const coverage = scan.coverage || {scope: workflow?.description, limitations: workflow?.limitations || [], nextSteps: workflow?.nextSteps || []};
  $('coverage-title').textContent = `${kinds.length > 1 ? kinds.length + ' selected checks' : workflow?.name || 'Source review'} — scope and follow-up`;
  const checkScopes = coverage.checks || [];
  $('coverage-scope').textContent = checkScopes.length > 1 ? 'Expand a check to review its scope, limits and follow-up.' : coverage.scope || '';
  $('coverage-notes').replaceChildren();
  if (checkScopes.length > 1) {
    for (const check of checkScopes) {
      const li = document.createElement('li'); li.className = 'coverage-check';
      const details = document.createElement('details'), summary = document.createElement('summary');
      summary.textContent = check.name;
      const scope = document.createElement('p'); scope.textContent = check.scope;
      const notes = document.createElement('ul');
      for (const note of [...check.limitations, ...check.nextSteps]) {
        const item = document.createElement('li'); item.textContent = note; notes.append(item);
      }
      details.append(summary, scope, notes); li.append(details); $('coverage-notes').append(li);
    }
  } else for (const note of [...(coverage.limitations || []), ...(coverage.nextSteps || [])]) {
    const li = document.createElement('li'); li.textContent = note; $('coverage-notes').append(li);
  }
  $('inventory-panel').hidden = !scan.inventory;
  $('inventory-summary').textContent = scan.inventory ? `${scan.inventory.languages.map(row => `${row.name}: ${row.files} files`).join(' · ')}. Framework hints: ${scan.inventory.frameworks.join(', ') || 'none detected'}.` : '';
  $('inventory-notes').replaceChildren();
  if (scan.inventory) for (const note of [scan.inventory.scope, ...scan.inventory.resolvedLocks.map(row => `${row.path}: ${row.packages} resolved packages`), ...scan.inventory.dependencyGaps.map(row => `${row.file}: ${row.reason}`), ...scan.inventory.notes]) {
    const li = document.createElement('li'); li.textContent = note; $('inventory-notes').append(li);
  }
  $('scan-state').textContent = scan.state;
  $('file-count').textContent = scan.eligibleFiles ?? '—';
  $('finding-count').textContent = scan.findingCount ?? '—';
  $('tool-count').textContent = `${scan.toolRuns.filter(t => t.state === 'completed').length} / ${scan.toolIds.length}`;
  $('cancel').hidden = done; $('cancel').disabled = scan.state === 'cancelling';
  $('check-runs').innerHTML = (scan.checkRuns || []).map(check => `<div class="tool-run"><strong>${esc(workflows.find(w => w.id === check.analysisType)?.name || check.analysisType)}</strong><span>${esc(check.eligibleFiles)} candidate files · ${esc(done && check.state === 'waiting' ? 'not run' : check.state)}</span></div>`).join('');
  $('tool-runs').innerHTML = scan.toolIds.map(id => {
    const run = scan.toolRuns.find(t => t.tool === id);
    return `<div class="tool-run"><span>${esc(tools.find(t => t.id === id)?.name || id)}${run?.assessedFiles !== undefined ? ` · ${esc(run.assessedFiles)} files assessed` : ''}</span><span class="badge ${esc(run?.state || '')}">${esc(run?.state || (done ? 'not run' : 'waiting'))}</span></div>${run?.error ? `<p class="warning">${esc(run.error)}</p>` : ''}`;
  }).join('');
  $('warnings').hidden = !scan.warnings.length; $('warnings').textContent = scan.warnings.join(' ');
  $('versions').textContent = scan.scannerVersions ? `Versions: ${scan.scannerVersions.replaceAll('\n', ' · ')} / ${scan.scannerImage.slice(0, 19)}` : '';
  $('export-csv').disabled = !done; $('export-text').disabled = !done; $('export-json').disabled = !done;
  $('raw-artifacts').replaceChildren();
  if (done) for (const run of scan.toolRuns.filter(run => run.artifactsAvailable !== false)) for (const stream of ['stdout', 'stderr']) {
    const button = document.createElement('button'); button.className = 'secondary'; button.textContent = `${run.tool}.${stream}`;
    button.onclick = () => action(() => download(`/scans/${scan.id}/raw/${run.tool}.${stream}`, `${run.tool}.${stream}`));
    $('raw-artifacts').append(button);
  }
}

async function loadEvents() {
  const id = active.id, data = await api(`/scans/${id}/events?after=${eventAfter}`);
  if (active?.id !== id) return;
  events.push(...data.items); events = events.slice(-300);
  if (data.items.length) eventAfter = data.items.at(-1).sequence;
  $('events').textContent = events.map(e => `${new Date(e.created_at).toLocaleTimeString()}  ${e.message}`).join('\n') || 'Waiting for worker…';
}

async function loadFindings() {
  if (!active) return;
  const id = active.id;
  const params = new URLSearchParams({q: $('search').value, status: $('review-filter').value, tool: $('tool-filter').value, group: $('result-group').value, limit: '25', offset});
  const data = await api(`/scans/${id}/findings?${params}`);
  if (active?.id !== id) return;
  total = data.total; $('result-total').textContent = `(${total})`;
  $('findings').replaceChildren();
  if (!data.items.length) {
    const tr = document.createElement('tr'), td = document.createElement('td'); td.colSpan = 4;
    td.textContent = !terminal.has(active.state) ? 'Findings appear after processing completes.' : active.state === 'failed' || active.state === 'cancelled' ? 'No completed findings. Review the execution outcome above.' : 'No findings match this view. This does not establish that the code is free of vulnerabilities.';
    tr.append(td); $('findings').append(tr);
  }
  for (const finding of data.items) {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td><button class="finding-button">${esc(finding.rule)}</button><small>${esc(finding.path || 'Tool diagnostic')}</small></td><td>${finding.line ? 'Line ' + esc(finding.line) : '—'}</td><td>${esc(finding.severity)}</td><td><span class="badge">${esc(finding.review.status.replaceAll('_', ' '))}</span></td>`;
    tr.querySelector('button').onclick = () => showFinding(finding);
    $('findings').append(tr);
  }
  $('page-info').textContent = total ? `${offset + 1}–${Math.min(offset + 25, total)} of ${total}` : '0 findings';
  $('previous').disabled = offset === 0; $('next').disabled = offset + 25 >= total;
}

function showFinding(finding) {
  selected = finding;
  $('detail-title').textContent = finding.rule;
  $('detail-message').textContent = finding.message;
  $('source-link').hidden = !finding.sourceUrl;
  if (finding.sourceUrl) $('source-link').href = finding.sourceUrl;
  $('evidence').replaceChildren();
  for (const observation of finding.observations) {
    const details = document.createElement('details'), summary = document.createElement('summary'), pre = document.createElement('pre');
    summary.textContent = `${observation.tool} · ${observation.rule} · ${observation.severity}`;
    pre.textContent = typeof observation.original === 'string' ? observation.original : JSON.stringify(observation.original, null, 2);
    details.append(summary, pre); $('evidence').append(details);
  }
  $('review-status').value = finding.review.status; $('review-note').value = finding.review.note; $('review-error').textContent = '';
  $('finding-dialog').showModal();
  $('review-history').textContent = 'Loading…';
  reviewAfter = 0; $('more-reviews').hidden = true;
  action(() => loadReviewHistory(false));
}
let reviewAfter = 0, reportOffset = 0;
async function loadReviewHistory(append = false) {
  const scanId = active.id, findingId = selected.id;
  const data = await api(`/scans/${scanId}/findings/${findingId}/review/history?after=${reviewAfter}`);
  if (active?.id !== scanId || selected?.id !== findingId) return;
  const lines = data.items.map(item => `${item.current.updatedAt} · ${item.actor.id} · version ${item.current.version}\n${item.previous.status} → ${item.current.status}\n${item.current.note}`);
  if (!append) $('review-history').textContent = lines.join('\n\n') || 'No edits recorded since history was enabled.';
  else $('review-history').textContent += '\n\n' + lines.join('\n\n');
  if (data.items.length) reviewAfter = data.items.at(-1).sequence;
  $('more-reviews').hidden = data.items.length < 100;
}
$('more-reviews').onclick = () => action(() => loadReviewHistory(true));
async function loadSavedReports(append = false) {
  const scanId = active?.id;
  if (!scanId) return;
  if (!append) { reportOffset = 0; $('saved-reports').replaceChildren(); }
  const data = await api(`/scans/${scanId}/reports?offset=${reportOffset}`);
  if (active?.id !== scanId) return;
  if (!append && !data.items.length) $('saved-reports').textContent = 'No saved reports yet.';
  for (const item of data.items) {
    const button = document.createElement('button'); button.className = 'secondary';
    button.textContent = `${new Date(item.created_at).toLocaleString()} · ${item.id.slice(0, 12)}`;
    button.onclick = () => action(() => download(`/scans/${scanId}/reports/${item.id}?format=json`, `flame-evidence-${item.id}.json`));
    $('saved-reports').append(button);
  }
  reportOffset += data.items.length; $('more-reports').hidden = data.items.length < 50;
}
$('more-reports').onclick = () => action(() => loadSavedReports(true));
$('close-detail').onclick = () => $('finding-dialog').close();
$('review-form').onsubmit = async event => {
  event.preventDefault(); $('save-review').disabled = true;
  try {
    selected.review = await api(`/scans/${active.id}/findings/${selected.id}/review`, {method:'PATCH', body: JSON.stringify({status:$('review-status').value, note:$('review-note').value, version:selected.review.version})});
    $('finding-dialog').close(); await loadFindings(); notice('Review saved.');
  } catch (error) { $('review-error').textContent = error.message; }
  finally { $('save-review').disabled = false; }
};

for (const id of ['search', 'review-filter', 'tool-filter', 'result-group']) {
  $(id).addEventListener(id === 'search' ? 'input' : 'change', () => {
    clearTimeout(filterTimer); filterTimer = setTimeout(() => { offset = 0; action(loadFindings); }, 180);
  });
}
$('previous').onclick = () => { offset = Math.max(0, offset - 25); action(loadFindings); };
$('next').onclick = () => { offset += 25; action(loadFindings); };
$('cancel').onclick = () => action(async () => { await api(`/scans/${active.id}/cancel`, {method:'POST'}); await refresh(); });
$('repeat').onclick = () => {
  const scan = active; newScan(); chooseInput('repository');
  for (const [id, key] of [['repository','repository'], ['revision','revision'], ['subdirectory','subdirectory'], ['group-by','groupBy'], ['mode','mode']]) $(id).value = scan[key];
  $('language').value = scan.language || 'cpp';
  document.querySelectorAll('[name=check]').forEach(x => x.checked = scanChecks(scan).includes(x.value));
  $('additional-checks').open = scanChecks(scan).some(kind => ['dependencies','semantic'].includes(kind));
  renderTools(); document.querySelectorAll('[name=tool]').forEach(x => x.checked = scan.toolIds.includes(x.value)); selectionSummary(); tab(false);
};

async function download(path, filename) {
  const blob = await api(path, {download:true}), url = URL.createObjectURL(blob), link = document.createElement('a');
  link.href = url; link.download = filename; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}
for (const format of ['text', 'csv', 'json']) $('export-' + format).onclick = () => action(async () => {
  await download(`/scans/${active.id}/report?format=${format}`, `flame-${active.id}.${format === 'text' ? 'txt' : format}`);
  await loadSavedReports();
});

async function refresh() {
  if (polling) return;
  polling = true;
  try {
    if (advisories.updating) showAdvisories(await api('/advisories'));
    const finished = await activity();
    if (finished) await history();
    if (!active || terminal.has(active.state)) return;
    const id = active.id, scan = await api('/scans/' + id);
    if (active?.id !== id) return;
    active = scan; renderScan(); await loadEvents();
    if (terminal.has(scan.state)) await Promise.all([loadFindings(), history()]);
  } finally { polling = false; }
}

async function boot() {
  const data = await api('/tools'); tools = data.tools; workflows = data.workflows || [];
  $('auth').hidden = true; $('setup').hidden = false; $('tool-health').textContent = data.message;
  inputTypes = data.inputTypes || [];
  showAdvisories(data.advisories || {}); chooseInput('repository'); await history();
  const id = location.hash.slice(1);
  if (/^[a-f0-9]{32}$/.test(id)) await openScan(id);
}
$('auth-form').onsubmit = event => { event.preventDefault(); token = $('access-token').value; sessionStorage.setItem('flame-token', token); action(boot); };
$('change-token').onclick = () => { token = ''; sessionStorage.removeItem('flame-token'); active = null; $('setup').hidden = true; $('scan-view').hidden = true; $('auth').hidden = false; $('access-token').focus(); };
setInterval(() => action(refresh), 1800);
action(boot);
