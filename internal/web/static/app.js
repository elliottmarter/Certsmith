'use strict';
// Certsmith UI: a small dependency-free single page app.

const $main = document.getElementById('main');
let state = null;
let providerCatalog = null;

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtDate = (s) => (!s || s.startsWith('0001') ? '' : new Date(s).toLocaleString());
const fmtDay = (s) => (!s || s.startsWith('0001') ? '' : new Date(s).toLocaleDateString());
const daysLeft = (s) => (!s || s.startsWith('0001') ? null : Math.floor((new Date(s) - Date.now()) / 86400000));

async function api(method, path, body) {
  const opt = { method, headers: { 'X-Certsmith': '1' } };
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const r = await fetch('/api' + path, opt);
  const txt = await r.text();
  let data = null;
  try { data = txt ? JSON.parse(txt) : null; } catch { data = { error: txt }; }
  if (!r.ok) throw new Error((data && data.error) || r.statusText);
  return data;
}

function toast(msg, bad) {
  const t = document.getElementById('toast');
  t.textContent = msg; t.className = 'toast' + (bad ? ' bad' : ''); t.hidden = false;
  clearTimeout(toast._t); toast._t = setTimeout(() => (t.hidden = true), bad ? 7000 : 3000);
}

async function refresh() {
  state = await api('GET', '/state');
  document.getElementById('ver').textContent = 'v' + state.version;
}

async function providers() {
  if (!providerCatalog) providerCatalog = await api('GET', '/providers');
  return providerCatalog;
}

// ---------- routing ----------
const routes = { certs: viewCerts, cert: viewCertEdit, detail: viewCertDetail, dns: viewDNS, dnsedit: viewDNSEdit, accounts: viewAccounts, activity: viewActivity, settings: viewSettings };
let pollTimer = null;
async function route() {
  clearTimeout(pollTimer);
  const [, name = 'certs', arg] = location.hash.split('/');
  document.querySelectorAll('nav a').forEach((a) => a.classList.toggle('active', a.dataset.nav === ({ cert: 'certs', detail: 'certs', dnsedit: 'dns' }[name] || name)));
  try { await refresh(); await (routes[name] || viewCerts)(arg); } catch (e) { $main.innerHTML = `<p class="err">${esc(e.message)}</p>`; }
}
window.addEventListener('hashchange', route);
route();

function statusPill(c) {
  if (c.busy) return '<span class="pill renewing">Working…</span>';
  if (!c.enabled) return '<span class="pill disabled">Disabled</span>';
  const s = c.status;
  if (s.state === 'error') return '<span class="pill error">Failed</span>';
  if (s.deployFailed) return '<span class="pill warn">Deploy failed</span>';
  if (s.state === 'valid') {
    const d = daysLeft(s.notAfter);
    if (d !== null && d < 7) return '<span class="pill error">Expiring</span>';
    return '<span class="pill valid">Valid</span>';
  }
  return '<span class="pill pending">Not issued</span>';
}

// ---------- certificates ----------
async function viewCerts() {
  const certs = state.certificates;
  const ready = state.accounts.length > 0;
  let rows = '', lastClient = null;
  for (const c of certs) {
    if (c.client !== lastClient) { rows += `<tr class="group"><td colspan="5">${esc(c.client || 'No client')}</td></tr>`; lastClient = c.client; }
    const d = daysLeft(c.status.notAfter);
    rows += `<tr>
      <td><a href="#/detail/${c.id}"><strong>${esc(c.name)}</strong></a><div class="doms">${esc(c.domains.join(', '))}</div></td>
      <td>${statusPill(c)}${c.status.state === 'error' ? `<div class="hint err">${esc(c.status.lastError).slice(0, 140)}</div>` : ''}</td>
      <td>${fmtDay(c.status.notAfter) || '<span class="muted">–</span>'}${d !== null ? `<div class="hint">${d} days left</div>` : ''}</td>
      <td>${fmtDay(c.renewAt) || '<span class="muted">as soon as possible</span>'}</td>
      <td><div class="actions">
        <button class="small" data-renew="${c.id}" ${c.busy ? 'disabled' : ''}>Renew now</button>
        <a class="btn small" href="#/cert/${c.id}">Edit</a></div></td></tr>`;
  }
  $main.innerHTML = `
    <div class="bar"><div class="grow"><h1>Certificates</h1><p class="sub">Certificates are checked every ${state.settings.checkIntervalMinutes} minutes and renewed automatically.</p></div>
    <button class="primary" id="add" ${ready ? '' : 'disabled'}>Add certificate</button></div>
    ${ready ? '' : '<div class="card">Start by <a href="#/accounts">adding an ACME account</a> (for example Let\'s Encrypt), then <a href="#/dns">DNS credentials</a> for each client.</div>'}
    ${certs.length ? `<table><thead><tr><th>Certificate</th><th>Status</th><th>Expires</th><th>Next renewal</th><th></th></tr></thead><tbody>${rows}</tbody></table>` : (ready ? '<div class="card empty">No certificates yet.</div>' : '')}`;
  document.getElementById('add').onclick = () => (location.hash = '#/cert/new');
  $main.querySelectorAll('[data-renew]').forEach((b) => (b.onclick = async () => {
    try { await api('POST', `/certificates/${b.dataset.renew}/renew`); toast('Renewal queued'); route(); } catch (e) { toast(e.message, true); }
  }));
  if (certs.some((c) => c.busy)) pollTimer = setTimeout(route, 3000);
}

async function viewCertDetail(id) {
  const c = state.certificates.find((x) => x.id === id);
  if (!c) { $main.innerHTML = '<p class="err">Not found</p>'; return; }
  const logs = await api('GET', `/log?cert=${id}&limit=60`);
  const s = c.status;
  const acct = state.accounts.find((a) => a.id === c.accountId);
  const prof = state.dnsProfiles.find((p) => p.id === c.challenge.dnsProfileId);
  const issued = !!s.thumbprint;
  $main.innerHTML = `
    <div class="bar"><div class="grow"><h1>${esc(c.name)} ${statusPill(c)}</h1><p class="sub">${esc(c.client || 'No client')}</p></div>
      <button id="renew" ${c.busy ? 'disabled' : ''}>Renew now</button>
      <button id="redeploy" ${c.busy || !issued ? 'disabled' : ''}>Re-run deploy</button>
      <a class="btn" href="#/cert/${id}">Edit</a></div>
    <div class="card kv">
      <div>Domains</div><div>${esc(c.domains.join(', '))}</div>
      <div>Challenge</div><div>${c.challenge.type === 'dns-01' ? `DNS-01 using ${esc(prof ? prof.name : 'missing credentials')}` : `HTTP-01 (${esc(c.challenge.httpMode)}${c.challenge.webrootPath ? ': ' + esc(c.challenge.webrootPath) : ''})`}</div>
      <div>ACME account</div><div>${esc(acct ? acct.name : '?')}</div>
      <div>Issued by</div><div>${esc(s.issuer) || '–'}</div>
      <div>Valid</div><div>${issued ? `${fmtDate(s.notBefore)} → ${fmtDate(s.notAfter)}` : '–'}</div>
      <div>Next renewal</div><div>${fmtDate(c.renewAt) || 'as soon as possible'}${s.nextAttempt && !s.nextAttempt.startsWith('0001') ? ` (retry after ${fmtDate(s.nextAttempt)})` : ''}</div>
      <div>Thumbprint</div><div><code>${esc(s.thumbprint) || '–'}</code></div>
      <div>Last deploy</div><div>${esc(s.lastDeploy) || '–'}</div>
      ${s.lastError ? `<div>Last error</div><div class="err">${esc(s.lastError)}</div>` : ''}
      ${issued ? `<div>Download</div><div class="actions">
        <a class="btn small" href="/api/certificates/${id}/download/fullchain.pem">fullchain.pem</a>
        <a class="btn small" href="/api/certificates/${id}/download/certificate.pfx">certificate.pfx</a>
        <button class="small" id="pfxpw">Show PFX password</button></div>` : ''}
    </div>
    <h2>Activity</h2>
    <div class="card log">${logs.length ? logs.map((l) => `<div class="lv-${l.level}">${esc(fmtDate(l.time))}  ${esc(l.message)}</div>`).join('') : '<span class="muted">Nothing yet.</span>'}</div>`;
  document.getElementById('renew').onclick = async () => { try { await api('POST', `/certificates/${id}/renew`); toast('Renewal queued'); route(); } catch (e) { toast(e.message, true); } };
  document.getElementById('redeploy').onclick = async () => { try { await api('POST', `/certificates/${id}/redeploy`); toast('Deploy queued'); route(); } catch (e) { toast(e.message, true); } };
  const pw = document.getElementById('pfxpw');
  if (pw) pw.onclick = async () => { const r = await api('GET', `/certificates/${id}/pfx-password`); pw.outerHTML = `<code>${esc(r.password)}</code>`; };
  if (c.busy) pollTimer = setTimeout(route, 3000);
}

const STEP_FIELDS = {
  certstore: [
    ['store', 'Certificate store', 'text', 'My', 'Usually My (Personal) or WebHosting.'],
    ['exportable', 'Mark private key as exportable', 'bool', false],
    ['removePrevious', 'Remove the previous certificate from the store', 'bool', false],
  ],
  iis: [
    ['site', 'IIS site name', 'text', '', 'e.g. Default Web Site. Leave blank to only update bindings that used the previous certificate.'],
    ['hostname', 'Binding host name', 'text', '', 'Optional. Setting it uses SNI.'],
    ['port', 'Port', 'text', '443'],
    ['ip', 'IP address', 'text', '*'],
    ['store', 'Certificate store', 'text', 'My'],
    ['replacePrevious', 'Also update every HTTPS binding that used the previous certificate', 'bool', true],
    ['removePrevious', 'Remove the previous certificate from the store', 'bool', false],
  ],
  rds: [
    ['listener', 'Use for the RDP listener on this server', 'bool', true],
    ['gateway', 'Use for a standalone RD Gateway on this server (restarts the gateway service)', 'bool', false],
    ['roles', 'RDS deployment roles', 'text', '', 'Comma-separated: RDGateway, RDWebAccess, RDRedirector, RDPublishing. Uses Set-RDCertificate.'],
    ['connectionBroker', 'Connection Broker FQDN', 'text', '', 'Only for deployment roles. Defaults to this server.'],
    ['removePrevious', 'Remove the previous certificate from the store', 'bool', false],
  ],
  export: [
    ['path', 'Destination folder', 'text', '', 'e.g. C:\\certs\\app or \\\\server\\share\\certs'],
    ['formats', 'Formats', 'text', 'pem,pfx', 'pem, pfx, or both.'],
    ['prefix', 'File name prefix', 'text', '', 'Defaults to the first domain.'],
  ],
  script: [
    ['path', 'Script file', 'text', '', 'Path to a .ps1 file. Or write the script below.'],
    ['inline', 'Inline PowerShell', 'area', '', 'Available variables: $env:CERTSMITH_THUMBPRINT, _PREV_THUMBPRINT, _PFX_PATH, _PFX_PASSWORD, _FULLCHAIN_PEM, _KEY_PEM, _DOMAINS, _NOT_AFTER.'],
  ],
};

function stepHTML(st, i) {
  const fields = STEP_FIELDS[st.type] || [];
  const o = st.options || {};
  const inputs = fields.map(([k, label, kind, def, hint]) => {
    const v = o[k] ?? (kind === 'bool' ? String(def) : '');
    if (kind === 'bool') return `<label class="inline"><input type="checkbox" data-opt="${k}" ${v === 'true' ? 'checked' : ''}> ${esc(label)}</label>`;
    const ctl = kind === 'area' ? `<textarea data-opt="${k}">${esc(v)}</textarea>` : `<input type="text" data-opt="${k}" value="${esc(v)}" placeholder="${esc(def)}">`;
    return `<label>${esc(label)}</label>${ctl}${hint ? `<div class="hint">${esc(hint)}</div>` : ''}`;
  }).join('');
  return `<div class="step" data-step="${i}" data-type="${st.type}">
    <div class="step-head"><strong>${i + 1}. ${esc(state.stepTypes[st.type])}</strong>
      <label class="inline"><input type="checkbox" data-enabled ${st.enabled ? 'checked' : ''}> Enabled</label>
      <button class="small" data-up>↑</button><button class="small danger" data-del>Remove</button></div>${inputs}</div>`;
}

async function viewCertEdit(id) {
  const isNew = id === 'new';
  const c = isNew ? { name: '', client: '', domains: [], accountId: state.accounts[0]?.id, keyType: 'rsa2048', renewBeforeDays: 0, profile: '', enabled: true,
    challenge: { type: 'dns-01', dnsProfileId: state.dnsProfiles[0]?.id || '', httpMode: 'webroot', webrootPath: '', httpPort: 80 }, deploy: [] }
    : structuredClone(state.certificates.find((x) => x.id === id));
  if (!c) { $main.innerHTML = '<p class="err">Not found</p>'; return; }
  const clients = [...new Set(state.certificates.map((x) => x.client).filter(Boolean))];
  let steps = c.deploy.map((s) => ({ ...s, options: { ...s.options } }));

  $main.innerHTML = `
    <h1>${isNew ? 'Add certificate' : 'Edit ' + esc(c.name)}</h1><p class="sub">Domains must be public names you control.</p>
    <div class="card">
      <div class="grid2">
        <div><label>Name</label><input type="text" id="name" value="${esc(c.name)}" placeholder="Defaults to the first domain"></div>
        <div><label>Client</label><input type="text" id="client" value="${esc(c.client)}" list="clients" placeholder="Used to group certificates"><datalist id="clients">${clients.map((x) => `<option value="${esc(x)}">`).join('')}</datalist></div>
      </div>
      <label>Domains</label><textarea id="domains" placeholder="one per line, e.g.&#10;remote.example.com&#10;*.example.com">${esc(c.domains.join('\n'))}</textarea>
      <div class="hint">The first domain is the primary name. Wildcards (*.example.com) need DNS-01.</div>
      <div class="grid2">
        <div><label>ACME account</label><select id="account">${state.accounts.map((a) => `<option value="${a.id}" ${a.id === c.accountId ? 'selected' : ''}>${esc(a.name)} (${esc(a.directoryUrl.includes('staging') ? 'staging' : new URL(a.directoryUrl).host)})</option>`).join('')}</select></div>
        <div><label>Key type</label><select id="keyType">${['rsa2048', 'rsa3072', 'rsa4096', 'ec256', 'ec384'].map((k) => `<option ${k === c.keyType ? 'selected' : ''}>${k}</option>`).join('')}</select><div class="hint">RSA 2048 is the most compatible choice for RDS and older clients.</div></div>
        <div><label>Renew this many days before expiry</label><input type="number" id="renewBefore" min="0" value="${c.renewBeforeDays}"><div class="hint">0 = automatic: when one third of the lifetime is left, or earlier if the CA asks.</div></div>
        <div><label>ACME profile</label><input type="text" id="profile" value="${esc(c.profile)}" placeholder="optional, e.g. tlsserver or shortlived"></div>
      </div>
      <label class="inline"><input type="checkbox" id="enabled" ${c.enabled ? 'checked' : ''}> Renew automatically</label>
    </div>
    <h2>Domain validation</h2>
    <div class="card">
      <label class="inline"><input type="radio" name="ch" value="dns-01" ${c.challenge.type === 'dns-01' ? 'checked' : ''}> DNS-01: create a TXT record through the DNS provider's API (works for internal servers and wildcards)</label>
      <label class="inline"><input type="radio" name="ch" value="http-01" ${c.challenge.type === 'http-01' ? 'checked' : ''}> HTTP-01: serve a file on port 80 (the server must be reachable from the internet)</label>
      <div id="dnsOpts"><label>DNS credentials</label><select id="dnsProfile"><option value="">Choose…</option>${state.dnsProfiles.map((p) => `<option value="${p.id}" ${p.id === c.challenge.dnsProfileId ? 'selected' : ''}>${esc(p.name)} (${esc(p.providerName || p.provider)})</option>`).join('')}</select>
        <div class="hint"><a href="#/dnsedit/new">Add DNS credentials</a></div></div>
      <div id="httpOpts">
        <label>Mode</label><select id="httpMode"><option value="webroot" ${c.challenge.httpMode !== 'standalone' ? 'selected' : ''}>Webroot: write the file into an existing site (e.g. IIS)</option><option value="standalone" ${c.challenge.httpMode === 'standalone' ? 'selected' : ''}>Standalone: Certsmith listens on the port itself</option></select>
        <div id="webrootBox"><label>Site root folder</label><input type="text" id="webroot" value="${esc(c.challenge.webrootPath)}" placeholder="C:\\inetpub\\wwwroot"><div class="hint">A web.config is added so IIS serves the challenge file.</div></div>
        <div id="portBox"><label>Port</label><input type="number" id="httpPort" value="${c.challenge.httpPort || 80}"><div class="hint">Nothing else (such as IIS) may be using this port.</div></div>
      </div>
    </div>
    <h2>After renewal</h2>
    <div id="steps"></div>
    <div class="bar"><select id="newStep">${Object.entries(state.stepTypes).map(([k, v]) => `<option value="${k}">${esc(v)}</option>`).join('')}</select><button id="addStep">Add step</button></div>
    <div class="bar"><button class="primary" id="save">Save</button>${isNew ? '' : '<button class="primary" id="saveRenew">Save and renew now</button>'}<a class="btn" href="#/${isNew ? 'certs' : 'detail/' + id}">Cancel</a><span class="grow"></span>${isNew ? '' : '<button class="danger" id="del">Delete</button>'}</div>`;

  const syncCh = () => {
    const t = document.querySelector('input[name=ch]:checked').value;
    document.getElementById('dnsOpts').hidden = t !== 'dns-01';
    document.getElementById('httpOpts').hidden = t !== 'http-01';
    const m = document.getElementById('httpMode').value;
    document.getElementById('webrootBox').hidden = m !== 'webroot';
    document.getElementById('portBox').hidden = m !== 'standalone';
  };
  document.querySelectorAll('input[name=ch]').forEach((r) => (r.onchange = syncCh));
  document.getElementById('httpMode').onchange = syncCh;
  syncCh();

  const readSteps = () => {
    document.querySelectorAll('.step').forEach((el) => {
      const st = steps[+el.dataset.step];
      st.enabled = el.querySelector('[data-enabled]').checked;
      el.querySelectorAll('[data-opt]').forEach((inp) => { st.options[inp.dataset.opt] = inp.type === 'checkbox' ? String(inp.checked) : inp.value.trim(); });
    });
  };
  const drawSteps = () => {
    const box = document.getElementById('steps');
    box.innerHTML = steps.length ? steps.map(stepHTML).join('') : '<div class="card muted">No steps. The certificate files will still be kept by Certsmith and can be downloaded.</div>';
    box.querySelectorAll('.step').forEach((el) => {
      const i = +el.dataset.step;
      el.querySelector('[data-del]').onclick = () => { readSteps(); steps.splice(i, 1); drawSteps(); };
      el.querySelector('[data-up]').onclick = () => { readSteps(); if (i > 0) [steps[i - 1], steps[i]] = [steps[i], steps[i - 1]]; drawSteps(); };
    });
  };
  drawSteps();
  document.getElementById('addStep').onclick = () => {
    readSteps();
    const type = document.getElementById('newStep').value;
    const options = {};
    for (const [k, , kind, def] of STEP_FIELDS[type]) options[k] = kind === 'bool' ? String(def) : '';
    steps.push({ type, enabled: true, options });
    drawSteps();
  };

  const save = async (renew) => {
    readSteps();
    const body = {
      name: val('name'), client: val('client'),
      domains: val('domains').split(/[\s,]+/).filter(Boolean),
      accountId: val('account'), keyType: val('keyType'), renewBeforeDays: +val('renewBefore') || 0, profile: val('profile'),
      enabled: document.getElementById('enabled').checked,
      challenge: { type: document.querySelector('input[name=ch]:checked').value, dnsProfileId: val('dnsProfile'), httpMode: val('httpMode'), webrootPath: val('webroot'), httpPort: +val('httpPort') || 80 },
      deploy: steps,
    };
    try {
      const r = await api(isNew ? 'POST' : 'PUT', isNew ? '/certificates' : `/certificates/${id}`, body);
      if (renew || isNew) await api('POST', `/certificates/${r.id}/renew`);
      toast(isNew ? 'Saved. Requesting the certificate now.' : renew ? 'Saved. Renewal queued.' : 'Saved');
      location.hash = '#/detail/' + r.id;
    } catch (e) { toast(e.message, true); }
  };
  document.getElementById('save').onclick = () => save(false);
  const sr = document.getElementById('saveRenew'); if (sr) sr.onclick = () => save(true);
  const del = document.getElementById('del');
  if (del) del.onclick = async () => {
    if (!confirm(`Delete ${c.name}? Certsmith stops renewing it and deletes its stored files. Certificates already installed in IIS/RDS are left alone.`)) return;
    try { await api('DELETE', `/certificates/${id}`); location.hash = '#/certs'; } catch (e) { toast(e.message, true); }
  };
}
const val = (id) => (document.getElementById(id)?.value ?? '').trim();

// ---------- DNS credentials ----------
async function viewDNS() {
  const rows = state.dnsProfiles.map((p) => {
    const used = state.certificates.filter((c) => c.challenge.type === 'dns-01' && c.challenge.dnsProfileId === p.id).length;
    return `<tr><td><strong>${esc(p.name)}</strong></td><td>${esc(p.providerName || p.provider)}</td><td>${Object.keys(p.setKeys).map((k) => `<code>${esc(k)}</code>`).join(' ')}</td><td>${used}</td>
      <td><div class="actions"><a class="btn small" href="#/dnsedit/${p.id}">Edit</a><button class="small danger" data-del="${p.id}">Delete</button></div></td></tr>`;
  }).join('');
  $main.innerHTML = `<div class="bar"><div class="grow"><h1>DNS credentials</h1><p class="sub">API credentials used for DNS-01 validation. Add one per client or DNS account. Secrets are encrypted with Windows DPAPI.</p></div><a class="btn" href="#/dnsedit/new">Add credentials</a></div>
    ${rows ? `<table><thead><tr><th>Name</th><th>Provider</th><th>Saved settings</th><th>Certificates</th><th></th></tr></thead><tbody>${rows}</tbody></table>` : '<div class="card empty">No DNS credentials yet.</div>'}`;
  $main.querySelectorAll('[data-del]').forEach((b) => (b.onclick = async () => {
    if (!confirm('Delete these DNS credentials?')) return;
    try { await api('DELETE', '/dns-profiles/' + b.dataset.del); route(); } catch (e) { toast(e.message, true); }
  }));
}

async function viewDNSEdit(id) {
  const cat = await providers();
  const isNew = id === 'new';
  const p = isNew ? { name: '', provider: 'cloudflare', setKeys: {}, disableCompletePropagation: false, skipPropagationCheckSeconds: 0 } : state.dnsProfiles.find((x) => x.id === id);
  if (!p) { $main.innerHTML = '<p class="err">Not found</p>'; return; }
  $main.innerHTML = `<h1>${isNew ? 'Add DNS credentials' : 'Edit ' + esc(p.name)}</h1><p class="sub">${cat.length} DNS providers are supported.</p>
    <div class="card">
      <div class="grid2"><div><label>Name</label><input type="text" id="pname" value="${esc(p.name)}" placeholder="e.g. Contoso – Cloudflare"></div>
      <div><label>Provider</label><select id="prov">${cat.map((x) => `<option value="${esc(x.code)}" ${x.code === p.provider ? 'selected' : ''}>${esc(x.name)}</option>`).join('')}</select></div></div>
      <div id="provFields"></div>
      <h2>If validation times out</h2>
      <label class="inline"><input type="checkbox" id="dcp" ${p.disableCompletePropagation ? 'checked' : ''}> Don't query the provider's name servers directly; only check through normal DNS resolvers</label>
      <label>Skip DNS checks and just wait (seconds)</label><input type="number" id="skipwait" min="0" max="3600" value="${p.skipPropagationCheckSeconds || 0}" style="max-width:140px">
      <div class="hint">0 = check that the TXT record is visible before asking the CA (normal). If your network intercepts or filters DNS (some routers, firewalls and filtering DNS services do), these checks can fail even though the record exists. Set e.g. 30 to skip them; the CA still validates from the internet.</div>
    </div>
    <div class="bar"><button class="primary" id="save">Save</button><a class="btn" href="#/dns">Cancel</a></div>`;
  const draw = () => {
    const code = val('prov');
    const info = cat.find((x) => x.code === code);
    const keep = code === p.provider ? p.setKeys : {};
    const field = (f, extra) => `<label><code>${esc(f.key)}</code>${keep[f.key] ? ' <span class="pill valid">saved</span>' : ''}</label>
      <input type="${/SECRET|TOKEN|KEY|PASSWORD|PASS$/.test(f.key) ? 'password' : 'text'}" data-env="${esc(f.key)}" placeholder="${keep[f.key] ? 'leave blank to keep the saved value' : ''}" autocomplete="off"><div class="hint">${esc(f.description)}</div>`;
    document.getElementById('provFields').innerHTML = `
      ${info.url ? `<p class="hint"><a href="${esc(info.url)}" target="_blank" rel="noopener">${esc(info.url)}</a></p>` : ''}
      <h2>Credentials</h2><p class="hint">Fill in the ones that apply to how you authenticate${code === 'cloudflare' ? ' (for Cloudflare an API token in CF_DNS_API_TOKEN with Zone:Read and DNS:Edit is recommended)' : ''}.</p>
      ${info.credentials.map((f) => field(f)).join('')}
      <details><summary class="hint" style="cursor:pointer;margin-top:12px">Optional settings (${info.additional.length})</summary>${info.additional.map((f) => field(f)).join('')}</details>`;
  };
  document.getElementById('prov').onchange = draw;
  draw();
  document.getElementById('save').onclick = async () => {
    const env = {};
    document.querySelectorAll('[data-env]').forEach((i) => { if (i.value.trim()) env[i.dataset.env] = i.value.trim(); });
    try {
      await api(isNew ? 'POST' : 'PUT', isNew ? '/dns-profiles' : '/dns-profiles/' + id, { name: val('pname'), provider: val('prov'), env, disableCompletePropagation: document.getElementById('dcp').checked, skipPropagationCheckSeconds: +val('skipwait') || 0 });
      toast('Saved'); location.hash = '#/dns';
    } catch (e) { toast(e.message, true); }
  };
}

// ---------- accounts ----------
const CAS = [
  ['https://acme-v02.api.letsencrypt.org/directory', "Let's Encrypt"],
  ['https://acme-staging-v02.api.letsencrypt.org/directory', "Let's Encrypt staging (testing, untrusted certs)"],
  ['https://acme.zerossl.com/v2/DV90', 'ZeroSSL (needs EAB credentials)'],
  ['https://dv.acme-v02.api.pki.goog/directory', 'Google Trust Services (needs EAB credentials)'],
  ['custom', 'Other ACME directory…'],
];
async function viewAccounts() {
  const rows = state.accounts.map((a) => `<tr><td><strong>${esc(a.name)}</strong><div class="doms">${esc(a.email)}</div></td><td><code>${esc(a.directoryUrl)}</code></td>
    <td>${a.registered ? '<span class="pill valid">Registered</span>' : '<span class="pill pending">Not registered</span>'}</td>
    <td><button class="small danger" data-del="${a.id}">Delete</button></td></tr>`).join('');
  $main.innerHTML = `<h1>ACME accounts</h1><p class="sub">The certificate authority account used to request certificates.</p>
    ${rows ? `<table><thead><tr><th>Account</th><th>Directory</th><th>Status</th><th></th></tr></thead><tbody>${rows}</tbody></table>` : ''}
    <h2>Add account</h2>
    <div class="card"><div class="grid2">
      <div><label>Certificate authority</label><select id="ca">${CAS.map(([u, n]) => `<option value="${u}">${esc(n)}</option>`).join('')}</select>
        <input type="text" id="caUrl" placeholder="https://…/directory" hidden style="margin-top:6px"></div>
      <div><label>Contact e-mail</label><input type="email" id="email" placeholder="optional"><div class="hint">Optional. Let's Encrypt no longer sends expiry e-mails.</div></div>
      <div><label>Name</label><input type="text" id="aname" placeholder="e.g. Let's Encrypt (production)"></div><div></div>
      <div id="eab1"><label>EAB key ID</label><input type="text" id="eabKid"></div>
      <div id="eab2"><label>EAB HMAC key</label><input type="password" id="eabHmac" autocomplete="off"></div>
    </div>
    <label class="inline"><input type="checkbox" id="tos"> I accept the certificate authority's terms of service</label>
    <div class="bar" style="margin-top:12px"><button class="primary" id="addAcct">Register account</button></div></div>`;
  const sync = () => { const v = val('ca'); document.getElementById('caUrl').hidden = v !== 'custom'; const eab = v.includes('zerossl') || v.includes('pki.goog') || v === 'custom'; document.getElementById('eab1').hidden = !eab; document.getElementById('eab2').hidden = !eab; };
  document.getElementById('ca').onchange = sync; sync();
  document.getElementById('addAcct').onclick = async (ev) => {
    const ca = val('ca') === 'custom' ? val('caUrl') : val('ca');
    ev.target.disabled = true; ev.target.textContent = 'Registering…';
    try {
      await api('POST', '/accounts', { name: val('aname') || CAS.find(([u]) => u === val('ca'))?.[1], email: val('email'), directoryUrl: ca, eabKeyId: val('eabKid'), eabHmac: val('eabHmac'), acceptTos: document.getElementById('tos').checked });
      toast('Account registered'); route();
    } catch (e) { toast(e.message, true); ev.target.disabled = false; ev.target.textContent = 'Register account'; }
  };
  $main.querySelectorAll('[data-del]').forEach((b) => (b.onclick = async () => {
    if (!confirm('Delete this account from Certsmith?')) return;
    try { await api('DELETE', '/accounts/' + b.dataset.del); route(); } catch (e) { toast(e.message, true); }
  }));
}

// ---------- activity ----------
async function viewActivity() {
  const logs = await api('GET', '/log?limit=300');
  const names = Object.fromEntries(state.certificates.map((c) => [c.id, c.name]));
  $main.innerHTML = `<h1>Activity</h1><p class="sub">Most recent first.</p><div class="card log">${logs.length ? logs.map((l) => `<div class="lv-${l.level}">${esc(fmtDate(l.time))}  ${l.certId ? `[${esc(names[l.certId] || l.certId)}] ` : ''}${esc(l.message)}</div>`).join('') : '<span class="muted">Nothing yet.</span>'}</div>`;
}

// ---------- settings ----------
async function viewSettings() {
  const s = state.settings;
  $main.innerHTML = `<h1>Settings</h1><p class="sub">Changes to the listen address apply after restarting the Certsmith service.</p>
    <div class="card"><div class="grid2">
      <div><label>Web UI listen address</label><input type="text" id="listen" value="${esc(s.listenAddr)}"><div class="hint">127.0.0.1:8471 keeps the UI local to this server. Use 0.0.0.0:8471 to reach it from other machines (requires a password).</div></div>
      <div><label>Check for renewals every (minutes)</label><input type="number" id="interval" min="5" value="${s.checkIntervalMinutes}"></div>
      <div><label>DNS resolvers for propagation checks</label><input type="text" id="resolvers" value="${esc((s.dnsResolvers || []).join(', '))}" placeholder="e.g. 1.1.1.1:53, 8.8.8.8:53"><div class="hint">Useful when this server's own DNS sees an internal (split-horizon) zone.</div></div>
      <div><label>Admin password ${s.hasPassword ? '<span class="pill valid">set</span>' : ''}</label><input type="password" id="pw" autocomplete="new-password" placeholder="${s.hasPassword ? 'leave blank to keep' : 'optional when the UI is local only'}">
        ${s.hasPassword ? '<label class="inline"><input type="checkbox" id="clearpw"> Remove password</label>' : ''}<div class="hint">The browser will ask for it (any user name).</div></div>
    </div><div class="bar" style="margin-top:14px"><button class="primary" id="save">Save</button></div></div>`;
  document.getElementById('save').onclick = async () => {
    try {
      const r = await api('PUT', '/settings', { listenAddr: val('listen'), checkIntervalMinutes: +val('interval'), dnsResolvers: val('resolvers').split(/[\s,]+/).filter(Boolean), newPassword: document.getElementById('pw').value, clearPassword: document.getElementById('clearpw')?.checked || false });
      toast('Saved. ' + r.note);
    } catch (e) { toast(e.message, true); }
  };
}
