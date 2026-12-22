const $ = s => document.querySelector(s);
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const PAGES = {dashboard:['Dashboard','gauge'],monitoring:['Threat monitoring','satellite-dish'],analysis:['Threat analysis','magnifying-glass-chart'],assets:['Asset watchlist','shield-halved'],alerts:['Alerts','bell'],investigation:['Investigation','folder-open'],reports:['Reports','chart-column'],settings:['Settings and status','gear']};
let D, charts = [];

async function api(url, method = 'GET', body) {
  const r = await fetch(url, {method, headers: {'Content-Type': 'application/json'}, body: body && JSON.stringify(body)});
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || 'Request failed');
  return j;
}
const card = (title, html) => `<div class="card"><h3>${title}</h3>${html}</div>`;
const table = (head, rows) => rows.length ? `<table><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr>${rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('')}</table>` : '<p>Nothing here yet. Load demo data in Settings.</p>';
const kind = s => `<span class="tag">${s ? 'Synthetic demo' : 'Feed data'}</span>`;
const list = items => table(['Priority','Finding','Asset','Status','Last seen','Data'], items.map(f => [`<span class="${f.priority}">${f.priority} ${f.score}</span>`, `<a href="#investigation/${f.id}">${esc(f.title)}</a>`, esc(f.asset), f.status, f.last_seen.slice(0,10), kind(f.synthetic)]));
const count = key => D.findings.reduce((a, f) => (a[key(f)] = (a[key(f)] || 0) + 1, a), {});
const canvas = (id, title) => card(title, `<div class="chart"><canvas id="${id}"></canvas></div>`);
function chart(id, type, data) {
  if (!window.Chart) {
    const el = $('#'+id);
    if (el?.parentNode) el.parentNode.textContent = 'Chart library did not load. Check your internet connection.';
    return;
  }
  const isSeries = Array.isArray(data.labels) && Array.isArray(data.values);
  const labels = isSeries ? data.labels : Object.keys(data);
  const values = isSeries ? data.values : Object.values(data);
  const canvasEl = $('#'+id);
  const ctx = canvasEl.getContext('2d');
  const lineGradient = type === 'line' ? ctx.createLinearGradient(0, 0, 0, canvasEl.height || 260) : null;
  if (lineGradient) {
    lineGradient.addColorStop(0, 'rgba(22,138,128,0.30)');
    lineGradient.addColorStop(1, 'rgba(22,138,128,0.02)');
  }
  const dataset = {
    label: type === 'line' ? 'Risk score' : 'Findings',
    data: values,
    backgroundColor: type === 'doughnut'
      ? labels.map(k => ({High:'#b42318',Medium:'#e5a34b',Low:'#2868a8'})[k])
      : type === 'line' ? lineGradient : '#168a80',
    borderColor: type === 'line' ? '#168a80' : undefined,
    borderWidth: type === 'line' ? 3 : 1,
    tension: type === 'line' ? 0.35 : 0,
    fill: type === 'line',
    pointRadius: type === 'line' ? 5 : 3,
    pointHoverRadius: type === 'line' ? 7 : 4,
    pointBackgroundColor: type === 'line' ? '#168a80' : undefined,
    pointBorderColor: type === 'line' ? '#ffffff' : undefined,
    pointBorderWidth: type === 'line' ? 2 : 0
  };
  const options = {
    maintainAspectRatio: false,
    responsive: true,
    plugins: {
      legend: { labels: { color:'#9db4c8' } },
      tooltip: { callbacks: {
        label: context => type === 'line'
          ? ` Risk score: ${context.parsed.y}/100`
          : ` ${context.dataset.label}: ${context.parsed.y ?? context.parsed}`
      }}
    },
    scales: type === 'line' || type === 'bar' ? {
      x: { ticks:{color:'#8ba2b8'}, grid:{color:'#1b3044'} },
      y: {
        min: type === 'line' ? 0 : undefined,
        max: type === 'line' ? 100 : undefined,
        ticks:{color:'#8ba2b8'},
        grid:{color:'#1b3044'},
        title: type === 'line' ? {display:true, text:'Risk score (0–100)', color:'#8ba2b8'} : undefined
      }
    } : {}
  };
  charts.push(new Chart(canvasEl, {type, data:{labels, datasets:[dataset]}, options}));
}
const sources = () => card('Source status', table(['Source','Records','Last received','Data'], D.sources.map(s => [esc(s.source), s.records, s.last_received.slice(0,16).replace('T',' ') + ' UTC', kind(s.synthetic)])));
const timeline = () => {
  const ordered = [...D.findings].sort((a, b) =>
    a.first_seen.localeCompare(b.first_seen) || a.last_seen.localeCompare(b.last_seen)
  );
  return {
    labels: ordered.map(f => f.first_seen.slice(0,10)),
    values: ordered.map(f => Number(f.score) || 0)
  };
};

const VIEWS = {
  dashboard() {
    const F = D.findings, n = fn => F.filter(fn).length;
    const stats = [['Total findings', F.length], ...['High','Medium','Low'].map(p => [p + ' priority', n(f => f.priority === p)]), ['New', n(f => f.status === 'New')], ['Reviewed', n(f => f.status !== 'New')]];
    return [`<div class="grid">${stats.map(([a,b]) => `<div class="card">${a}<b class="n">${b}</b></div>`).join('')}</div><div class="grid wide">${canvas('risk','Risk distribution')}${canvas('time','Alert timeline (first seen)')}</div>` + card('Recent intelligence activity', list([...F].sort((a,b) => b.last_seen.localeCompare(a.last_seen)).slice(0,5))) + sources(),
      () => { const c = count(f => f.priority); chart('risk','doughnut', Object.fromEntries(['High','Medium','Low'].map(k => [k, c[k] || 0]))); chart('time','line', timeline()); }];
  },
  monitoring: () => [sources() + card('Matched findings', list(D.findings)) + `<p>${D.unmatched} record(s) match no watched asset and stay out of the queue. This tool only sees the data you import.</p>`],
  analysis: () => [`<div class="grid wide">${canvas('types','By threat type')}${canvas('assetc','By asset')}</div>` + card('How priority is scored', '<p>Asset criticality (8 to 40) + source confidence (10 to 30) + recency (0 to 20) + repeats (0 to 10). High is 70 or more, Medium 45 or more. A score is a review order, not proof of compromise.</p>'), () => { chart('types','bar', count(f => f.kind)); chart('assetc','bar', count(f => f.asset)); }],
  assets: () => [card('Add an approved asset', '<input id="domain" placeholder="example.com" aria-label="Domain"><input id="label" placeholder="Label" aria-label="Label"><select id="crit" aria-label="Criticality">' + [1,2,3,4,5].map(i => `<option value="${i}">Criticality ${i}</option>`).join('') + '</select><button data-act="add">Add asset</button>') + card('Watchlist', table(['Domain','Label','Criticality',''], D.assets.map(a => [esc(a.domain), esc(a.label), a.criticality, `<button data-act="del" data-id="${a.id}">Remove</button>`])))],
  alerts: () => [card('Open High and Medium alerts', list(D.findings.filter(f => f.priority !== 'Low' && f.status !== 'Dismissed')))],
  investigation(id) {
    const f = D.findings.find(x => x.id == id);
    if (!f) return [card('Choose a finding', list(D.findings))];
    return [card(esc(f.title), `<p>${kind(f.synthetic)} Matched asset: <b>${esc(f.asset)}</b>. This mention is unverified and does not prove a breach.</p><p>${esc(f.details)}</p><p>Indicators (do not visit): ${esc([...f.domains, ...f.urls].join(', '))}</p>`)
      + card(`Score ${f.score}: ${f.priority}`, table(['Factor','Points'], Object.entries(f.breakdown)))
      + card('Evidence', table(['Source','Reference','Confidence','Seen'], f.evidence.map(e => [esc(e.source), esc(e.reference), e.confidence, e.seen_at.slice(0,10)])))
      + card('Analyst review', `<select id="status" aria-label="Status">${['New','Reviewed','Escalated','Dismissed'].map(s => `<option ${s === f.status ? 'selected' : ''}>${s}</option>`).join('')}</select><textarea id="note" aria-label="Analyst note" placeholder="Analyst note (required to escalate)">${esc(f.note)}</textarea><button data-act="review" data-id="${f.id}">Save review</button>`)];
  },
  reports: () => [`<div class="grid wide">${canvas('stat','By review status')}</div>` + card('Export', '<a class="btn" href="/api/report.csv">Download CSV</a> <button data-act="print">Print or save as PDF</button>') + card('All findings', list(D.findings)), () => chart('stat','bar', count(f => f.status))],
  settings: () => [($('#side-role').textContent === 'Manager' ? card('Create Analyst account', '<input id=\"newuser\" placeholder=\"Analyst username\" aria-label=\"Analyst username\"><input id=\"newpass\" type=\"password\" placeholder=\"Temporary password (10+ chars)\" aria-label=\"Temporary password\"><button data-act=\"useradd\">Create Analyst</button>') : '') + card('System status', `<p>API and database: connected. Watched assets: ${D.assets.length}. Live feed connectors: none configured.</p><button data-act="demo">Load synthetic demo data</button>`) + card('Import authorized feed (JSON list)', '<textarea id="json" rows="6" aria-label="Feed JSON" placeholder=\'[{"title":"...","source":"...","reference":"...","confidence":"Low","seen_at":"2026-12-22","synthetic":false}]\'></textarea><button data-act="import">Import records</button>') + card('Audit log', table(['Time (UTC)','Action'], D.audit.map(a => [a.at.slice(0,19).replace('T',' '), esc(a.action)])))]
};

async function showAuth() {
  const st = await api('/api/auth/status');
  if (st.authenticated) { $('#auth-screen').hidden = true; $('#app-shell').hidden = false; $('#side-user').textContent = st.username; $('#side-role').textContent = st.role; await render(); return; }
  $('#app-shell').hidden = true; $('#auth-screen').hidden = false;
  const form = $('#auth-form'); const notice = $('#auth-notice');
  $('#auth-submit').innerHTML = st.needs_setup ? 'Create Manager account' : 'Sign in <i class="fa-solid fa-arrow-right"></i>';
  $('#password').autocomplete = st.needs_setup ? 'new-password' : 'current-password';
  $('#auth-form').onsubmit = async ev => { ev.preventDefault(); notice.textContent=''; notice.className='auth-notice';
    const payload={username:$('#username').value.trim(),password:$('#password').value};
    try { await api(st.needs_setup?'/api/auth/setup':'/api/auth/login','POST',payload); $('#password').value=''; await showAuth(); }
    catch(err){notice.textContent=err.message;notice.className='auth-notice error';}
  };
}
$('#toggle-password').addEventListener('click',()=>{const p=$('#password');p.type=p.type==='password'?'text':'password';});
$('#logout').addEventListener('click',async()=>{await api('/api/auth/logout','POST',{});location.hash='';await showAuth();});

async function render() {
  D = await api('/api/data');
  const [name, id] = (location.hash.slice(1) || 'dashboard').split('/');
  const page = VIEWS[name] ? name : 'dashboard';
  $('#nav').innerHTML = Object.entries(PAGES).map(([k,[t,i]]) => `<a href="#${k}" class="${k === page ? 'on' : ''}"><i class="fa-solid fa-${i}"></i>${t}</a>`).join('');
  $('#title').textContent = PAGES[page][0];
  $('#mode').innerHTML = D.findings.some(f => f.synthetic) ? kind(true) + ' included' : '';
  charts.forEach(c => c.destroy()); charts = [];
  const [html, after] = VIEWS[page](id);
  $('#view').innerHTML = html;
  after?.();
}
const ACTIONS = {
  demo: () => api('/api/demo','POST',{}),
  useradd: () => api('/api/users','POST',{username:$('#newuser').value,password:$('#newpass').value,role:'Analyst'}),
  import: () => api('/api/ingest','POST', JSON.parse($('#json').value)),
  add: () => api('/api/assets','POST', {domain: $('#domain').value, label: $('#label').value, criticality: +$('#crit').value}),
  del: id => api('/api/assets/' + id, 'DELETE'),
  review: id => api(`/api/findings/${id}/review`, 'POST', {status: $('#status').value, note: $('#note').value})
};
document.addEventListener('click', async e => {
  const b = e.target.closest('[data-act]');
  if (!b) return;
  if (b.dataset.act === 'print') return window.print();
  try {
    const r = await ACTIONS[b.dataset.act](b.dataset.id);
    await render();
    $('#msg').textContent = r.created === undefined ? 'Saved.' : `${r.created} new, ${r.duplicates} duplicate. ${r.rejected.join('; ')}`;
  } catch (err) { $('#msg').textContent = err.message; }
});
addEventListener('hashchange', () => { $('#msg').textContent = ''; render(); });
showAuth().catch(e => { $('#auth-notice').textContent = e.message; });
