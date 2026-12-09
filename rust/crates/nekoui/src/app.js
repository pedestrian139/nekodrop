const state = {
  snapshot: null,
  peers: [],
  settings: null,
  history: [],
  themes: [],
  plugins: [],
  locales: {},
  stagedFiles: [],
  asks: [],
  transfers: {}
};

function post(cmd, payload = {}) {
  const msg = JSON.stringify({ cmd, ...payload });
  if (window.chrome && window.chrome.webview) {
    window.chrome.webview.postMessage(msg);
  }
}

window.__ndReceive = function(ev) {
  if (!ev || !ev.type) return;
  if (ev.type === 'init') {
    state.settings = ev.settings || {};
    state.history = ev.history || [];
    state.themes = ev.themes || [];
    state.plugins = ev.plugins || [];
    state.locales = ev.locales || {};
    if (ev.snapshot) {
      state.snapshot = ev.snapshot;
      state.peers = ev.snapshot.peers || [];
    }
    if (ev.activeThemeCss) applyThemeCss(ev.activeThemeCss);
    if (ev.qrSvg) {
      const box = document.getElementById('xiaomi-qr-box');
      if (box) box.innerHTML = ev.qrSvg;
    }
    renderAll();
  } else if (ev.type === 'theme_css') {
    applyThemeCss(ev.css || '');
  } else if (ev.type === 'picked_files') {
    state.stagedFiles = ev.paths || [];
    renderStaged();
  } else if (ev.type === 'bus') {
    handleBusEvent(ev.event);
  } else if (ev.type === 'snapshot') {
    state.snapshot = ev.snapshot;
    state.peers = (ev.snapshot && ev.snapshot.peers) || [];
    renderPeers();
    renderStatus();
  }
};

function applyThemeCss(css) {
  let el = document.getElementById('nd-dynamic-theme');
  if (!el) {
    el = document.createElement('style');
    el.id = 'nd-dynamic-theme';
    document.head.appendChild(el);
  }
  el.textContent = css;
}

function handleBusEvent(b) {
  if (!b) return;
  if (b.Peer) {
    state.peers = state.peers.filter(p => p.id !== b.Peer.id);
    state.peers.push(b.Peer);
    renderPeers();
  } else if (b.PeerGone) {
    state.peers = state.peers.filter(p => p.id !== b.PeerGone.id);
    renderPeers();
  } else if (b.Asked) {
    state.asks.push(b.Asked);
    renderAskModal();
  } else if (b.Incoming) {
    state.transfers[b.Incoming.id] = b.Incoming;
    renderStatus();
  } else if (b.Stored) {
    state.history.unshift({
      Id: b.Stored.id,
      Direction: 'received',
      Peer: b.Stored.sender || b.Stored.protocol || 'Peer',
      Name: (b.Stored.names || []).join(', '),
      Paths: (b.Stored.names || []).map(n => b.Stored.folder + '\\' + n),
      Status: 'done'
    });
    renderHistory();
  } else if (b.Radio && state.snapshot) {
    state.snapshot.radio = b.Radio;
    renderStatus();
  }
}

function showTab(name, btn) {
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('button.tab').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + name).classList.add('active');
  btn.classList.add('active');
}

function renderAll() {
  renderStatus();
  renderPeers();
  renderStaged();
  renderHistory();
  renderRelay();
  renderPlugins();
  renderSettings();
}

function renderStatus() {
  const r = state.snapshot && state.snapshot.radio;
  const label = document.getElementById('radio-pill');
  const footer = document.getElementById('status-line');
  if (r) {
    label.textContent = `${r.mode || 'Concurrent'} · ch${r.channel || 6} · ${r.card_name || 'System'}`;
    footer.textContent = `IPC: Connected · Radio: ${r.wifi || 'Ready'} (${r.lifecycle || 'On'})`;
  } else {
    label.textContent = 'Connecting to nekod...';
    footer.textContent = 'IPC: Waiting for nekod service';
  }
}

function renderStaged() {
  const el = document.getElementById('staged-list');
  if (!state.stagedFiles.length) {
    el.textContent = 'Drag files here or click "Choose Files" to send to any discovered peer.';
  } else {
    el.innerHTML = `<strong>${state.stagedFiles.length} file(s) ready:</strong> ` +
      state.stagedFiles.map(p => p.split(/[\\/]/).pop()).join(', ');
  }
}

function renderPeers() {
  const box = document.getElementById('peers');
  const viewMode = (state.settings && state.settings.DeviceView) || 'radar';
  if (!state.peers.length) {
    box.innerHTML = `<div class="card">Scanning nearby AirDrop / MTA / Xiaomi / Quick Share / Huawei / LocalSend (${viewMode} view)...</div>`;
    return;
  }
  box.innerHTML = state.peers.map(p => `
    <div class="peer-card">
      <div class="peer-proto">${p.protocol || 'airdrop'}</div>
      <div><strong>${escapeHtml(p.name || p.id)}</strong></div>
      <div class="badge">${escapeHtml(p.model || p.address || '')}</div>
      <button class="primary" onclick="sendToPeer('${escapeAttr(p.protocol)}','${escapeAttr(p.id)}')">Send Staged / Pick File</button>
    </div>
  `).join('');
}

function sendToPeer(protocol, peerId) {
  if (!state.stagedFiles.length) {
    post('pick_files');
    return;
  }
  post('send', { protocol, peer_id: peerId, files: state.stagedFiles });
}

function renderAskModal() {
  const modal = document.getElementById('ask-modal');
  if (!state.asks.length) {
    modal.classList.remove('open');
    return;
  }
  const req = state.asks[0];
  document.getElementById('ask-title').textContent = `Incoming from ${req.sender || req.protocol}`;
  document.getElementById('ask-body').textContent =
    `${(req.files || []).length} item(s)` + (req.pin ? ` · PIN: ${req.pin}` : '');
  modal.classList.add('open');
}

function answerAsk(accept, always) {
  const req = state.asks.shift();
  if (req) {
    post('answer', { protocol: req.protocol, id: req.id, accept, always });
  }
  renderAskModal();
}

function renderHistory() {
  const box = document.getElementById('history-list');
  const q = (document.getElementById('history-search').value || '').toLowerCase();
  const rows = state.history.filter(h =>
    !q || (h.Peer || '').toLowerCase().includes(q) || (h.Name || '').toLowerCase().includes(q));
  if (!rows.length) {
    box.innerHTML = '<div class="card">No transfers yet.</div>';
    return;
  }
  box.innerHTML = rows.slice(0, 100).map(h => `
    <div class="card row">
      <div>
        <div><strong>${escapeHtml(h.Name || '(transfer)')}</strong></div>
        <div class="pill">${escapeHtml(h.Direction || 'received')} · ${escapeHtml(h.Peer || '')} · ${escapeHtml(h.Status || 'done')}</div>
      </div>
      <div class="row">
        <button onclick="post('open_save_folder')">Open Folder</button>
      </div>
    </div>
  `).join('');
}

function renderRelay() {
  const s = state.settings || {};
  document.getElementById('relay-on').checked = !!s.RelayOn;
  const rules = s.RelayRules || [];
  document.getElementById('relay-rules').innerHTML = rules.length
    ? rules.map((r, i) => `<div class="setting-item"><span>${escapeHtml(r.FromProtocol)}:${escapeHtml(r.FromName)} → ${escapeHtml(r.ToProtocol)}:${escapeHtml(r.ToName)}</span><button onclick="removeRelayRule(${i})">Remove</button></div>`).join('')
    : '<div class="badge">No cross-protocol relay rules configured.</div>';
}

function addRelayRule() {
  const s = state.settings || {};
  s.RelayRules = s.RelayRules || [];
  s.RelayRules.push({
    FromProtocol: document.getElementById('relay-from-proto').value,
    FromName: document.getElementById('relay-from-name').value || '*',
    ToProtocol: document.getElementById('relay-to-proto').value,
    ToPeerId: '',
    ToName: document.getElementById('relay-to-name').value || '*',
    KeepLocal: true
  });
  saveSettings(s);
  renderRelay();
}

function removeRelayRule(idx) {
  state.settings.RelayRules.splice(idx, 1);
  saveSettings(state.settings);
  renderRelay();
}

function renderPlugins() {
  const box = document.getElementById('plugins-list');
  if (!state.plugins.length) {
    box.innerHTML = '<div class="card">No external plugins installed in %LocalAppData%\\nekodrop\\plugins. Built-in Rust protocols active.</div>';
    return;
  }
  box.innerHTML = state.plugins.map(pl => `
    <div class="card row">
      <div><strong>${escapeHtml(pl.id)}</strong> <span class="pill">v${escapeHtml(pl.version || '1')}</span></div>
      <div class="pill">${escapeHtml((pl.permissions || []).join(', '))}</div>
    </div>
  `).join('');
}

function renderSettings() {
  const s = state.settings || {};
  document.getElementById('set-name').value = s.DeviceName || '';
  document.getElementById('set-folder').value = s.CustomSaveFolder || s.SaveFolder || 'Downloads';
  document.getElementById('set-receive').value = s.Receive || 'everyone';
  document.getElementById('set-autoaccept').value = s.AutoAcceptMode || 'off';
  document.getElementById('set-view').value = s.DeviceView || 'radar';
  document.getElementById('set-lang').value = s.Language || 'auto';
  document.getElementById('set-mta').checked = !!s.MtaOn;
  document.getElementById('set-ls').checked = !!s.LocalSendOn;
  document.getElementById('set-qs').checked = !!s.QuickShareOn;
  document.getElementById('set-hw').checked = !!s.HuaweiShareOn;
  document.getElementById('set-xm').checked = !!s.XiaomiShareOn;
  document.getElementById('set-ts').checked = !!s.PreserveTimestamps;
  document.getElementById('set-finder').checked = !!s.FinderLook;

  const sel = document.getElementById('set-theme');
  sel.innerHTML = '<option value="auto">Default</option>' +
    state.themes.map(t => `<option value="${escapeAttr(t.id)}">${escapeHtml(t.name)}</option>`).join('');
  sel.value = s.Theme || 'auto';
}

function collectAndSaveSettings() {
  const s = state.settings || {};
  s.DeviceName = document.getElementById('set-name').value;
  s.CustomSaveFolder = document.getElementById('set-folder').value;
  s.Receive = document.getElementById('set-receive').value;
  s.AutoAcceptMode = document.getElementById('set-autoaccept').value;
  s.Ask = s.AutoAcceptMode !== 'everyone';
  s.DeviceView = document.getElementById('set-view').value;
  s.Language = document.getElementById('set-lang').value;
  s.Theme = document.getElementById('set-theme').value;
  s.MtaOn = document.getElementById('set-mta').checked;
  s.LocalSendOn = document.getElementById('set-ls').checked;
  s.QuickShareOn = document.getElementById('set-qs').checked;
  s.HuaweiShareOn = document.getElementById('set-hw').checked;
  s.XiaomiShareOn = document.getElementById('set-xm').checked;
  s.PreserveTimestamps = document.getElementById('set-ts').checked;
  s.FinderLook = document.getElementById('set-finder').checked;
  s.RelayOn = document.getElementById('relay-on').checked;
  saveSettings(s);
}

function saveSettings(s) {
  state.settings = s;
  post('save_settings', { settings: s });
}

function escapeHtml(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}
function escapeAttr(s) {
  return escapeHtml(s).replace(/'/g, '&#39;').replace(/"/g, '&quot;');
}

document.addEventListener('DOMContentLoaded', () => {
  const dz = document.getElementById('dropzone');
  if (dz) {
    dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('dragover'); });
    dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
    dz.addEventListener('drop', e => { e.preventDefault(); dz.classList.remove('dragover'); post('pick_files'); });
  }
  post('webview_ready');
});
