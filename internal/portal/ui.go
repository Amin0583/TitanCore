package portal

import (
	"encoding/json"
	"html/template"
	"net/http"
)

var portalPageTmpl = template.Must(template.New("portal").Parse(`<!doctype html>
<html lang="fa" dir="rtl" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>{{.Branding.BrandName}} — User Portal</title>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&family=JetBrains+Mono:wght@400;600&family=Vazirmatn:wght@400;600;700&display=swap" rel="stylesheet" />
  <style>
    :root,[data-theme="dark"]{--bg:#040812;--card:rgba(10,19,38,.86);--border:rgba(0,163,255,.22);--blue:#00A3FF;--cyan:#00E5FF;--text:#E2E8F0;--muted:#94A3B8;}
    [data-theme="light"]{--bg:#F1F5F9;--card:rgba(255,255,255,.94);--border:rgba(2,132,199,.2);--blue:#0284C7;--cyan:#0EA5E9;--text:#0F172A;--muted:#475569;}
    *{box-sizing:border-box} body{margin:0;background:var(--bg);color:var(--text);font-family:"Vazirmatn","Inter",sans-serif;background-image:radial-gradient(rgba(0,163,255,.15) 1px,transparent 1px);background-size:24px 24px}
    .mono{font-family:"JetBrains Mono",monospace;direction:ltr;unicode-bidi:isolate}
    .wrap{max-width:1040px;margin:0 auto;padding:24px 16px}
    .card{background:var(--card);border:1px solid var(--border);border-radius:20px;padding:20px;backdrop-filter:blur(14px);margin-bottom:16px}
    .grid{display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(260px,1fr))}
    .btn{cursor:pointer;border:1px solid var(--border);background:transparent;color:var(--text);padding:8px 14px;border-radius:12px;font-size:12px;font-weight:600}
    .btn-primary{background:linear-gradient(90deg,var(--blue),var(--cyan));color:#040812;border:none}
    .badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:11px;border:1px solid var(--border);color:var(--cyan)}
    .tabs{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
    .ring{width:92px;height:92px}
    pre{background:#020610;color:#00E5FF;padding:12px;border-radius:12px;overflow:auto;font-size:11px;direction:ltr}
    input{background:rgba(4,8,18,.6);border:1px solid var(--border);color:var(--text);padding:8px 12px;border-radius:10px}
  </style>
</head>
<body>
<div class="wrap" id="app">
  <div class="card" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px">
    <div>
      <div style="font-size:20px;font-weight:700;color:var(--cyan)" id="brandTitle">{{.Branding.BrandName}}</div>
      <div class="mono" style="font-size:12px;color:var(--muted)">{{.User.Username}} · <span id="statusBadge" class="badge">{{.User.Status}}</span></div>
    </div>
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
      {{if .Branding.SupportURL}}
      <a href="{{.Branding.SupportURL}}" target="_blank" class="btn" style="text-decoration:none">{{.Branding.SupportText}}</a>
      {{end}}
      <button class="btn" onclick="toggleHideIP()">Hide IP</button>
      <button class="btn" onclick="toggleLang()">FA / EN</button>
      <button class="btn" onclick="toggleTheme()">Dark / Light</button>
    </div>
  </div>

  <div id="goldenBanner" class="card" style="display:none;border-color:#F59E0B">
    <strong>Golden Hours Active!</strong> <span id="goldenText"></span>
  </div>

  <div class="grid">
    <div class="card" style="display:flex;align-items:center;gap:16px">
      <svg class="ring" viewBox="0 0 36 36">
        <path d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831" fill="none" stroke="rgba(148,163,184,.2)" stroke-width="3"/>
        <path id="quotaArc" d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831" fill="none" stroke="#00E5FF" stroke-width="3" stroke-dasharray="0, 100"/>
      </svg>
      <div>
        <div style="font-size:12px;color:var(--muted)" data-i18n="quota">حجم مصرفی / کل</div>
        <div class="mono" style="font-size:16px;font-weight:700" id="quotaText">—</div>
      </div>
    </div>

    <div class="card">
      <div style="font-size:12px;color:var(--muted)" data-i18n="expiry">اعتبار و دستگاه‌ها</div>
      <div class="mono" style="font-size:15px;font-weight:700;margin-top:6px" id="expiryText">—</div>
      <div style="font-size:12px;color:var(--muted);margin-top:6px" id="osGuideBadge">OS Guide: Auto</div>
    </div>

    <div class="card">
      <div style="font-size:12px;color:var(--muted)" data-i18n="sublink">لینک هوشمند اشتراک + QR</div>
      <div style="display:flex;gap:10px;align-items:center;margin-top:8px">
        <img id="qrImg" src="/sub/{{.User.SubToken}}/qr.svg" alt="QR" style="width:76px;height:76px;border-radius:10px;background:#fff;padding:4px" />
        <div style="flex:1;min-width:0">
          <div class="mono" style="font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" id="subUrlText"></div>
          <button class="btn btn-primary" style="margin-top:8px" onclick="copySub()">Copy Link</button>
        </div>
      </div>
    </div>
  </div>

  <div class="card">
    <div class="tabs">
      <button class="btn btn-primary" onclick="showTab('downloads')">Configs & Apps</button>
      <button class="btn" onclick="showTab('locations')">Location Selector (15s Ping)</button>
      <button class="btn" onclick="showTab('mikrotik')">MikroTik (RouterOS v7)</button>
      <button class="btn" onclick="showTab('devices')">Devices & Usage Chart</button>
    </div>

    <div id="tab-downloads">
      {{if .PasswordProtected}}
      <div style="margin-bottom:12px;display:flex;gap:8px;align-items:center">
        <input id="dlPass" type="password" placeholder="8-char download password" class="mono" />
      </div>
      {{end}}
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn btn-primary" onclick="downloadAsset('zip')">Download All Configs (.zip)</button>
        <button class="btn" onclick="downloadAsset('nm-zip')">Linux NetworkManager (.zip)</button>
        <a class="btn" id="ovpnDeepLink" style="text-decoration:none" href="#">OpenVPN Connect Deep-Link</a>
      </div>
      <div id="osGuideBox" style="margin-top:14px;font-size:12px;color:var(--muted)"></div>
    </div>

    <div id="tab-locations" style="display:none">
      <div id="outboundsList" class="grid"></div>
    </div>

    <div id="tab-mikrotik" style="display:none">
      <p style="font-size:12px;color:var(--muted)">RouterOS v7 1-Click WireGuard (.rsc) & Split-Cert OpenVPN Bundle (without tls-crypt):</p>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px">
        <button class="btn btn-primary" onclick="downloadAsset('mikrotik-wg')">Download WireGuard .rsc</button>
        <button class="btn" onclick="downloadAsset('mikrotik-ovpn')">Download OpenVPN Split-Cert (.zip)</button>
      </div>
      <pre id="rscPreview" class="mono"></pre>
    </div>

    <div id="tab-devices" style="display:none">
      <div id="devicesList" style="margin-bottom:12px"></div>
      <div id="usageBars" class="mono" style="font-size:11px"></div>
    </div>
  </div>
</div>

<script>
const TOKEN = {{.TokenJSON}};
let SNAP = {{.InitialJSON}};
let hideIP = false;
let lang = localStorage.getItem('tp_lang') || 'fa';

function applyLang(){
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === 'fa' ? 'rtl' : 'ltr';
}
function toggleLang(){ lang = lang === 'fa' ? 'en' : 'fa'; localStorage.setItem('tp_lang', lang); applyLang(); render(); }
function toggleTheme(){ const d = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark'; document.documentElement.setAttribute('data-theme', d); }
function toggleHideIP(){ hideIP = !hideIP; render(); }

function showTab(name){
  ['downloads','locations','mikrotik','devices'].forEach(t => {
    document.getElementById('tab-'+t).style.display = t === name ? 'block' : 'none';
  });
}

function detectOS(){
  const ua = navigator.userAgent;
  if (/Android/i.test(ua)) return 'Android (WireGuard / AmneziaWG / OpenVPN Connect)';
  if (/iPhone|iPad|iPod/i.test(ua)) return 'iOS (WireGuard / OpenVPN Connect / Streisand)';
  if (/Windows/i.test(ua)) return 'Windows (WireGuard / AmneziaWG / OpenVPN GUI / Hiddify)';
  if (/Mac/i.test(ua)) return 'macOS (WireGuard / Passepartout / Hiddify)';
  return 'Linux (NetworkManager .zip / wg-quick / OpenVPN CLI)';
}

function fmtGB(b){ return b === 0 ? '∞' : (b / (1024**3)).toFixed(2) + ' GiB'; }

function render(){
  const u = SNAP.user;
  document.getElementById('statusBadge').textContent = u.status + (u.is_online ? ' · ONLINE' : '');
  document.getElementById('quotaText').textContent = fmtGB(u.used_bytes) + ' / ' + fmtGB(u.quota_bytes);
  const pct = u.quota_bytes > 0 ? Math.min(100, Math.round((u.used_bytes / u.quota_bytes)*100)) : 12;
  document.getElementById('quotaArc').setAttribute('stroke-dasharray', pct + ', 100');
  document.getElementById('expiryText').textContent = (u.expires_at ? u.expires_at.slice(0,10) : 'Unlimited') + ' · Devices: ' + u.conn_limit;
  document.getElementById('subUrlText').textContent = window.location.origin + '/sub/' + TOKEN;

  const gh = SNAP.golden_hours;
  const gb = document.getElementById('goldenBanner');
  if (gh && gh.enabled) {
    gb.style.display = 'block';
    document.getElementById('goldenText').textContent = (gh.active_now ? 'ACTIVE NOW' : 'Scheduled') + ' (' + gh.start_hhmm + ' - ' + gh.end_hhmm + ', ' + Math.round(gh.multiplier*100) + '% charge)';
  } else { gb.style.display = 'none'; }

  const os = detectOS();
  document.getElementById('osGuideBadge').textContent = 'Detected OS: ' + os;
  document.getElementById('osGuideBox').textContent = 'Recommended client setup for ' + os + '. Download the .zip bundle above or scan the QR code.';
  document.getElementById('ovpnDeepLink').href = 'openvpn://import-profile/' + encodeURIComponent(window.location.origin + '/sub/' + TOKEN + '?format=plain');

  const obList = document.getElementById('outboundsList');
  obList.innerHTML = (SNAP.outbounds || []).map(o => {
    const active = u.selected_outbound_id === o.id;
    return '<div class="card" style="margin:0;border-color:' + (active ? '#00E5FF' : 'var(--border)') + '">' +
      '<div style="font-weight:700">' + (o.country_code ? '['+o.country_code+'] ' : '') + o.name + '</div>' +
      '<div class="mono" style="font-size:11px;color:var(--muted);margin:6px 0">' + o.kind + ' · ' + (o.latency_ms > 0 ? o.latency_ms + 'ms' : o.health_status) + '</div>' +
      '<button class="btn ' + (active ? 'btn-primary' : '') + '" onclick="switchOutbound(\'' + o.id + '\')">' + (active ? 'Active' : 'Select') + '</button>' +
      '</div>';
  }).join('') || '<div style="font-size:12px;color:var(--muted)">Default routing active.</div>';

  const dl = document.getElementById('devicesList');
  dl.innerHTML = (SNAP.devices || []).map(d =>
    '<div class="mono" style="font-size:11px;padding:6px 0;border-bottom:1px solid var(--border)">' +
    d.protocol + ' · ' + (hideIP ? 'HIDDEN' : d.public_ip) + ' → ' + d.tunnel_ip + ' (' + (d.is_online ? 'ONLINE' : 'OFFLINE') + ')</div>'
  ).join('') || '<div style="font-size:12px;color:var(--muted)">No recent devices.</div>';

  const ub = document.getElementById('usageBars');
  ub.innerHTML = (SNAP.usage_samples || []).slice(-10).map(s =>
    '<div>' + s.bucket_at.slice(0,16) + ' — ' + ((s.rx_bytes + s.tx_bytes)/(1024**2)).toFixed(2) + ' MiB</div>'
  ).join('');
}

async function switchOutbound(id){
  await fetch('/sub/' + TOKEN + '/api/outbound', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({outbound_id:id})});
  await refreshSnapshot();
}

async function refreshSnapshot(){
  const r = await fetch('/sub/' + TOKEN + '/api/snapshot');
  if (r.ok){ SNAP = await r.json(); render(); }
}

async function downloadAsset(kind){
  const pwEl = document.getElementById('dlPass');
  const password = pwEl ? pwEl.value : '';
  const r = await fetch('/sub/' + TOKEN + '/api/download', {
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({kind, password, hide_ip: hideIP})
  });
  if (!r.ok){
    const d = await r.json().catch(()=>({error:'Download error'}));
    alert(d.error || 'Download failed');
    return;
  }
  const blob = await r.blob();
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  const cd = r.headers.get('Content-Disposition') || '';
  const m = cd.match(/filename="([^"]+)"/);
  a.download = m ? m[1] : ('titancore-' + kind);
  a.click();
}

function copySub(){ navigator.clipboard.writeText(window.location.origin + '/sub/' + TOKEN); }

applyLang();
render();
setInterval(refreshSnapshot, 15000); // Live 15s node-ping & portal refresh
</script>
</body>
</html>`))

func renderPortalHTML(w http.ResponseWriter, snap *PortalSnapshot) {
	rawSnap, _ := json.Marshal(snap)
	tokJSON, _ := json.Marshal(snap.User.SubToken)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = portalPageTmpl.Execute(w, map[string]any{
		"User":              snap.User,
		"Branding":          snap.Branding,
		"PasswordProtected": snap.PasswordProtected,
		"TokenJSON":         template.JS(tokJSON),
		"InitialJSON":       template.JS(rawSnap),
	})
}
