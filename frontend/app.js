const API_BASE = '';

const CATALOG_FALLBACK = {
  'ML-KEM-768': { standard: 'NIST FIPS 203', public_key_bytes: 1184, ciphertext_bytes: 1088, classical_security_bits: 192, quantum_security_bits: 128 },
  'ML-KEM-1024': { standard: 'NIST FIPS 203', public_key_bytes: 1568, ciphertext_bytes: 1568, classical_security_bits: 256, quantum_security_bits: 192 },
  'ML-DSA-65': { standard: 'NIST FIPS 204', public_key_bytes: 1952, signature_bytes: 3309, classical_security_bits: 192, quantum_security_bits: 128 },
  'SLH-DSA-SHA2-128s': { standard: 'NIST FIPS 205', public_key_bytes: 32, signature_bytes: 7856, classical_security_bits: 128, quantum_security_bits: 64 },
  "O'zDSt 1092 + ML-KEM-768": { standard: "O'zDSt 1092 + FIPS 203", public_key_bytes: 1248, ciphertext_bytes: 1152, classical_security_bits: 256, quantum_security_bits: 128 },
  'X25519 + ECDHE': { standard: 'RFC 7748 / TLS 1.3', public_key_bytes: 32, ciphertext_bytes: 32, classical_security_bits: 128, quantum_security_bits: 0 },
  "O'zDSt 1092 / 1106": { standard: "O'zDSt 1092 / 1106", public_key_bytes: 64, signature_bytes: 64, classical_security_bits: 128, quantum_security_bits: 0 },
  'RSA-2048': { standard: 'PKCS #1 v2.2', public_key_bytes: 256, ciphertext_bytes: 256, classical_security_bits: 112, quantum_security_bits: 0 }
};

const TESTBEDS = {
  fintech: {
    payload: 'TXN-2026-9941 | SWIFT/UZCARD: 48 500 000 UZS | CLIENT_ID: 882190',
    nodes: [
      { id: 'gw-1', name: 'Payment Gateway', role: 'TLS Ingress', origAlg: 'RSA-2048', algorithm: 'RSA-2048', protocol: 'TLS 1.2', origC: 0.2, crypto_score: 0.2, agility_score: 0.5, data_lifetime_years: 15, migration_time_years: 1.5, criticality: 5, migrated: false },
      { id: 'db-1', name: 'Core Ledger DB', role: 'Storage', origAlg: "O'zDSt 1092 / 1106", algorithm: "O'zDSt 1092 / 1106", protocol: 'mTLS 1.3', origC: 0.5, crypto_score: 0.5, agility_score: 0.4, data_lifetime_years: 25, migration_time_years: 2.0, criticality: 5, migrated: false },
      { id: 'api-1', name: 'OpenBanking API', role: 'REST Gateway', origAlg: 'X25519 + ECDHE', algorithm: 'X25519 + ECDHE', protocol: 'TLS 1.3', origC: 0.5, crypto_score: 0.5, agility_score: 0.8, data_lifetime_years: 10, migration_time_years: 1.0, criticality: 4, migrated: false },
      { id: 'hsm-1', name: 'HSM Key Vault', role: 'KMS', origAlg: 'RSA-2048', algorithm: 'RSA-2048', protocol: 'PKCS#11', origC: 0.2, crypto_score: 0.2, agility_score: 0.6, data_lifetime_years: 30, migration_time_years: 2.0, criticality: 5, migrated: false },
      { id: 'web-1', name: 'Public Portal', role: 'Web Frontend', origAlg: 'X25519 + ECDHE', algorithm: 'X25519 + ECDHE', protocol: 'TLS 1.3', origC: 0.5, crypto_score: 0.5, agility_score: 0.9, data_lifetime_years: 3, migration_time_years: 0.5, criticality: 2, migrated: false }
    ]
  },
  egov: {
    payload: 'EGOV-DOC-77412 | PINFL: 31405990120045 | EDS: OZDST-1092 | RETENTION: 30 YEARS',
    nodes: [
      { id: 'pki-1', name: 'National Root CA (EDS)', role: 'Root CA', origAlg: "O'zDSt 1092 / 1106", algorithm: "O'zDSt 1092 / 1106", protocol: 'CMS/PKCS#7', origC: 0.5, crypto_score: 0.5, agility_score: 0.5, data_lifetime_years: 40, migration_time_years: 2.5, criticality: 5, migrated: false },
      { id: 'reg-1', name: 'Citizen Registry DB', role: 'Core DB', origAlg: 'RSA-2048', algorithm: 'RSA-2048', protocol: 'TLS 1.2', origC: 0.2, crypto_score: 0.2, agility_score: 0.4, data_lifetime_years: 50, migration_time_years: 3.0, criticality: 5, migrated: false },
      { id: 'vpn-1', name: 'Inter-Agency VPN', role: 'IPsec Tunnel', origAlg: 'X25519 + ECDHE', algorithm: 'X25519 + ECDHE', protocol: 'IKEv2', origC: 0.5, crypto_score: 0.5, agility_score: 0.7, data_lifetime_years: 20, migration_time_years: 1.5, criticality: 4, migrated: false },
      { id: 'tax-1', name: 'Tax & Soliq Gateway', role: 'API Bus', origAlg: "O'zDSt 1092 / 1106", algorithm: "O'zDSt 1092 / 1106", protocol: 'mTLS 1.3', origC: 0.5, crypto_score: 0.5, agility_score: 0.75, data_lifetime_years: 15, migration_time_years: 1.0, criticality: 4, migrated: false }
    ]
  },
  smartcity: {
    payload: 'SCADA-FERGANA-GRID-04 | SUBSTATION #12 | CMD: LOAD_BALANCING',
    nodes: [
      { id: 'scada-1', name: 'Grid Control Core', role: 'SCADA Master', origAlg: 'RSA-2048', algorithm: 'RSA-2048', protocol: 'TLS 1.2', origC: 0.2, crypto_score: 0.2, agility_score: 0.4, data_lifetime_years: 20, migration_time_years: 2.0, criticality: 5, migrated: false },
      { id: 'mqtt-1', name: 'MQTT Telemetry Broker', role: 'IoT Broker', origAlg: 'X25519 + ECDHE', algorithm: 'X25519 + ECDHE', protocol: 'TLS 1.3', origC: 0.5, crypto_score: 0.5, agility_score: 0.85, data_lifetime_years: 8, migration_time_years: 1.0, criticality: 4, migrated: false },
      { id: 'twin-1', name: 'Digital Twin API', role: 'Analytics', origAlg: 'X25519 + ECDHE', algorithm: 'X25519 + ECDHE', protocol: 'HTTPS', origC: 0.5, crypto_score: 0.5, agility_score: 0.9, data_lifetime_years: 12, migration_time_years: 0.8, criticality: 3, migrated: false },
      { id: 'edge-1', name: 'Edge Sensor Gateway', role: 'Field Gateway', origAlg: 'RSA-2048', algorithm: 'RSA-2048', protocol: 'DTLS 1.2', origC: 0.2, crypto_score: 0.2, agility_score: 0.35, data_lifetime_years: 15, migration_time_years: 2.5, criticality: 4, migrated: false }
    ]
  }
};

let currentTestbedKey = 'fintech';
let stateNodes = JSON.parse(JSON.stringify(TESTBEDS.fintech.nodes));
let quantumHorizon = 10;
let baselineRI = null;
let caskEpoch = 0;
let lastCommitment = null;

function showPage(pageId) {
  document.querySelectorAll('.page-section').forEach(el => el.classList.add('hidden'));
  document.getElementById('page-' + pageId).classList.remove('hidden');
  document.querySelectorAll('.nav-btn').forEach(btn => btn.classList.remove('nav-active', 'text-white'));
  document.getElementById('tab-' + pageId).classList.add('nav-active');
}

function localEvaluate(nodes, z) {
  let sumKR = 0, sumK = 0, hndl = 0, sumA = 0;
  const results = nodes.map(n => {
    const exp = n.data_lifetime_years + n.migration_time_years;
    const t = Math.min(1.0, z / exp);
    const vuln = (exp > z) && (n.crypto_score < 1.0);
    if (vuln) hndl++;
    const r = Number(((0.6 * n.crypto_score + 0.4 * n.agility_score) * t).toFixed(4));
    const prio = Number((n.criticality * (1 - r)).toFixed(3));
    sumKR += n.criticality * r;
    sumK += n.criticality;
    sumA += n.agility_score;
    return { ...n, t_risk: Number(t.toFixed(3)), r_score: r, hndl_vulnerable: vuln, priority_score: prio };
  });
  results.sort((a, b) => b.priority_score - a.priority_score);
  return {
    pqc_ri_percent: Number(((sumKR / sumK) * 100).toFixed(2)),
    hndl_vulnerable_count: hndl,
    total_nodes: nodes.length,
    avg_agility: Number(((sumA / nodes.length) * 100).toFixed(1)),
    node_results: results
  };
}

async function recalculate() {
  let data;
  try {
    const res = await fetch(`${API_BASE}/api/assess`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ nodes: stateNodes, quantum_horizon_years: quantumHorizon, w1: 0.6, w2: 0.4 })
    });
    if (res.ok) {
      data = await res.json();
      setApiStatus(true);
    } else throw new Error();
  } catch (e) {
    data = localEvaluate(stateNodes, quantumHorizon);
    setApiStatus(false);
  }

  if (baselineRI === null) baselineRI = data.pqc_ri_percent;
  const delta = (data.pqc_ri_percent - baselineRI).toFixed(1);

  document.getElementById('kpi-ri').textContent = data.pqc_ri_percent + '%';
  document.getElementById('kpi-ri-delta').textContent = delta > 0 ? `(+${delta}%)` : '';
  document.getElementById('kpi-ri-bar').style.width = data.pqc_ri_percent + '%';
  document.getElementById('kpi-hndl').textContent = `${data.hndl_vulnerable_count} / ${data.total_nodes}`;
  document.getElementById('kpi-agility').textContent = data.avg_agility + '%';

  renderTables(data.node_results);
}

function renderTables(results) {
  const tbody = document.getElementById('cbom-tbody');
  const prioList = document.getElementById('priority-list');
  const diffBody = document.getElementById('diff-tbody');

  tbody.innerHTML = '';
  prioList.innerHTML = '';
  diffBody.innerHTML = '';

  stateNodes.forEach(node => {
    const res = results.find(r => r.id === node.id) || {};
    const statusBadge = node.migrated
      ? '<span class="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 font-mono">PROTECTED (CASK)</span>'
      : (res.hndl_vulnerable
          ? '<span class="px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 font-mono">HNDL RISK</span>'
          : '<span class="px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 font-mono">MODERATE</span>');

    tbody.innerHTML += `
      <tr class="hover:bg-slate-900/60">
        <td class="py-2.5 px-2 font-semibold text-white">${node.name}<div class="text-[10px] text-slate-400 font-normal">${node.role}</div></td>
        <td class="py-2.5 px-2 font-mono text-cyan-300">${node.algorithm}<div class="text-[10px] text-slate-500">${node.protocol}</div></td>
        <td class="py-2.5 px-2 font-mono">${node.criticality}/5</td>
        <td class="py-2.5 px-2 font-mono">${node.data_lifetime_years}y</td>
        <td class="py-2.5 px-2 font-mono font-bold ${res.r_score >= 0.7 ? 'text-emerald-400' : 'text-amber-300'}">${(res.r_score * 100).toFixed(1)}%</td>
        <td class="py-2.5 px-2">${statusBadge}</td>
        <td class="py-2.5 px-2">
          ${node.migrated
            ? '<span class="text-emerald-400 font-mono">Migrated</span>'
            : `<button onclick="migrateNode('${node.id}')" class="px-2.5 py-1 rounded bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/40">Migrate to CASK</button>`}
        </td>
      </tr>`;

    const origR = ((0.6 * node.origC + 0.4 * (node.migrated ? Math.max(0.4, node.agility_score - 0.3) : node.agility_score)) * res.t_risk * 100).toFixed(1);
    const newR = (res.r_score * 100).toFixed(1);
    diffBody.innerHTML += `
      <tr>
        <td class="py-2.5 px-3 text-white font-semibold">${node.name}</td>
        <td class="py-2.5 px-3 text-rose-300">${node.origAlg}</td>
        <td class="py-2.5 px-3 text-emerald-300">${node.migrated ? "O'zDSt 1092 + ML-KEM-768 (CASK)" : 'Pending'}</td>
        <td class="py-2.5 px-3 text-cyan-300">${origR}% -> ${newR}%</td>
        <td class="py-2.5 px-3 text-slate-300">${node.migrated ? '+1 184 B (ML-KEM PK)' : '0 B'}</td>
      </tr>`;
  });

  results.forEach((r, idx) => {
    prioList.innerHTML += `
      <div class="p-3 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between text-xs">
        <div>
          <span class="font-mono text-slate-500 mr-1.5">#${idx + 1}</span>
          <span class="font-semibold text-slate-200">${r.name}</span>
          <div class="text-[11px] font-mono text-slate-400">${r.algorithm}</div>
        </div>
        <div class="text-right font-mono">
          <div class="text-amber-300 font-bold">Risk: ${r.priority_score}</div>
          <div class="text-[10px] text-slate-500">R_i = ${(r.r_score * 100).toFixed(0)}%</div>
        </div>
      </div>`;
  });
}

function migrateNode(id) {
  const node = stateNodes.find(n => n.id === id);
  if (!node || node.migrated) return;
  node.migrated = true;
  node.algorithm = "O'zDSt 1092 + ML-KEM-768";
  node.protocol = 'TLS 1.3 + CASK';
  node.crypto_score = 1.0;
  node.agility_score = Math.min(1.0, Number((node.agility_score + 0.3).toFixed(2)));
  recalculate();
}

function runStepMigration() {
  const evalData = localEvaluate(stateNodes, quantumHorizon);
  const next = evalData.node_results.find(r => !r.migrated);
  if (next) migrateNode(next.id);
}

function migrateAll() {
  stateNodes.forEach(n => {
    n.migrated = true;
    n.algorithm = "O'zDSt 1092 + ML-KEM-768";
    n.protocol = 'TLS 1.3 + CASK';
    n.crypto_score = 1.0;
    n.agility_score = Math.min(1.0, Number((n.agility_score + 0.3).toFixed(2)));
  });
  recalculate();
}

function switchTestbed(key) {
  currentTestbedKey = key;
  baselineRI = null;
  stateNodes = JSON.parse(JSON.stringify(TESTBEDS[key].nodes));
  document.getElementById('payload-input').value = TESTBEDS[key].payload;
  recalculate();
  runEncryptionCompare();
}

function resetTestbed() { switchTestbed(currentTestbedKey); }
function updateHorizon(val) { quantumHorizon = Number(val); document.getElementById('horizon-val').textContent = val + 'y'; recalculate(); }

async function executeCaskHandshake(attack, isRekey) {
  const box = document.getElementById('cask-result-box');
  const nextEpoch = isRekey ? caskEpoch + 1 : 0;
  const payloadText = document.getElementById('payload-input').value;

  try {
    const res = await fetch(`${API_BASE}/api/cask/handshake`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        node_id: stateNodes[0].id,
        policy_profile: 'HYBRID_NATIONAL_PQC',
        epoch: nextEpoch,
        prev_commitment: isRekey ? lastCommitment : null,
        simulate_attack: attack,
        plaintext_payload: payloadText
      })
    });
    const data = await res.json();
    if (data.gate_passed) { caskEpoch = data.epoch; lastCommitment = data.c_star; }

    const border = data.gate_passed ? 'border-emerald-500/40' : 'border-rose-500/50';
    box.innerHTML = `
      <div class="bg-slate-950 p-4 rounded-xl border ${border} space-y-2">
        <div class="font-bold ${data.gate_passed ? 'text-emerald-400' : 'text-rose-400'}">Gate Status: ${data.status} (Epoch t=${data.epoch})</div>
        <div class="text-slate-300">${data.gate_reason}</div>
        <div class="text-slate-400">S1 (Classic/O'zDSt): <span class="text-cyan-300">${data.s1_preview}</span></div>
        <div class="text-slate-400">S2 (ML-KEM-768): <span class="text-cyan-300">${data.s2_preview}</span></div>
        <div class="text-slate-400 break-all">Commitment C*_t: <span class="text-amber-300">${data.c_star}</span></div>
      </div>
      <div class="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-2">
        <div class="font-bold text-cyan-300">Derived Functional Keys (Key Separation)</div>
        ${data.keys ? `
          <div class="break-all text-slate-300">K_enc: <span class="text-emerald-400">${data.keys.k_enc}</span></div>
          <div class="break-all text-slate-300">K_auth: <span class="text-indigo-400">${data.keys.k_auth}</span></div>
          <div class="break-all text-slate-300">K_confirm: <span class="text-amber-300">${data.keys.k_confirm}</span></div>
        ` : '<div class="text-rose-400">Key derivation blocked by Context Integrity Gate.</div>'}
      </div>`;
  } catch (e) {
    box.innerHTML = '<div class="col-span-2 text-rose-400 p-4 bg-slate-950 rounded-xl border border-rose-500/40">FastAPI backend offline. Run start_project.bat to execute real Python HKDF & AES-256-GCM!</div>';
  }
}

async function runEncryptionCompare() {
  const payload = document.getElementById('payload-input').value;
  const enc = new TextEncoder().encode(payload);
  const hashBuf = await crypto.subtle.digest('SHA-256', enc);
  const hex = Array.from(new Uint8Array(hashBuf)).map(b => b.toString(16).padStart(2, '0')).join('');

  document.getElementById('before-dump').textContent =
`Protocol: TLS 1.2 + RSA-2048 + AES-128-CBC
Public Key Size: 256 bytes
Quantum Security: 0 bits (Shor's algorithm)
Policy Context Binding: None
Ciphertext (Hex): ${hex.slice(0, 48)}...${hex.slice(-16)}
Archive Status: VULNERABLE TO HARVEST NOW, DECRYPT LATER`;

  try {
    const res = await fetch(`${API_BASE}/api/cask/handshake`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ node_id: stateNodes[0].id, policy_profile: 'HYBRID_NATIONAL_PQC', epoch: 0, plaintext_payload: payload })
    });
    const data = await res.json();
    document.getElementById('after-dump').textContent =
`Protocol: TLS 1.3 + CASK (O'zDSt 1092 + ML-KEM-768) + AES-256-GCM
Hybrid Public Key: 1,248 bytes | KEM Ciphertext: 1,152 bytes
Quantum Security: 128 bits (NIST Level 3 + National OID)
AAD Context Commitment C*: ${data.encryption_demo.aad_context_hash}
AES-256-GCM Ciphertext (Hex): ${data.encryption_demo.ciphertext_hex.slice(0, 64)}...
Archive Status: QUANTUM-RESISTANT`;
  } catch (e) {
    document.getElementById('after-dump').textContent = 'Start FastAPI backend to get real AES-256-GCM ciphertext.';
  }
}

function renderCatalogAndCharts() {
  const catBody = document.getElementById('catalog-tbody');
  const bars = document.getElementById('overhead-bars');
  catBody.innerHTML = '';
  bars.innerHTML = '';

  Object.entries(CATALOG_FALLBACK).forEach(([name, info]) => {
    const secondSize = info.ciphertext_bytes || info.signature_bytes || 0;
    catBody.innerHTML += `
      <tr>
        <td class="py-2 px-3 text-white font-semibold">${name}</td>
        <td class="py-2 px-3 text-slate-400">${info.standard}</td>
        <td class="py-2 px-3 text-cyan-300">${info.public_key_bytes} B</td>
        <td class="py-2 px-3 text-indigo-300">${secondSize} B</td>
        <td class="py-2 px-3 text-slate-300">${info.classical_security_bits} bit</td>
        <td class="py-2 px-3 font-bold ${info.quantum_security_bits > 0 ? 'text-emerald-400' : 'text-rose-400'}">${info.quantum_security_bits} bit</td>
      </tr>`;

    const pct = Math.min(100, Math.round((info.public_key_bytes / 2000) * 100));
    bars.innerHTML += `
      <div>
        <div class="flex justify-between mb-1">
          <span class="text-slate-300">${name}</span>
          <span class="text-cyan-300">PK: ${info.public_key_bytes} B | CT/Sig: ${secondSize} B</span>
        </div>
        <div class="w-full bg-slate-900 h-2 rounded-full overflow-hidden">
          <div class="bg-gradient-to-r from-cyan-500 to-indigo-500 h-full" style="width: ${Math.max(4, pct)}%"></div>
        </div>
      </div>`;
  });
}

function setApiStatus(online) {
  const badge = document.getElementById('api-badge');
  if (online) {
    badge.textContent = 'API ONLINE (FastAPI :8000)';
    badge.className = 'px-2.5 py-1.5 rounded text-[11px] font-mono bg-emerald-500/20 text-emerald-300 border border-emerald-500/40';
  } else {
    badge.textContent = 'API OFFLINE (Standalone)';
    badge.className = 'px-2.5 py-1.5 rounded text-[11px] font-mono bg-amber-500/20 text-amber-300 border border-amber-500/40';
  }
}

renderCatalogAndCharts();
recalculate();
executeCaskHandshake(null, false);
runEncryptionCompare();
