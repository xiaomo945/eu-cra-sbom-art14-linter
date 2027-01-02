'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vscode = require('vscode');
const {
  CREEM_SOLO_PASS_9_URL, CREEM_TEAM_PASS_49_URL, HOSTED_GATEWAY_MCP_URL, KEY_CLAIM_API_URL, KEY_CLAIM_URL,
  MANAGER_EXPENSE_NOTE, TECHNICAL_DISCLAIMER, buildMarkdownReport, buildSarifReport, extractCheckoutId,
  formatAllowance, isSupportedFile, scanFileContent, scanWorkspace, summarizeAudit,
} = require('./euCraRules');

const SECRET_KEY_ID = 'euCraLinter.bearerKey';

async function claimKey(rawCheckoutId) {
  const checkoutId = extractCheckoutId(rawCheckoutId);
  if (!checkoutId) throw new Error('Invalid Creem checkout ID.');
  const res = await fetch(KEY_CLAIM_API_URL, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ checkout_id: checkoutId }) });
  const data = await res.json().catch(() => null);
  if (!res.ok || !data?.ok || !data?.apiKey) throw new Error(`Activation failed (${data?.error || 'HTTP_' + res.status})`);
  return { apiKey: String(data.apiKey), tier: String(data.tier || 'starter_pass'), monthlyQuota: Number(data.monthlyQuota || 0) };
}

class CraItem extends vscode.TreeItem {
  constructor(label, description = '', command = undefined) { super(label, vscode.TreeItemCollapsibleState.None); this.description = description; this.command = command; }
}

class CraTreeProvider {
  constructor() { this._emitter = new vscode.EventEmitter(); this.onDidChangeTreeData = this._emitter.event; this.lastAudit = null; this.hasKey = false; }
  refresh(audit, hasKey) { this.lastAudit = audit; this.hasKey = Boolean(hasKey); this._emitter.fire(); }
  getTreeItem(el) { return el; }
  getChildren(el) {
    if (el) return [];
    const items = [
      new CraItem('1-Click Try Sample Broken SBOM (5s Demo)', 'See Art. 14 red errors vs green fix', { command: 'euCraLinter.trySampleDemo', title: 'Try Sample Demo' }),
      new CraItem(this.hasKey ? 'Tier: KEY SAVED' : 'Tier: FREE (Local + 2 live calls/day per IP)', this.hasKey ? 'Click to update key' : 'Unlock $9 Solo / $49 Team', { command: this.hasKey ? 'euCraLinter.activateKey' : 'euCraLinter.openUpgrade', title: 'Manage Plan' }),
      new CraItem('Scan Workspace SBOM & Art. 14', 'CycloneDX, SPDX, security.txt, .cra-enisa.json', { command: 'euCraLinter.scanWorkspace', title: 'Scan' }),
      new CraItem('Run Hosted Preflight (2 free calls/day per IP)', 'Via secops-api.tryouraitools.com', { command: 'euCraLinter.verifyLiveGateway', title: 'Hosted Preflight' }),
      new CraItem('Export SARIF 2.1.0 & PR Report', this.hasKey ? 'Writes .eu-cra/' : 'Requires $9 Solo or $49 Team Pass', { command: 'euCraLinter.exportSarifReport', title: 'Export SARIF' }),
    ];
    if (this.lastAudit) {
      const m = this.lastAudit.metrics;
      items.push(new CraItem(`Summary: ${m.criticalCount} CRIT / ${m.highCount} HIGH / ${m.warnCount} WARN`, `${this.lastAudit.scannedFiles.length} file(s)`));
      for (const f of this.lastAudit.findings.slice(0, 30)) {
        const lineIdx = Math.max(0, (f.line || 1) - 1);
        items.push(new CraItem(`[${f.severity}] ${f.code}`, `${f.article}: ${f.detail}`, f.filePath && fs.existsSync(f.filePath) ? { command: 'vscode.open', title: 'Open', arguments: [vscode.Uri.file(f.filePath), { selection: new vscode.Range(lineIdx, 0, lineIdx, 0) }] } : undefined));
      }
    }
    return items;
  }
}

function publishDiagnostics(collection, audit) {
  collection.clear();
  const byFile = new Map();
  for (const f of audit.findings || []) {
    if (!f.filePath) continue;
    if (!byFile.has(f.filePath)) byFile.set(f.filePath, []);
    const lineIdx = Math.max(0, (f.line || 1) - 1);
    const sev = f.severity === 'CRITICAL' || f.severity === 'HIGH' ? vscode.DiagnosticSeverity.Error : vscode.DiagnosticSeverity.Warning;
    const d = new vscode.Diagnostic(new vscode.Range(lineIdx, 0, lineIdx, 120), `[${f.code} · ${f.article}] ${f.detail}`, sev);
    d.source = 'EU CRA Linter';
    byFile.get(f.filePath).push(d);
  }
  for (const [fp, list] of byFile.entries()) collection.set(vscode.Uri.file(fp), list);
}

async function showUpgradePicker() {
  const pick = await vscode.window.showQuickPick([
    { label: '30-Day Solo Pass ($9 one-time via Creem)', description: '1,000 live calls / 30 days, zero auto-renew, PDF/VAT receipt', url: CREEM_SOLO_PASS_9_URL },
    { label: '90-Day Team Pass ($49 one-time via Creem)', description: 'Up to 5 devs, 15,000 calls / 90 days, shared across 5 Track B gateways', url: CREEM_TEAM_PASS_49_URL },
    { label: 'Copy Manager Expense Note (PDF/VAT Receipt)', description: 'Copies a 2-line expense note', action: 'expense' },
    { label: 'Claim Bearer Key Online', description: 'Verify Creem checkout_id in seconds', url: KEY_CLAIM_URL },
  ], { placeHolder: 'EU CRA 2026/2027 SBOM & Art. 14 Linter (zero auto-renew)' });
  if (pick?.action === 'expense') await vscode.commands.executeCommand('euCraLinter.copyExpenseNote');
  else if (pick?.url) vscode.env.openExternal(vscode.Uri.parse(pick.url));
}

function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection('eu-cra-sbom-art14-linter');
  const treeProvider = new CraTreeProvider();
  vscode.window.registerTreeDataProvider('euCraLinterView', treeProvider);
  context.subscriptions.push(diagnostics);

  async function runScan() {
    const root = vscode.workspace.workspaceFolders?.[0]?.uri?.fsPath || '';
    let audit = root ? scanWorkspace(root) : summarizeAudit([], []);
    if (audit.scannedFiles.length === 0) {
      const doc = vscode.window.activeTextEditor?.document;
      if (doc?.uri?.scheme === 'file' && isSupportedFile(doc.uri.fsPath)) {
        audit = summarizeAudit([doc.uri.fsPath], scanFileContent(doc.uri.fsPath, doc.getText()).findings);
      }
    }
    const key = await context.secrets.get(SECRET_KEY_ID);
    publishDiagnostics(diagnostics, audit);
    treeProvider.refresh(audit, Boolean(key));
    return { audit, root, key };
  }

  context.subscriptions.push(
    vscode.window.registerUriHandler({
      async handleUri(uri) {
        if (uri.path !== '/activate' && uri.path !== 'activate') return;
        const params = new URLSearchParams(uri.query || '');
        const rawCid = params.get('checkout_id') || params.get('checkoutId') || '';
        const cid = extractCheckoutId(rawCid);
        if (!cid) {
          vscode.window.showErrorMessage('Invalid activation checkout_id in vscode:// link.');
          return;
        }
        try {
          const claimed = await claimKey(cid);
          await context.secrets.store(SECRET_KEY_ID, claimed.apiKey);
          await runScan();
          vscode.window.showInformationMessage(`EU CRA Pro Auto-Activated (${claimed.tier.toUpperCase()} - ${formatAllowance(claimed.tier, claimed.monthlyQuota)}). Saved in SecretStorage.`);
        } catch (err) {
          vscode.window.showErrorMessage(`Auto-activation failed: ${err.message}`);
        }
      },
    }),
    vscode.commands.registerCommand('euCraLinter.trySampleDemo', () => {
      const sampleJson = JSON.stringify({ earlyWarningSlaHours: 72, notificationSlaHours: 120, enisaSrpContact: '' });
      const res = scanFileContent('sample-cra-enisa.json', sampleJson);
      const nonce = String(Math.random()).slice(2, 12);
      const rows = (res.findings || []).map((f) => `<li style="color:#fca5a5"><strong>[${f.severity}]</strong> <code>${f.code}</code> (${f.article}): ${String(f.detail || '').replace(/&/g, '&amp;').replace(/</g, '&lt;')}</li>`).join('');
      const panel = vscode.window.createWebviewPanel('euCraSampleDemo', 'EU CRA Art. 14 5s Demo (Red vs Green)', vscode.ViewColumn.Beside, { enableScripts: true });
      panel.webview.html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';"><style>body{font-family:var(--vscode-font-family,sans-serif);padding:16px;color:var(--vscode-foreground);line-height:1.5}.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}@media(max-width:700px){.grid{grid-template-columns:1fr}}.box{border:1px solid var(--vscode-panel-border,#444);border-radius:8px;padding:12px}.red{border-color:#dc2626}.green{border-color:#16a34a}pre{font-size:11.5px;overflow-x:auto;background:var(--vscode-textCodeBlock-background,#1e1e1e);padding:10px;border-radius:6px}.btns{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}button{padding:7px 12px;border:0;border-radius:6px;background:#059669;color:#fff;font-weight:600;cursor:pointer}button.sec{background:#334155}</style></head><body><h2>EU CRA Art. 14 Sample: ${res.findings.length} Real Violations Caught (Local $0)</h2><div class="grid"><div class="box red"><strong>BEFORE (Non-Compliant)</strong><ul>${rows}</ul></div><div class="box green"><strong>AFTER (Fixed .cra-enisa.json Snippet)</strong><pre>{\n  "earlyWarningSlaHours": 24,\n  "notificationSlaHours": 72,\n  "finalVulnReportDays": 14,\n  "enisaSrpContact": "security@example.org",\n  "supportEndDate": "2030-12-31"\n}</pre></div></div><div class="btns"><button id="web">Browser Free Score</button><button id="solo">Get $9 30d Hosted MCP (1,000 calls)</button><button id="team" class="sec">Get $49 90d Team (5 devs)</button><button id="act" class="sec">Activate Key</button></div><script nonce="${nonce}">const v=acquireVsCodeApi();document.getElementById('web').onclick=()=>v.postMessage({u:'https://tryouraitools.com/tools/eu-cra-sbom-enisa-kit/?utm_source=vscode_mkt&utm_medium=demo&utm_campaign=eu_cra_2026'});document.getElementById('solo').onclick=()=>v.postMessage({u:'${CREEM_SOLO_PASS_9_URL}'});document.getElementById('team').onclick=()=>v.postMessage({u:'${CREEM_TEAM_PASS_49_URL}'});document.getElementById('act').onclick=()=>v.postMessage({a:1});</script></body></html>`;
      panel.webview.onDidReceiveMessage((m) => {
        if (m.u) vscode.env.openExternal(vscode.Uri.parse(m.u));
        else if (m.a) vscode.commands.executeCommand('euCraLinter.activateKey');
      });
    }),
    vscode.commands.registerCommand('euCraLinter.scanWorkspace', async () => {
      const { audit } = await runScan();
      const m = audit.metrics;
      vscode.window.showInformationMessage(`EU CRA Linter: ${m.criticalCount} CRIT / ${m.highCount} HIGH / ${m.warnCount} WARN across ${audit.scannedFiles.length} file(s). ${TECHNICAL_DISCLAIMER}`);
    }),
    vscode.commands.registerCommand('euCraLinter.copyExpenseNote', async () => {
      await vscode.env.clipboard.writeText(MANAGER_EXPENSE_NOTE);
      vscode.window.showInformationMessage('Copied 2-line Manager Expense Note (Creem PDF/VAT receipt, zero auto-renew).');
    }),
    vscode.commands.registerCommand('euCraLinter.openUpgrade', showUpgradePicker),
    vscode.commands.registerCommand('euCraLinter.activateKey', async () => {
      const raw = await vscode.window.showInputBox({ prompt: 'Paste Creem Checkout ID (ch_...) or Bearer Key (hsf_...)', password: true, placeHolder: 'ch_... or hsf_...' });
      if (!raw?.trim()) return;
      const val = raw.trim();
      if (extractCheckoutId(val)) {
        try {
          const claimed = await claimKey(val);
          await context.secrets.store(SECRET_KEY_ID, claimed.apiKey);
          await runScan();
          vscode.window.showInformationMessage(`Activated (${claimed.tier.toUpperCase()} - ${formatAllowance(claimed.tier, claimed.monthlyQuota)}).`);
        } catch (err) { vscode.window.showErrorMessage(`Activation failed: ${err.message}`); }
        return;
      }
      await context.secrets.store(SECRET_KEY_ID, val);
      await runScan();
      vscode.window.showInformationMessage('Saved EU CRA Linter Bearer key in IDE SecretStorage.');
    }),
    vscode.commands.registerCommand('euCraLinter.verifyLiveGateway', async () => {
      const { audit, key } = await runScan();
      const target = audit.scannedFiles[0];
      if (!target) { vscode.window.showInformationMessage('Open a CycloneDX/SPDX SBOM, .cra-enisa.json, or security.txt first.'); return; }
      const snippet = fs.readFileSync(target, 'utf8').slice(0, 65000);
      const headers = { 'Content-Type': 'application/json' };
      if (key) headers.Authorization = `Bearer ${key}`;
      try {
        const res = await fetch(HOSTED_GATEWAY_MCP_URL, {
          method: 'POST',
          headers,
          body: JSON.stringify({ jsonrpc: '2.0', id: 'cra-1', method: 'tools/call', params: { name: 'eu-cra-sbom-art14-audit', arguments: { fileName: path.basename(target), content: snippet } } }),
        });
        if (res.status === 402 || res.status === 429) {
          vscode.window.showWarningMessage(key ? 'Hosted request limited. Check plan quota and reset time.' : 'Free calls unavailable for this IP (2 free calls/day per IP). Unlock $9 30d Solo or $49 90d Team Pass.');
          return;
        }
        vscode.window.showInformationMessage(`Hosted EU CRA preflight completed (HTTP ${res.status}). ${TECHNICAL_DISCLAIMER}`);
      } catch (err) { vscode.window.showErrorMessage(`Hosted preflight error: ${err.message}`); }
    }),
    vscode.commands.registerCommand('euCraLinter.exportSarifReport', async () => {
      const { audit, root, key } = await runScan();
      if (!key) {
        const choice = await vscode.window.showWarningMessage('SARIF 2.1.0 & PR report export requires a $9 one-time 30d Solo Pass or $49 one-time 90d Team Pass.', 'Get $9 Solo Pass (30d)', 'View Plans', 'Activate Key');
        if (choice === 'Get $9 Solo Pass (30d)') vscode.env.openExternal(vscode.Uri.parse(CREEM_SOLO_PASS_9_URL));
        if (choice === 'View Plans') await showUpgradePicker();
        if (choice === 'Activate Key') await vscode.commands.executeCommand('euCraLinter.activateKey');
        return;
      }
      if (!root) { vscode.window.showErrorMessage('Open a workspace folder first.'); return; }
      const outDir = path.join(root, '.eu-cra');
      fs.mkdirSync(outDir, { recursive: true });
      fs.writeFileSync(path.join(outDir, 'report.sarif.json'), JSON.stringify(buildSarifReport(audit, root), null, 2), 'utf8');
      const mdPath = path.join(outDir, 'CRA_REPORT.md');
      fs.writeFileSync(mdPath, buildMarkdownReport(audit), 'utf8');
      await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(mdPath));
    }),
    vscode.workspace.onDidSaveTextDocument((doc) => { if (isSupportedFile(doc.uri.fsPath)) runScan(); }),
    vscode.window.onDidChangeActiveTextEditor((ed) => { if (ed?.document?.uri?.scheme === 'file' && isSupportedFile(ed.document.uri.fsPath)) runScan(); }),
  );
  runScan();
}

function deactivate() {}

module.exports = { activate, deactivate };
