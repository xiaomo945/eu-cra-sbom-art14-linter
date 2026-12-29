'use strict';

const fs = require('node:fs');
const path = require('node:path');

const HOSTED_GATEWAY_MCP_URL = 'https://secops-api.tryouraitools.com/mcp';
const KEY_CLAIM_URL = 'https://secops-api.tryouraitools.com/claim';
const KEY_CLAIM_API_URL = 'https://secops-api.tryouraitools.com/v1/keys/claim';
const CREEM_SOLO_PASS_9_URL = 'https://www.creem.io/product/prod_34dKCEf27Tx4xWTisGufUx';
const CREEM_TEAM_PASS_49_URL = 'https://www.creem.io/product/prod_1CENIyBiLdpYRZkObnGTce';
const WEB_KIT_URL = 'https://tryouraitools.com/tools/eu-cra-sbom-enisa-kit/?utm_source=openvsx&utm_medium=ext&utm_campaign=eu_cra_2026';
const WEB_ART14_URL = 'https://tryouraitools.com/tools/eu-cra-article-14-24h-early-warning-generator/?utm_source=openvsx&utm_medium=ext&utm_campaign=eu_cra_2026';

const TECHNICAL_DISCLAIMER =
  'Technical SBOM/config conformance preflight only; not legal advice or ENISA certification under Regulation (EU) 2024/2847.';

const MANAGER_EXPENSE_NOTE =
  'Quick security compliance request: EU CRA Article 14 (24h/72h/14d ENISA reporting, Reg 2024/2847) took effect Sept 11, 2026. Can I expense the $9 one-time 30d Solo Pass (1,000 live calls) or $49 one-time 90d Team Pass (up to 5 devs, 15,000 calls, zero auto-renew)? Instant PDF/VAT receipt via Creem included.';

function isSupportedFile(filePath) {
  const base = path.basename(String(filePath || '')).toLowerCase();
  return (
    base === 'bom.json' ||
    base === 'security.txt' ||
    base.endsWith('.cdx.json') ||
    base.endsWith('.spdx.json') ||
    (/(cra|enisa|sbom)/i.test(base) && base.endsWith('.json'))
  );
}

function findLine(text, rx) {
  const lines = String(text || '').split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (rx.test(lines[i])) return i + 1;
  }
  return 1;
}

function extractCheckoutId(raw) {
  const t = String(raw || '').trim();
  if (/^ch_[a-zA-Z0-9_-]{6,120}$/.test(t)) return t;
  const q = t.match(/[?&]checkout_?id=(ch_[a-zA-Z0-9_-]{6,120})/i);
  if (q) return q[1];
  const p = t.match(/\/(ch_[a-zA-Z0-9_-]{6,120})(?:[/?#]|$)/);
  return p ? p[1] : null;
}

function formatAllowance(tier, count) {
  const term = { starter_pass: '30 days', team_pass_90d: '90 days' }[tier] || 'month';
  return Number.isSafeInteger(count) && count > 0 ? `${count.toLocaleString('en-US')} calls / ${term}` : 'see plan limits';
}

function scanFileContent(filePath, content) {
  const rawText = String(content || '');
  const lower = path.basename(filePath || '').toLowerCase();
  const findings = [];

  if (lower.endsWith('security.txt')) {
    if (!/^Contact:/im.test(rawText)) {
      findings.push({ code: 'CRA_SECURITY_TXT_MISSING_CONTACT', severity: 'HIGH', article: 'RFC 9116 / CRA Art. 13(6)', filePath, line: 1, detail: 'security.txt omits Contact: field.' });
    }
    if (!/^Expires:/im.test(rawText)) {
      findings.push({ code: 'CRA_SECURITY_TXT_MISSING_EXPIRES', severity: 'WARN', article: 'RFC 9116', filePath, line: 1, detail: 'security.txt omits Expires: ISO-8601 timestamp.' });
    }
    if (/^Contact:\s*http:\/\//im.test(rawText)) {
      findings.push({ code: 'CRA_SECURITY_TXT_INSECURE_HTTP', severity: 'HIGH', article: 'RFC 9116 / TLS', filePath, line: findLine(rawText, /^Contact:\s*http:\/\//i), detail: 'security.txt Contact uses plaintext http://.' });
    }
    return { findings };
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return { findings: [{ code: 'CRA_JSON_PARSE_ERROR', severity: 'HIGH', article: 'Schema', filePath, line: 1, detail: 'Invalid JSON syntax.' }] };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return { findings };

  if (parsed.bomFormat === 'CycloneDX' || lower.includes('cdx') || lower === 'bom.json') {
    if (!parsed.serialNumber || !/^urn:uuid:/i.test(String(parsed.serialNumber))) {
      findings.push({ code: 'CRA_SBOM_MISSING_SERIAL_UUID', severity: 'WARN', article: 'Annex I Part II', filePath, line: 1, detail: 'CycloneDX SBOM omits urn:uuid serialNumber.' });
    }
    if (!parsed.metadata?.timestamp) {
      findings.push({ code: 'CRA_SBOM_MISSING_TIMESTAMP', severity: 'WARN', article: 'Annex I Part II', filePath, line: findLine(rawText, /metadata/i), detail: 'SBOM metadata omits timestamp.' });
    }
    const comps = Array.isArray(parsed.components) ? parsed.components : [];
    if (comps.length === 0) {
      findings.push({ code: 'CRA_SBOM_EMPTY_COMPONENTS', severity: 'HIGH', article: 'Annex I Part II (1)', filePath, line: findLine(rawText, /components/i), detail: 'SBOM lists zero components.' });
    } else {
      const mp = comps.filter((c) => !c?.purl || !/^pkg:/i.test(String(c.purl))).length;
      const ms = comps.filter((c) => !c?.supplier?.name && !c?.publisher).length;
      const mh = comps.filter((c) => !Array.isArray(c?.hashes) || c.hashes.length === 0).length;
      const ml = comps.filter((c) => !Array.isArray(c?.licenses) || c.licenses.length === 0).length;
      if (mp > 0) findings.push({ code: 'CRA_SBOM_MISSING_PURL', severity: 'HIGH', article: 'Annex I Part II (1)', filePath, line: findLine(rawText, /components/i), detail: `${mp}/${comps.length} component(s) omit pkg: purl.` });
      if (ms > 0) findings.push({ code: 'CRA_SBOM_MISSING_SUPPLIER', severity: 'HIGH', article: 'Annex I Part II', filePath, line: findLine(rawText, /components/i), detail: `${ms}/${comps.length} component(s) omit supplier/publisher.` });
      if (mh > 0) findings.push({ code: 'CRA_SBOM_MISSING_INTEGRITY_HASH', severity: 'WARN', article: 'Annex I Part II (3)', filePath, line: findLine(rawText, /components/i), detail: `${mh}/${comps.length} component(s) omit cryptographic hashes.` });
      if (ml > 0) findings.push({ code: 'CRA_SBOM_MISSING_LICENSE', severity: 'WARN', article: 'Supply-Chain', filePath, line: findLine(rawText, /components/i), detail: `${ml}/${comps.length} component(s) omit SPDX licenses.` });
    }
  } else if (parsed.spdxVersion || lower.includes('spdx')) {
    const pkgs = Array.isArray(parsed.packages) ? parsed.packages : [];
    if (!parsed.SPDXID || !parsed.name) findings.push({ code: 'CRA_SPDX_MISSING_HEADER', severity: 'HIGH', article: 'SPDX 2.3', filePath, line: 1, detail: 'SPDX omits SPDXID or name.' });
    if (pkgs.length === 0) findings.push({ code: 'CRA_SBOM_EMPTY_COMPONENTS', severity: 'HIGH', article: 'Annex I Part II (1)', filePath, line: findLine(rawText, /packages/i), detail: 'SPDX contains zero packages.' });
    else {
      const ms = pkgs.filter((p) => !p?.supplier || /^NOASSERTION$/i.test(String(p.supplier))).length;
      const mv = pkgs.filter((p) => !p?.versionInfo).length;
      if (ms > 0) findings.push({ code: 'CRA_SBOM_MISSING_SUPPLIER', severity: 'HIGH', article: 'Annex I Part II', filePath, line: findLine(rawText, /packages/i), detail: `${ms}/${pkgs.length} SPDX package(s) omit supplier.` });
      if (mv > 0) findings.push({ code: 'CRA_SBOM_MISSING_VERSION', severity: 'HIGH', article: 'Annex I Part II (1)', filePath, line: findLine(rawText, /packages/i), detail: `${mv}/${pkgs.length} SPDX package(s) omit versionInfo.` });
    }
  }

  if (lower.includes('cra') || lower.includes('enisa') || parsed['x-eu-cra'] || parsed.euCra || parsed.earlyWarningSlaHours !== undefined || parsed.notificationSlaHours !== undefined) {
    const m = parsed['x-eu-cra'] || parsed.euCra || parsed;
    const early = Number(m.earlyWarningSlaHours ?? m.early_warning_sla_hours ?? NaN);
    const notif = Number(m.notificationSlaHours ?? m.notification_sla_hours ?? NaN);
    const fin = Number(m.finalVulnReportDays ?? m.final_vuln_report_days ?? NaN);
    if (!Number.isFinite(early) || early > 24 || early <= 0) findings.push({ code: 'CRA_ART14_24H_EARLY_WARNING_BREACH', severity: 'CRITICAL', article: 'Art. 14(2)(a)', filePath, line: findLine(rawText, /early|24/i), detail: 'Missing or >24h early-warning SLA (in force since 2026-09-11).' });
    if (!Number.isFinite(notif) || notif > 72 || notif <= 0) findings.push({ code: 'CRA_ART14_72H_NOTIFICATION_BREACH', severity: 'CRITICAL', article: 'Art. 14(2)(b)', filePath, line: findLine(rawText, /notification|72/i), detail: 'Missing or >72h detailed notification SLA.' });
    if (!Number.isFinite(fin) || fin > 14 || fin <= 0) findings.push({ code: 'CRA_ART14_14D_FINAL_REPORT_BREACH', severity: 'HIGH', article: 'Art. 14(2)(c)', filePath, line: findLine(rawText, /final/i), detail: 'Missing or >14-day final report SLA.' });
    if (!m.enisaSrpContact && !m.securityContact) findings.push({ code: 'CRA_ART14_MISSING_ENISA_CONTACT', severity: 'HIGH', article: 'Art. 14(1)', filePath, line: 1, detail: 'Missing enisaSrpContact / securityContact.' });
    if (!m.supportEndDate && !m.support_end_date) findings.push({ code: 'CRA_ANNEX1_MISSING_SUPPORT_END_DATE', severity: 'WARN', article: 'Art. 13(19)', filePath, line: 1, detail: 'Missing security support end date.' });
  }

  return { findings };
}

function walkWorkspace(rootDir, maxDepth = 3, depth = 0, out = []) {
  if (!rootDir || depth > maxDepth || !fs.existsSync(rootDir)) return out;
  let entries = [];
  try { entries = fs.readdirSync(rootDir, { withFileTypes: true }); } catch { return out; }
  for (const ent of entries) {
    if (['node_modules', '.git', 'dist', 'build', '.venv'].includes(ent.name)) continue;
    const full = path.join(rootDir, ent.name);
    if (ent.isDirectory()) walkWorkspace(full, maxDepth, depth + 1, out);
    else if (ent.isFile() && isSupportedFile(full)) out.push(full);
  }
  return out;
}

function summarizeAudit(scannedFiles, findings) {
  return {
    standard: 'EU Cyber Resilience Act (Regulation (EU) 2024/2847)',
    art14EffectiveDate: '2026-09-11',
    fullComplianceDate: '2027-12-11',
    disclaimer: TECHNICAL_DISCLAIMER,
    scannedFiles,
    findings,
    metrics: {
      criticalCount: findings.filter((f) => f.severity === 'CRITICAL').length,
      highCount: findings.filter((f) => f.severity === 'HIGH').length,
      warnCount: findings.filter((f) => f.severity === 'WARN').length,
    },
  };
}

function scanWorkspace(rootDir) {
  const files = walkWorkspace(rootDir);
  const findings = [];
  for (const fp of files) {
    try { findings.push(...scanFileContent(fp, fs.readFileSync(fp, 'utf8')).findings); } catch {}
  }
  return summarizeAudit(files, findings);
}

function buildSarifReport(audit, rootDir = '') {
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'EU CRA 2026/2027 SBOM & Art. 14 ENISA Linter', version: require('../package.json').version, informationUri: WEB_KIT_URL } },
      results: (audit.findings || []).map((f) => ({
        ruleId: f.code,
        level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning',
        message: { text: `[${f.article}] ${f.detail}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: rootDir && f.filePath ? path.relative(rootDir, f.filePath).replace(/\\/g, '/') : f.filePath || 'workspace' }, region: { startLine: Math.max(1, Number(f.line || 1)) } } }],
      })),
    }],
  };
}

function buildMarkdownReport(audit) {
  const m = audit.metrics;
  const rows = (audit.findings || []).map((f) => `| ${f.severity} | \`${f.code}\` | ${f.article} | ${path.basename(f.filePath || 'workspace')}:${f.line || 1} | ${f.detail} |`);
  return [
    '# EU CRA 2026/2027 SBOM & Art. 14 Preflight Report',
    '',
    `- **Art. 14 Reporting Effective**: ${audit.art14EffectiveDate} | **Full Compliance**: ${audit.fullComplianceDate}`,
    `- **Findings**: ${m.criticalCount} CRITICAL | ${m.highCount} HIGH | ${m.warnCount} WARN`,
    '',
    rows.length === 0 ? 'No CRA SBOM or Art. 14 issues detected locally.' : ['| Severity | Rule | Article | Location | Detail |', '| :--- | :--- | :--- | :--- | :--- |', ...rows].join('\n'),
    '',
    `> ${TECHNICAL_DISCLAIMER}`,
    '',
    `- **SBOM Kit**: ${WEB_KIT_URL}`,
    `- **Art. 14 24h Generator**: ${WEB_ART14_URL}`,
    `- **30-Day Solo Pass ($9 one-time, zero auto-renew)**: ${CREEM_SOLO_PASS_9_URL}`,
    `- **90-Day Team Pass ($49 one-time, 15,000 calls, zero auto-renew)**: ${CREEM_TEAM_PASS_49_URL}`,
    `- **Claim Key**: ${KEY_CLAIM_URL}`,
    '',
  ].join('\n');
}

module.exports = {
  HOSTED_GATEWAY_MCP_URL, KEY_CLAIM_URL, KEY_CLAIM_API_URL, CREEM_SOLO_PASS_9_URL, CREEM_TEAM_PASS_49_URL,
  WEB_KIT_URL, WEB_ART14_URL, TECHNICAL_DISCLAIMER, MANAGER_EXPENSE_NOTE,
  isSupportedFile, extractCheckoutId, formatAllowance, scanFileContent, scanWorkspace, summarizeAudit, buildSarifReport, buildMarkdownReport,
};
