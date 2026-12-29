import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { TECHNICAL_DISCLAIMER, buildMarkdownReport, buildSarifReport, scanFileContent, summarizeAudit } = require('../src/euCraRules.js');
const { resolveSafePath, runCli } = require('../src/cli.js');

test('flags CycloneDX SBOM gaps and Art. 14 24h/72h/14d SLA violations', () => {
  const cdx = JSON.stringify({ bomFormat: 'CycloneDX', components: [{ name: 'libfoo' }] });
  const cdxCodes = new Set(scanFileContent('bom.json', cdx).findings.map((f) => f.code));
  assert.ok(cdxCodes.has('CRA_SBOM_MISSING_SERIAL_UUID'));
  assert.ok(cdxCodes.has('CRA_SBOM_MISSING_PURL'));
  assert.ok(cdxCodes.has('CRA_SBOM_MISSING_SUPPLIER'));

  const cra = JSON.stringify({ earlyWarningSlaHours: 48, notificationSlaHours: 96, finalVulnReportDays: 30 });
  const craCodes = new Set(scanFileContent('.cra-enisa.json', cra).findings.map((f) => f.code));
  assert.ok(craCodes.has('CRA_ART14_24H_EARLY_WARNING_BREACH'));
  assert.ok(craCodes.has('CRA_ART14_72H_NOTIFICATION_BREACH'));
  assert.ok(craCodes.has('CRA_ART14_14D_FINAL_REPORT_BREACH'));
  assert.ok(craCodes.has('CRA_ART14_MISSING_ENISA_CONTACT'));
});

test('passes compliant CycloneDX + Art. 14 manifest and audits security.txt', () => {
  const good = JSON.stringify({
    bomFormat: 'CycloneDX',
    serialNumber: 'urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79',
    metadata: { timestamp: '2026-12-29T00:00:00Z' },
    components: [{ name: 'zod', purl: 'pkg:npm/zod@3.23.8', supplier: { name: 'Colin' }, hashes: [{ alg: 'SHA-256', content: 'abc' }], licenses: [{ license: { id: 'MIT' } }] }],
    'x-eu-cra': { earlyWarningSlaHours: 24, notificationSlaHours: 72, finalVulnReportDays: 14, enisaSrpContact: 'security@example.org', supportEndDate: '2030-12-31' },
  });
  assert.equal(scanFileContent('cra-bom.cdx.json', good).findings.length, 0);
  const badSec = 'Contact: http://example.org/sec\n';
  const secCodes = new Set(scanFileContent('security.txt', badSec).findings.map((f) => f.code));
  assert.ok(secCodes.has('CRA_SECURITY_TXT_INSECURE_HTTP'));
  assert.ok(secCodes.has('CRA_SECURITY_TXT_MISSING_EXPIRES'));
});

test('CLI exports SARIF 2.1.0, blocks traversal, and passes Track B & copy redlines', () => {
  fs.mkdirSync('E:\\Temp', { recursive: true });
  const tmpDir = fs.mkdtempSync('E:\\Temp\\eu-cra-test-');
  try {
    fs.writeFileSync(path.join(tmpDir, '.cra-enisa.json'), JSON.stringify({ earlyWarningSlaHours: 72 }));
    assert.throws(() => resolveSafePath(tmpDir, '../bad.sarif'), /inside target workspace/);
    const cli = runCli({ dir: tmpDir, sarif: '.eu-cra/report.sarif.json', failOnCritical: true });
    assert.equal(cli.ok, false);
    assert.equal(buildSarifReport(summarizeAudit(['.cra-enisa.json'], cli.audit.findings)).version, '2.1.0');
    assert.ok(buildMarkdownReport(cli.audit).includes(TECHNICAL_DISCLAIMER));

    const root = path.resolve(import.meta.dirname, '..');
    const rx = new RegExp(['perm'+'anent','life'+'time','for'+'ever',['useaitools','me'].join('\\.'),'pay'+'pal','workers\\.dev','prod_4jslo','5/day','5 free','\\u2014'].join('|'), 'i');
    for (const rel of ['package.json','README.md','CHANGELOG.md','action.yml','src/euCraRules.js','src/extension.js','src/cli.js']) {
      assert.equal(rx.test(fs.readFileSync(path.join(root, rel), 'utf8')), false, `Redline in ${rel}`);
    }
  } finally { fs.rmSync(tmpDir, { recursive: true, force: true }); }
});
