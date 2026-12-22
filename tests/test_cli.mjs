import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildSarifReport, runCli } from '../bin/cli.mjs';

test('slopsquat-guard CLI scans local package.json, prints high-risk findings, and shows Creem upgrade line on Free', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'slopsquat-cli-'));
  fs.writeFileSync(
    path.join(tmpDir, 'package.json'),
    JSON.stringify({ dependencies: { 'ai-phantom-pkg-404': '1.0.0' } }),
    'utf8',
  );

  const outLines = [];
  const mockFetch = async (url) => {
    if (String(url).includes('registry.npmjs.org/ai-phantom-pkg-404')) {
      return new Response('Not Found', { status: 404 });
    }
    if (String(url).includes('api.osv.dev')) {
      return new Response(JSON.stringify({ results: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    return new Response('Not Found', { status: 404 });
  };

  const exitCode = await runCli(['scan', tmpDir, '--ci-fail'], {
    fetchImpl: mockFetch,
    stdout: (m) => outLines.push(String(m)),
    stderr: () => {},
  });

  // Free mode does not block CI (exits 0) and prints upgrade prompt
  assert.equal(exitCode, 0);
  const fullOut = outLines.join('\n');
  assert.match(fullOut, /PHANTOM_PACKAGE_404/);
  assert.match(fullOut, /https:\/\/www\.creem\.io\/product\/prod_5URYAdZtLKAVcd9Dsu6i2e/);

  // Pro mode via Creem native key unlocks --ci-fail (exits 1) and --sarif export
  const sarifPath = path.join(tmpDir, 'out.sarif.json');
  const proLines = [];
  const proFetch = async (url, init) => {
    if (String(url).includes('ai-slopsquat-osv-license-guard-mcp-gateway')) {
      assert.equal(init.headers.authorization, 'Bearer CREEM-PRO-TEST-KEY');
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { tools: [] } }), {
        status: 200,
        headers: { 'content-type': 'application/json', 'x-plan-tier': 'pro' },
      });
    }
    return mockFetch(url);
  };

  const proExit = await runCli(
    ['scan', tmpDir, '--license-key=CREEM-PRO-TEST-KEY', '--ci-fail', `--sarif=${sarifPath}`],
    {
      fetchImpl: proFetch,
      stdout: (m) => proLines.push(String(m)),
      stderr: () => {},
    },
  );
  assert.equal(proExit, 1);
  assert.ok(fs.existsSync(sarifPath));
  const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results[0].ruleId, 'PHANTOM_PACKAGE_404');

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('buildSarifReport emits valid SARIF 2.1.0 structure', () => {
  const sarif = buildSarifReport({
    findings: [{ code: 'OSV_CVE_FOUND', severity: 'HIGH', pkg: 'lodash@4.17.15', detail: 'CVE found' }],
  });
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results[0].level, 'error');
});
