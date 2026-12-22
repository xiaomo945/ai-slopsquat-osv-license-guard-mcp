#!/usr/bin/env node
/**
 * Zero-config npx CLI for ai-slopsquat-osv-license-guard-mcp.
 * Free local scan prints high-risk summary; --license-key=<CREEM_KEY> unlocks
 * CI/CD auto-blocking (--ci-fail), SARIF 2.1.0 export (--sarif), and JSON export (--json)
 * via live #149 Creem Native License Key verification.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { executeGuardAudit } from '../src/guardOrchestrator.mjs';

export const GATEWAY_VERIFY_URL =
  'https://ai-slopsquat-osv-license-guard-mcp-gateway.f76560453.workers.dev/mcp';
export const PRO_CHECKOUT_URL =
  'https://www.creem.io/product/prod_5URYAdZtLKAVcd9Dsu6i2e';

export function parseCliArgs(argv) {
  const positional = [];
  const flags = {
    licenseKey: process.env.SLOPSQUAT_LICENSE_KEY || '',
    sarif: '',
    json: false,
    ciFail: false,
    minAgeDays: 14,
    policyBlock: '',
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') flags.help = true;
    else if (arg === '-v' || arg === '--version') flags.version = true;
    else if (arg === '--json') flags.json = true;
    else if (arg === '--ci-fail') flags.ciFail = true;
    else if (arg.startsWith('--license-key=')) flags.licenseKey = arg.slice('--license-key='.length).trim();
    else if (arg === '--license-key' && argv[i + 1]) flags.licenseKey = String(argv[++i]).trim();
    else if (arg.startsWith('--sarif=')) flags.sarif = arg.slice('--sarif='.length).trim();
    else if (arg === '--sarif') flags.sarif = argv[i + 1] && !argv[i + 1].startsWith('-') ? argv[++i] : 'slopsquat-guard.sarif.json';
    else if (arg.startsWith('--min-age-days=')) flags.minAgeDays = Number(arg.slice('--min-age-days='.length)) || 14;
    else if (arg.startsWith('--policy-block=')) flags.policyBlock = arg.slice('--policy-block='.length).trim();
    else if (!arg.startsWith('-')) positional.push(arg);
  }
  return { command: positional[0] || 'scan', target: positional[1] || '.', flags };
}

export async function verifyCreemLicenseKey(
  licenseKey,
  { gatewayUrl = GATEWAY_VERIFY_URL, fetchImpl = fetch } = {},
) {
  const key = String(licenseKey || '').trim();
  if (!key) return { valid: false, reason: 'EMPTY_KEY' };
  try {
    const res = await fetchImpl(gatewayUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${key}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    if (res.status === 200) {
      return {
        valid: true,
        tier: res.headers.get('x-plan-tier') || 'pro',
        limit: res.headers.get('x-ratelimit-limit') || '',
      };
    }
    const errBody = await res.json().catch(() => ({}));
    return { valid: false, reason: errBody?.error || `HTTP_${res.status}` };
  } catch (err) {
    return { valid: false, reason: `NETWORK_ERROR:${err.message}` };
  }
}

export function discoverManifests(targetPath) {
  const resolved = path.resolve(targetPath || '.');
  const manifests = [];
  if (!fs.existsSync(resolved)) {
    throw new Error(`Target path does not exist: ${resolved}`);
  }
  const stat = fs.statSync(resolved);
  if (stat.isFile()) {
    const name = path.basename(resolved).toLowerCase();
    manifests.push({
      file: resolved,
      ecosystem: name.endsWith('.json') ? 'npm' : 'pypi',
      rawManifestText: fs.readFileSync(resolved, 'utf8'),
    });
    return manifests;
  }

  for (const [filename, eco] of [
    ['package.json', 'npm'],
    ['requirements.txt', 'pypi'],
  ]) {
    const full = path.join(resolved, filename);
    if (fs.existsSync(full) && fs.statSync(full).isFile()) {
      manifests.push({
        file: full,
        ecosystem: eco,
        rawManifestText: fs.readFileSync(full, 'utf8'),
      });
    }
  }
  return manifests;
}

export function buildSarifReport(auditResult, targetFile = 'package.json') {
  const findings = Array.isArray(auditResult?.findings) ? auditResult.findings : [];
  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'slopsquat-guard',
            version: '1.1.0',
            informationUri: 'https://github.com/xiaomo945/ai-slopsquat-osv-license-guard-mcp',
          },
        },
        results: findings.map((f) => ({
          ruleId: f.code || 'SLOPSQUAT_GUARD_FINDING',
          level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning',
          message: { text: `${f.pkg}: ${f.detail}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: path.basename(targetFile) },
              },
            },
          ],
        })),
      },
    ],
  };
}

export async function runCli(argv, { fetchImpl = fetch, stdout = console.log, stderr = console.error } = {}) {
  const { command, target, flags } = parseCliArgs(argv);

  if (flags.version) {
    stdout('slopsquat-guard v1.1.0');
    return 0;
  }

  if (flags.help || (command !== 'scan' && command !== 'help')) {
    stdout(`slopsquat-guard v1.1.0 - AI Phantom Package, OSV CVE & Copyleft License Scanner

Usage:
  npx github:xiaomo945/ai-slopsquat-osv-license-guard-mcp scan [dir|file] [options]

Options:
  --license-key=<KEY>       Creem Pro License Key (unlocks --ci-fail, --sarif, --json, --policy-block)
  --ci-fail                 [Pro] Exit with code 1 when high-risk findings are detected
  --sarif [file]            [Pro] Write SARIF 2.1.0 JSON for GitHub Code Scanning
  --json                    [Pro] Print full machine-readable JSON audit report
  --min-age-days=<N>        Slopsquatting package age threshold in days (default: 14)
  --policy-block=<LIST>     [Pro] Comma-separated blocked SPDX licenses (default: GPL-3.0,AGPL-3.0,SSPL-1.0)
`);
    return 0;
  }

  let isPro = false;
  let proTier = '';
  const requestedProFeature = Boolean(flags.ciFail || flags.sarif || flags.json || flags.policyBlock);

  if (flags.licenseKey) {
    const ver = await verifyCreemLicenseKey(flags.licenseKey, { fetchImpl });
    if (ver.valid) {
      isPro = true;
      proTier = ver.tier;
    } else {
      stderr(`[slopsquat-guard] License key rejected (${ver.reason}). Running in Free mode.`);
    }
  }

  const manifests = discoverManifests(target);
  if (manifests.length === 0) {
    stderr(`[slopsquat-guard] No package.json or requirements.txt found in ${path.resolve(target)}.`);
    return 0;
  }

  const blockCopyleftLicenses =
    isPro && flags.policyBlock
      ? flags.policyBlock.split(',').map((s) => s.trim()).filter(Boolean)
      : undefined;

  const reports = [];
  for (const m of manifests) {
    const res = await executeGuardAudit(
      {
        ecosystem: m.ecosystem,
        rawManifestText: m.rawManifestText,
        minPackageAgeDays: flags.minAgeDays,
        blockCopyleftLicenses,
      },
      { fetchImpl },
    );
    reports.push({ file: m.file, ecosystem: m.ecosystem, ...res });
  }

  const allFindings = reports.flatMap((r) => r.findings || []);
  const totalChecked = reports.reduce((s, r) => s + (r.totalChecked || 0), 0);
  const hasBlock = reports.some((r) => r.verdict === 'BLOCK');

  if (isPro && flags.sarif) {
    const sarifObj = buildSarifReport({ findings: allFindings }, manifests[0].file);
    fs.writeFileSync(path.resolve(flags.sarif), JSON.stringify(sarifObj, null, 2), 'utf8');
  }

  if (isPro && flags.json) {
    stdout(JSON.stringify({ ok: !hasBlock, tier: proTier, totalChecked, findings: allFindings, reports }, null, 2));
  } else {
    stdout(`\n[slopsquat-guard] Scanned ${totalChecked} package(s) across ${manifests.length} manifest(s) | Verdict: ${hasBlock ? 'BLOCK' : 'PASS'}${isPro ? ` [PRO:${proTier}]` : ' [FREE]'}`);
    if (allFindings.length === 0) {
      stdout('  All checked dependencies passed registry existence, age, OSV CVE, and license checks.');
    } else {
      for (const f of allFindings.slice(0, isPro ? allFindings.length : 10)) {
        stdout(`  - [${f.severity}] ${f.code} (${f.pkg}): ${f.detail}`);
      }
      if (!isPro && allFindings.length > 10) {
        stdout(`  ... and ${allFindings.length - 10} more finding(s).`);
      }
    }
    if (isPro && flags.sarif) {
      stdout(`  SARIF 2.1.0 report written to: ${path.resolve(flags.sarif)}`);
    }
    if (!isPro) {
      if (requestedProFeature) {
        stdout('  Note: --ci-fail, --sarif, --json, and --policy-block require an active Pro License Key.');
      }
      stdout(`Want CI/CD auto-blocking, SARIF export & team policy? Get a Pro License ($19-$49/mo) -> ${PRO_CHECKOUT_URL}`);
    }
  }

  return isPro && flags.ciFail && hasBlock ? 1 : 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const code = await runCli(process.argv.slice(2));
  process.exit(code);
}
