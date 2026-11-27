'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseLockfile,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/lockview');
const { LockfileViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const SAMPLES = path.join(__dirname, '..', 'samples');

describe('pnpm & Yarn Lockfile Auditor parser', () => {
  it('parses pnpm-lock.yaml with duplicates, workspaces and HTTP registry errors', () => {
    const buf = fs.readFileSync(path.join(SAMPLES, 'pnpm-lock.yaml'));
    const parsed = parseLockfile(buf, 'pnpm-lock.yaml');
    assert.equal(parsed.meta.format, 'pnpm');
    assert.equal(parsed.meta.lockVersion, '9.0');
    assert.equal(parsed.stats.packageCount, 5);
    assert.equal(parsed.stats.duplicateCount, 1);
    assert.equal(parsed.duplicates[0].name, 'zod');
    assert.deepEqual(parsed.duplicates[0].versions, ['3.22.4', '3.23.8']);
    assert.equal(parsed.stats.workspaceCount, 2);
    assert.ok(parsed.stats.findingErrors >= 1);
    assert.ok(parsed.findings.some((f) => f.rule === 'insecure-http-registry'));
    assert.ok(parsed.findings.some((f) => f.rule === 'missing-integrity-hash'));
  });

  it('parses yarn.lock v1 with duplicates and scoped packages', () => {
    const buf = fs.readFileSync(path.join(SAMPLES, 'yarn.lock'));
    const parsed = parseLockfile(buf, 'yarn.lock');
    assert.equal(parsed.meta.format, 'Yarn');
    assert.equal(parsed.stats.packageCount, 4);
    assert.equal(parsed.stats.duplicateCount, 1);
    assert.equal(parsed.duplicates[0].name, 'chalk');
    assert.equal(parsed.stats.findingErrors, 0);
  });

  it('parses bun.lock JSONC with comments and trailing commas', () => {
    const buf = fs.readFileSync(path.join(SAMPLES, 'bun.lock'));
    const parsed = parseLockfile(buf, 'bun.lock');
    assert.equal(parsed.meta.format, 'Bun');
    assert.equal(parsed.stats.packageCount, 2);
    assert.equal(parsed.stats.workspaceCount, 1);
    assert.equal(parsed.stats.findingErrors, 0);
  });

  it('produces zero findings for clean pnpm-lock.yaml', () => {
    const buf = fs.readFileSync(path.join(SAMPLES, 'clean.pnpm-lock.yaml'));
    const parsed = parseLockfile(buf, 'clean.pnpm-lock.yaml');
    assert.equal(parsed.stats.findingErrors, 0);
    assert.equal(parsed.stats.findingWarnings, 0);
    assert.equal(parsed.stats.duplicateCount, 0);
  });

  it('filters and paginates via LockfileViewModel', () => {
    const buf = fs.readFileSync(path.join(SAMPLES, 'pnpm-lock.yaml'));
    const parsed = parseLockfile(buf, 'pnpm-lock.yaml');
    const vm = new LockfileViewModel(parsed, 'pnpm-lock.yaml', buf.length);
    assert.equal(vm.totalCount(), 5);
    assert.equal(vm.setFilter({ kind: 'duplicate' }), 2);
    assert.equal(vm.setFilter({ text: 'legacy-internal' }), 1);
    assert.equal(vm.rows(0, 10)[0].name, 'legacy-internal');
    assert.ok(vm.detail(1).attrs.length >= 5);
  });

  it('builds Markdown audit, diff, CSV and Markdown inventory', () => {
    const p1 = parseLockfile(fs.readFileSync(path.join(SAMPLES, 'pnpm-lock.yaml')), 'pnpm-lock.yaml');
    const p2 = parseLockfile(fs.readFileSync(path.join(SAMPLES, 'clean.pnpm-lock.yaml')), 'clean.pnpm-lock.yaml');
    const audit = buildAuditMarkdown([{ fileName: 'pnpm-lock.yaml', parsed: p1 }]);
    assert.ok(audit.includes('Duplicate Package Versions'));
    assert.ok(audit.includes('insecure-http-registry'));
    const diff = buildDiffMarkdown('pnpm-lock.yaml', p1, 'clean.pnpm-lock.yaml', p2);
    assert.ok(diff.includes('Version Changes'));
    assert.ok(diff.includes('Removed Packages'));
    const csv = buildInventoryCsv(p1);
    assert.ok(csv.startsWith('line,package,version,registry,integrity_alg,duplicate,errors,warnings'));
    const invMd = buildInventoryMarkdown(p1, 'pnpm-lock.yaml');
    assert.ok(invMd.includes('# Package Inventory: pnpm-lock.yaml'));
  });

  it('enforces strict CSP in webview HTML', () => {
    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 's.js', styleUri: 's.css', title: 'pnpm-lock.yaml', nonce: 'abc' });
    assert.ok(html.includes(csp('vscode-webview://x', 'abc')));
    assert.ok(html.includes("default-src 'none'"));
  });
});
