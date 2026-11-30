import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { executeTool } from '../src/mcpServer.mjs';

const spec = (reference) => JSON.stringify({
  openapi: '3.1.0',
  paths: {
    '/test': {
      get: {
        responses: {
          '200': {
            description: 'OK',
            content: { 'application/json': { schema: { $ref: reference } } },
          },
        },
      },
    },
  },
});

test('MCP gate blocks unresolved inputs even when the score threshold and severity rules are relaxed', async () => {
  const baseSpec = spec('./old.json');
  const headSpec = spec('./new.json');
  const report = await executeTool('validate_contract_backward_compat', {
    baseSpec, headSpec, strictMobileGate: false, minCompatibilityScore: 0,
  });
  assert.equal(report.gateVerdict, 'MANUAL_REVIEW');
  assert.equal(report.compatibilityScore, null);
  assert.equal(report.passed, false);
  assert.equal(report.exitCode, 2);

  const diff = await executeTool('diff_openapi_breaking_changes', { baseSpec, headSpec });
  assert.equal(diff.verdict, 'INCONCLUSIVE');
  assert.equal(diff.requiresManualReview, true);
  assert.equal(diff.reviewIssues.length, 2);
});

test('normal CLI and GitHub Action entry points fail closed on unresolved references', (t) => {
  const temp = mkdtempSync(join(tmpdir(), 'apishield-references-'));
  t.after(() => rmSync(temp, { recursive: true, force: true }));
  const baseFile = join(temp, 'base.json');
  const headFile = join(temp, 'head.json');
  writeFileSync(baseFile, spec('./old.json'));
  writeFileSync(headFile, spec('./new.json'));

  const cli = spawnSync(process.execPath, [
    fileURLToPath(new URL('../bin/apishield-mcp.mjs', import.meta.url)), '--base', baseFile, '--head', headFile, '--json',
  ], { encoding: 'utf8' });
  assert.equal(cli.status, 2, cli.stderr);
  assert.equal(JSON.parse(cli.stdout).status, 'MANUAL_REVIEW');

  const action = spawnSync(process.execPath, [
    fileURLToPath(new URL('../bin/github-action.mjs', import.meta.url)),
  ], {
    cwd: temp,
    encoding: 'utf8',
    env: {
      ...process.env,
      'INPUT_BASE-FILE': baseFile,
      'INPUT_HEAD-FILE': headFile,
      'INPUT_MIN-COMPATIBILITY-SCORE': '0',
    },
  });
  assert.equal(action.status, 1, action.stderr);
  assert.match(action.stdout, /INCONCLUSIVE/);
  assert.match(action.stdout, /MANUAL_REVIEW/);
  assert.doesNotMatch(action.stdout, /Score=100/);
});
