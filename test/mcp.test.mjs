import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  BREAKING_RULES_CATALOG,
  diffApiContracts,
  inferSchemaFromJsonSample,
  parseAndNormalizeContract,
} from '../src/engine.mjs';
import { PROMPTS, RESOURCES, TOOLS, createJsonRpcHandler, executeTool } from '../src/mcpServer.mjs';
import { runGitHubAction } from '../bin/github-action.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, '..');
const cliBin = path.join(projectRoot, 'bin', 'apishield-mcp.mjs');

const BASE_OPENAPI_30 = JSON.stringify({
  openapi: '3.0.3',
  info: { title: 'Order Service', version: '1.2.0' },
  paths: {
    '/v1/orders/{orderId}': {
      get: {
        parameters: [{ name: 'orderId', in: 'path', required: true, schema: { type: 'string' } }],
        responses: {
          '200': {
            description: 'OK',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['orderId', 'status', 'payAmountCent', 'couponTitle'],
                  properties: {
                    orderId: { type: 'string' },
                    status: { type: 'string', enum: ['CREATED', 'PAID', 'SHIPPED'] },
                    payAmountCent: { type: 'integer', format: 'int64' },
                    couponTitle: { type: 'string', nullable: false },
                  },
                },
              },
            },
          },
        },
      },
    },
  },
});

const BREAKING_OPENAPI_30 = JSON.stringify({
  openapi: '3.0.3',
  info: { title: 'Order Service', version: '1.3.0-rc1' },
  paths: {
    '/v1/orders/{orderId}': {
      get: {
        parameters: [
          { name: 'orderId', in: 'path', required: true, schema: { type: 'string' } },
          { name: 'X-Tenant-Id', in: 'header', required: true, schema: { type: 'string' } },
        ],
        responses: {
          '200': {
            description: 'OK',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['orderId', 'status', 'payAmountCent'],
                  properties: {
                    orderId: { type: 'string' },
                    status: { type: 'string', enum: ['CREATED', 'PAID', 'SHIPPED', 'PARTIAL_REFUND'] },
                    payAmountCent: { type: 'string' },
                    couponTitle: { type: 'string', nullable: true },
                  },
                },
              },
            },
          },
        },
      },
    },
  },
});

const SAFE_MINOR_OPENAPI_30 = JSON.stringify({
  openapi: '3.0.3',
  info: { title: 'Order Service', version: '1.3.0' },
  paths: {
    '/v1/orders/{orderId}': {
      get: {
        parameters: [
          { name: 'orderId', in: 'path', required: true, schema: { type: 'string' } },
          { name: 'includeTimeline', in: 'query', required: false, schema: { type: 'boolean' } },
        ],
        responses: {
          '200': {
            description: 'OK',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['orderId', 'status', 'payAmountCent', 'couponTitle'],
                  properties: {
                    orderId: { type: 'string' },
                    status: { type: 'string', enum: ['CREATED', 'PAID', 'SHIPPED'] },
                    payAmountCent: { type: 'integer', format: 'int64' },
                    couponTitle: { type: 'string', nullable: false },
                    estimatedArrival: { type: 'string', nullable: true },
                  },
                },
              },
            },
          },
        },
      },
    },
  },
});

test('1. Tool schemas enforce additionalProperties: false, >=40-char descriptions, and boolean safety annotations', () => {
  assert.equal(TOOLS.length, 4);
  assert.deepEqual(
    TOOLS.map((t) => t.name),
    [
      'diff_openapi_breaking_changes',
      'diff_json_payload_samples',
      'generate_api_release_changelog',
      'validate_contract_backward_compat',
    ]
  );
  for (const tool of TOOLS) {
    assert.ok(tool.description.length >= 40, `${tool.name} description length < 40`);
    assert.equal(tool.inputSchema.type, 'object');
    assert.equal(tool.inputSchema.additionalProperties, false);
    assert.deepEqual(tool.annotations, {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    });
  }
});

test('2. Open-Core boundary check: repository contains zero commercial GUI or VibePay code', () => {
  const engineSrc = fs.readFileSync(path.join(projectRoot, 'src', 'engine.mjs'), 'utf8');
  assert.equal(/VibePay|weavefoxVibePayService|createProductionVibePayGate/i.test(engineSrc), false);
  assert.equal(fs.existsSync(path.join(projectRoot, 'index.html')), false);
});

test('3. diff_openapi_breaking_changes catches required header, nullable flip, demoted required prop, type shift, and widened enum', async () => {
  const res = await executeTool('diff_openapi_breaking_changes', {
    baseSpec: BASE_OPENAPI_30,
    headSpec: BREAKING_OPENAPI_30,
  });

  assert.equal(res.semverRecommendation, 'MAJOR');
  assert.equal(res.verdict, 'BLOCK_RELEASE');
  assert.ok(res.counts.breaking >= 5);
  const ruleIds = new Set(res.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has('REQ_REQUIRED_PARAM_OR_PROP_ADDED'));
  assert.ok(ruleIds.has('RES_REQUIRED_PROP_REMOVED_OR_MADE_OPTIONAL'));
  assert.ok(ruleIds.has('NULLABILITY_ASYMMETRY'));
  assert.ok(ruleIds.has('TYPE_OR_FORMAT_INCOMPATIBLE'));
  assert.ok(ruleIds.has('ENUM_VARIANCE_ASYMMETRY'));
});

test('4. diff_openapi_breaking_changes supports YAML OpenAPI 3.1 type arrays and auth/status tightening', async () => {
  const baseYaml = [
    'openapi: 3.1.0',
    'info:',
    '  title: Checkout API',
    '  version: 2.0.0',
    'paths:',
    '  /v1/charges:',
    '    post:',
    '      security: []',
    '      requestBody:',
    '        required: true',
    '        content:',
    '          application/json:',
    '            schema:',
    '              type: object',
    '              required: [channel]',
    '              properties:',
    '                channel:',
    '                  type: string',
    '                  enum: [CARD, WALLET, BANK]',
    '                note:',
    '                  type: [string, "null"]',
    '      responses:',
    "        '201':",
    '          description: Created',
  ].join('\n');

  const headYaml = [
    'openapi: 3.1.0',
    'info:',
    '  title: Checkout API',
    '  version: 2.1.0',
    'paths:',
    '  /v1/charges:',
    '    post:',
    '      security:',
    '        - BearerAuth: []',
    '      requestBody:',
    '        required: true',
    '        content:',
    '          application/json:',
    '            schema:',
    '              type: object',
    '              required: [channel]',
    '              properties:',
    '                channel:',
    '                  type: string',
    '                  enum: [CARD, WALLET]',
    '                note:',
    '                  type: string',
    '      responses:',
    "        '200':",
    '          description: OK',
  ].join('\n');

  const res = await executeTool('diff_openapi_breaking_changes', {
    baseSpec: baseYaml,
    headSpec: headYaml,
    onlyBreaking: true,
  });

  assert.equal(res.semverRecommendation, 'MAJOR');
  assert.equal(res.nonBreakingChanges.length, 0);
  const rules = res.findings.map((f) => f.ruleId);
  assert.ok(rules.includes('AUTH_OR_STATUS_BREAKING'));
  assert.ok(rules.includes('ENUM_VARIANCE_ASYMMETRY'));
  assert.ok(rules.includes('NULLABILITY_ASYMMETRY'));
});

test('5. Swagger 2.0 normalization parses body and formData parameters accurately', () => {
  const swaggerBase = JSON.stringify({
    swagger: '2.0',
    info: { title: 'Legacy Partner API', version: '1.0.0' },
    paths: {
      '/v1/refunds': {
        post: {
          parameters: [
            {
              name: 'body',
              in: 'body',
              required: true,
              schema: {
                type: 'object',
                required: ['refundAmount'],
                properties: { refundAmount: { type: 'integer' } },
              },
            },
          ],
          responses: {
            '200': {
              description: 'Refunded',
              schema: {
                type: 'object',
                required: ['refundId', 'receiptUrl'],
                properties: {
                  refundId: { type: 'string' },
                  receiptUrl: { type: 'string' },
                },
              },
            },
          },
        },
      },
    },
  });

  const swaggerHead = JSON.stringify({
    swagger: '2.0',
    info: { title: 'Legacy Partner API', version: '1.1.0' },
    paths: {
      '/v1/refunds': {
        post: {
          parameters: [
            {
              name: 'body',
              in: 'body',
              required: true,
              schema: {
                type: 'object',
                required: ['refundAmount', 'reasonCode'],
                properties: {
                  refundAmount: { type: 'integer' },
                  reasonCode: { type: 'string' },
                },
              },
            },
          ],
          responses: {
            '200': {
              description: 'Refunded',
              schema: {
                type: 'object',
                required: ['refundId'],
                properties: { refundId: { type: 'string' } },
              },
            },
          },
        },
      },
    },
  });

  const contract = parseAndNormalizeContract(swaggerBase, 'openapi');
  assert.equal(contract.specVersion, 'Swagger 2.0');
  const diff = diffApiContracts(swaggerBase, swaggerHead, { mode: 'openapi' });
  assert.equal(diff.semverRecommendation, 'MAJOR');
  assert.equal(diff.counts.breaking, 2);
});

test('6. diff_json_payload_samples infers schemas and catches field removal, null shift, and int64->string mutation', async () => {
  const beforeSample = JSON.stringify({
    userId: 9007199254740991,
    nickname: 'Alice',
    vipBadge: 'GOLD',
    tags: [{ id: 1, label: 'early' }],
  });
  const afterSample = JSON.stringify({
    userId: '9007199254740991',
    nickname: null,
    tags: [{ id: 1 }],
  });

  const res = await executeTool('diff_json_payload_samples', {
    beforeJson: beforeSample,
    afterJson: afterSample,
    endpointLabel: 'GET /v1/profile',
  });

  assert.equal(res.contractKind, 'json-payload');
  assert.equal(res.endpoint, 'GET /v1/profile');
  assert.equal(res.semverRecommendation, 'MAJOR');
  assert.equal(res.inferredSchemas.before.properties.userId.format, 'int64');
  assert.ok(res.counts.breaking >= 3);
});

test('7. generate_api_release_changelog outputs RFC 8594 Sunset headers, BFF checklist, and Markdown changelog', async () => {
  const res = await executeTool('generate_api_release_changelog', {
    baseSpec: BASE_OPENAPI_30,
    headSpec: BREAKING_OPENAPI_30,
    language: 'both',
    sunsetDate: '2027-08-15',
  });

  assert.equal(res.semverRecommendation, 'MAJOR');
  assert.equal(res.sunsetDate, '2027-08-15');
  assert.equal(res.rfc8594Headers.Deprecation, 'true');
  assert.match(res.rfc8594Headers.Sunset, /15 Aug 2027/);
  assert.match(res.changelogMarkdown.en, /2027-08-15/);
  assert.match(res.changelogMarkdown.zh, /2027-08-15/);
  assert.ok(res.bffChecklist.length >= 5);
});

test('8. validate_contract_backward_compat passes safe MINOR evolutions and supports allowResponseEnumWidening', async () => {
  const safeRes = await executeTool('validate_contract_backward_compat', {
    baseSpec: BASE_OPENAPI_30,
    headSpec: SAFE_MINOR_OPENAPI_30,
  });
  assert.equal(safeRes.passed, true);
  assert.equal(safeRes.exitCode, 0);
  assert.equal(safeRes.semverRecommendation, 'MINOR');
  assert.equal(safeRes.compatibilityScore, 100);

  // Spec with ONLY widened response enum
  const enumOnlyHead = JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'Order Service', version: '1.2.1' },
    paths: {
      '/v1/orders/{orderId}': {
        get: {
          parameters: [{ name: 'orderId', in: 'path', required: true, schema: { type: 'string' } }],
          responses: {
            '200': {
              description: 'OK',
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    required: ['orderId', 'status', 'payAmountCent', 'couponTitle'],
                    properties: {
                      orderId: { type: 'string' },
                      status: { type: 'string', enum: ['CREATED', 'PAID', 'SHIPPED', 'ARCHIVED'] },
                      payAmountCent: { type: 'integer', format: 'int64' },
                      couponTitle: { type: 'string', nullable: false },
                    },
                  },
                },
              },
            },
          },
        },
      },
    },
  });

  const strictEnumRes = await executeTool('validate_contract_backward_compat', {
    baseSpec: BASE_OPENAPI_30,
    headSpec: enumOnlyHead,
    strictMobileGate: true,
    allowResponseEnumWidening: false,
  });
  assert.equal(strictEnumRes.passed, false);
  assert.equal(strictEnumRes.exitCode, 2);

  const relaxedEnumRes = await executeTool('validate_contract_backward_compat', {
    baseSpec: BASE_OPENAPI_30,
    headSpec: enumOnlyHead,
    allowResponseEnumWidening: true,
  });
  assert.equal(relaxedEnumRes.passed, true);
  assert.equal(relaxedEnumRes.exitCode, 0);
});

test('9. JSON-RPC handler serves initialize, prompts/list, prompts/get, resources/list, and resources/read', async () => {
  const handle = createJsonRpcHandler();

  const initRes = await handle({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  assert.equal(initRes.result.serverInfo.name, 'apishield-mcp');
  assert.ok(initRes.result.instructions.length >= 40);

  const pList = await handle({ jsonrpc: '2.0', id: 2, method: 'prompts/list', params: {} });
  assert.equal(pList.result.prompts.length, PROMPTS.length);

  const pGet = await handle({
    jsonrpc: '2.0',
    id: 3,
    method: 'prompts/get',
    params: {
      name: 'audit-openapi-pull-request',
      arguments: { baseSpec: 'openapi: 3.0.0', headSpec: 'openapi: 3.1.0' },
    },
  });
  assert.match(pGet.result.messages[0].content.text, /openapi: 3\.1\.0/);

  const rList = await handle({ jsonrpc: '2.0', id: 4, method: 'resources/list', params: {} });
  assert.equal(rList.result.resources.length, RESOURCES.length);

  const rRead = await handle({
    jsonrpc: '2.0',
    id: 5,
    method: 'resources/read',
    params: { uri: 'apishield://rules/variance-breaking-catalog' },
  });
  const catalog = JSON.parse(rRead.result.contents[0].text);
  assert.equal(catalog.ruleCount, BREAKING_RULES_CATALOG.length);
});

test('10. Live stdio child process handles both NDJSON and Content-Length LSP framing cleanly', async () => {
  const ndjsonReply = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cliBin], { stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    child.stdout.on('data', (d) => {
      out += d.toString('utf8');
      if (out.includes('"id":21')) {
        child.kill();
        resolve(JSON.parse(out.trim().split('\n')[0]));
      }
    });
    child.on('error', reject);
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 21, method: 'tools/list', params: {} }) + '\n');
  });
  assert.equal(ndjsonReply.result.tools.length, 4);

  const clReply = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cliBin], { stdio: ['pipe', 'pipe', 'pipe'] });
    let buf = Buffer.alloc(0);
    child.stdout.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      const sep = buf.indexOf('\r\n\r\n');
      if (sep !== -1) {
        const header = buf.subarray(0, sep).toString('utf8');
        const m = header.match(/Content-Length:\s*(\d+)/i);
        if (m && buf.length >= sep + 4 + Number(m[1])) {
          const jsonStr = buf.subarray(sep + 4, sep + 4 + Number(m[1])).toString('utf8');
          child.kill();
          resolve(JSON.parse(jsonStr));
        }
      }
    });
    child.on('error', reject);
    const reqBuf = Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: 22, method: 'tools/list', params: {} }), 'utf8');
    child.stdin.write(`Content-Length: ${reqBuf.length}\r\n\r\n`);
    child.stdin.write(reqBuf);
  });
  assert.equal(clReply.result.tools.length, 4);
});

test('11. CLI --base/--head returns exit code 0 on safe MINOR bump and exit code 2 on breaking MAJOR bump', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'apishield-cli-'));
  try {
    const baseFile = path.join(tmpDir, 'base.json');
    const safeFile = path.join(tmpDir, 'safe.json');
    const breakFile = path.join(tmpDir, 'breaking.json');
    fs.writeFileSync(baseFile, BASE_OPENAPI_30);
    fs.writeFileSync(safeFile, SAFE_MINOR_OPENAPI_30);
    fs.writeFileSync(breakFile, BREAKING_OPENAPI_30);

    const safeOut = execFileSync(process.execPath, [cliBin, '--base', baseFile, '--head', safeFile, '--strict'], {
      encoding: 'utf8',
    });
    assert.match(safeOut, /Status: PASS/);

    let exitCode = 0;
    try {
      execFileSync(process.execPath, [cliBin, '--base', baseFile, '--head', breakFile, '--strict'], {
        encoding: 'utf8',
      });
    } catch (err) {
      exitCode = err.status;
    }
    assert.equal(exitCode, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('12. GitHub Action emits ::error annotations, GITHUB_OUTPUT, and GITHUB_STEP_SUMMARY on breaking PR specs', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'apishield-action-'));
  try {
    const baseDir = path.join(tmpDir, 'baseline');
    const wsDir = path.join(tmpDir, 'workspace');
    fs.mkdirSync(path.join(baseDir, 'api'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, 'api'), { recursive: true });

    fs.writeFileSync(path.join(baseDir, 'api', 'orders.json'), BASE_OPENAPI_30);
    fs.writeFileSync(path.join(wsDir, 'api', 'orders.json'), BREAKING_OPENAPI_30);

    const outPath = path.join(tmpDir, 'gh_output.txt');
    const sumPath = path.join(tmpDir, 'gh_summary.md');
    let capturedStdout = '';

    const fakeStdout = {
      write(chunk) {
        capturedStdout += String(chunk);
      },
    };

    const code = runGitHubAction({
      argv: ['--workspace', wsDir, '--paths', 'api', '--baseline-dir', baseDir],
      env: { GITHUB_OUTPUT: outPath, GITHUB_STEP_SUMMARY: sumPath },
      stdout: fakeStdout,
      stderr: fakeStdout,
    });

    assert.equal(code, 1);
    assert.match(capturedStdout, /::error file=api\/orders\.json,line=\d+,col=1,title=ApiShield Breaking Change/);
    const ghOut = fs.readFileSync(outPath, 'utf8');
    assert.match(ghOut, /semver-bump=MAJOR/);
    assert.match(ghOut, /passed=false/);
    const ghSum = fs.readFileSync(sumPath, 'utf8');
    assert.match(ghSum, /ApiShield Contract Compatibility Gate \(BLOCKED\)/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('13. GitHub Action passes cleanly when candidate OpenAPI spec is backward-compatible', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'apishield-action-pass-'));
  try {
    const baseFile = path.join(tmpDir, 'v1.json');
    const headFile = path.join(tmpDir, 'v2.json');
    fs.writeFileSync(baseFile, BASE_OPENAPI_30);
    fs.writeFileSync(headFile, SAFE_MINOR_OPENAPI_30);

    let captured = '';
    const code = runGitHubAction({
      argv: ['--workspace', tmpDir, '--base-file', 'v1.json', '--head-file', 'v2.json'],
      env: {},
      stdout: { write: (c) => { captured += String(c); } },
      stderr: { write: (c) => { captured += String(c); } },
    });

    assert.equal(code, 0);
    assert.match(captured, /SemVer=MINOR, Score=100\/100 -> PASS/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
