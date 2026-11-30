import fs from 'node:fs';
import path from 'node:path';
import {
  BREAKING_RULES_CATALOG,
  diffApiContracts,
  inferSchemaFromJsonSample,
} from './engine.mjs';

export const SERVER_VERSION = '1.0.0';

export const SERVER_INSTRUCTIONS =
  'Use apishield-mcp to audit OpenAPI 3.0/3.1 and Swagger 2.0 contracts for contravariant request and covariant response breaking changes, infer schemas from raw Before/After JSON payload samples, generate customer-facing Markdown changelogs with RFC 8594 Sunset headers and BFF shims, and enforce mobile/mini-program backward-compatibility CI gates.';

const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export const TOOLS = [
  {
    name: 'diff_openapi_breaking_changes',
    description:
      'Audits OpenAPI 3.0/3.1 and Swagger 2.0 specs (JSON or YAML) using contravariant request and covariant response variance rules (nullable, enum, required, status/auth changes) and recommends SemVer bumps.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        baseSpec: {
          type: 'string',
          description: 'Baseline OpenAPI 3.0/3.1 or Swagger 2.0 specification text in JSON or YAML format.',
        },
        headSpec: {
          type: 'string',
          description: 'Candidate OpenAPI 3.0/3.1 or Swagger 2.0 specification text in JSON or YAML format.',
        },
        basePath: {
          type: 'string',
          description: 'Optional local file path to the baseline OpenAPI/Swagger file when baseSpec is omitted.',
        },
        headPath: {
          type: 'string',
          description: 'Optional local file path to the candidate OpenAPI/Swagger file when headSpec is omitted.',
        },
        onlyBreaking: {
          type: 'boolean',
          description: 'When true, omits non-breaking additions from the returned diff report.',
        },
      },
    },
  },
  {
    name: 'diff_json_payload_samples',
    description:
      'Infers normalized JSON schemas from raw Before/After API response or request/response JSON payload samples and detects breaking field removals, nullability shifts, and type mutations.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        beforeJson: {
          type: 'string',
          description: 'Raw JSON string (object or array of samples) captured from the baseline API payload.',
        },
        afterJson: {
          type: 'string',
          description: 'Raw JSON string (object or array of samples) captured from the candidate API payload.',
        },
        beforePath: {
          type: 'string',
          description: 'Optional local file path to the baseline JSON sample file when beforeJson is omitted.',
        },
        afterPath: {
          type: 'string',
          description: 'Optional local file path to the candidate JSON sample file when afterJson is omitted.',
        },
        endpointLabel: {
          type: 'string',
          description: 'Optional route label such as "GET /v1/orders" attached to inferred payload findings.',
        },
      },
    },
  },
  {
    name: 'generate_api_release_changelog',
    description:
      'Produces customer-facing Markdown API release changelogs alongside RFC 8594 Deprecation/Sunset HTTP header snippets and BFF adapter migration checklists.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        baseSpec: {
          type: 'string',
          description: 'Baseline OpenAPI/Swagger spec or JSON payload sample text.',
        },
        headSpec: {
          type: 'string',
          description: 'Candidate OpenAPI/Swagger spec or JSON payload sample text.',
        },
        basePath: {
          type: 'string',
          description: 'Optional local file path to the baseline spec or JSON payload sample.',
        },
        headPath: {
          type: 'string',
          description: 'Optional local file path to the candidate spec or JSON payload sample.',
        },
        mode: {
          type: 'string',
          enum: ['auto', 'openapi', 'payload'],
          description: 'Contract parsing mode: auto, openapi, or payload (defaults to auto).',
        },
        language: {
          type: 'string',
          enum: ['en', 'zh', 'both'],
          description: 'Output language for Markdown changelog and BFF migration checklist (defaults to en).',
        },
        sunsetDate: {
          type: 'string',
          description: 'Optional ISO date (YYYY-MM-DD, e.g. 2027-06-01) for RFC 8594 Sunset header and deprecation timeline.',
        },
      },
    },
  },
  {
    name: 'validate_contract_backward_compat',
    description:
      'Evaluates a boolean CI gate checking candidate OpenAPI specs or JSON payload samples against mobile/mini-program backward-compatibility thresholds.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        baseSpec: {
          type: 'string',
          description: 'Baseline OpenAPI/Swagger spec or JSON payload sample text.',
        },
        headSpec: {
          type: 'string',
          description: 'Candidate OpenAPI/Swagger spec or JSON payload sample text.',
        },
        basePath: {
          type: 'string',
          description: 'Optional local file path to the baseline spec or JSON payload sample.',
        },
        headPath: {
          type: 'string',
          description: 'Optional local file path to the candidate spec or JSON payload sample.',
        },
        mode: {
          type: 'string',
          enum: ['auto', 'openapi', 'payload'],
          description: 'Contract parsing mode: auto, openapi, or payload (defaults to auto).',
        },
        strictMobileGate: {
          type: 'boolean',
          description: 'When true (default), treats HIGH hazards such as response enum widening as release-blocking.',
        },
        allowResponseEnumWidening: {
          type: 'boolean',
          description: 'When true, exempts response enum additions if client decoders gracefully handle unknown values.',
        },
        minCompatibilityScore: {
          type: 'number',
          description: 'Minimum compatibility score (0-100) required to pass the gate (defaults to 100).',
        },
      },
    },
  },
];

export const PROMPTS = [
  {
    name: 'audit-openapi-pull-request',
    description:
      'Compare baseline and candidate OpenAPI/Swagger specs to identify breaking request/response variance hazards and recommend a SemVer bump.',
    arguments: [
      {
        name: 'baseSpec',
        description: 'Baseline OpenAPI 3.0/3.1 or Swagger 2.0 specification (v1).',
        required: true,
      },
      {
        name: 'headSpec',
        description: 'Candidate OpenAPI 3.0/3.1 or Swagger 2.0 specification (v2).',
        required: true,
      },
    ],
  },
  {
    name: 'generate-sunset-bff-migration-plan',
    description:
      'Generate a customer-facing API release changelog, RFC 8594 Sunset headers, and a zero-downtime BFF compatibility shim plan.',
    arguments: [
      {
        name: 'baseSpec',
        description: 'Baseline API specification or JSON payload sample.',
        required: true,
      },
      {
        name: 'headSpec',
        description: 'Candidate API specification or JSON payload sample.',
        required: true,
      },
      {
        name: 'sunsetDate',
        description: 'Optional YYYY-MM-DD deprecation cutoff date for legacy v1 callers.',
        required: false,
      },
    ],
  },
];

export const RESOURCES = [
  {
    uri: 'apishield://rules/variance-breaking-catalog',
    name: 'Contravariant Request & Covariant Response Breaking Rules Catalog',
    description: 'Structured JSON catalog of all 7 API contract breaking-change categories, severities, and variance directions.',
    mimeType: 'application/json',
  },
  {
    uri: 'apishield://guides/rfc8594-sunset-and-bff-shims',
    name: 'RFC 8594 Sunset Headers & Zero-Downtime BFF Adapter Guide',
    description: 'Reference playbook for shipping API contract evolutions safely to mobile apps, mini-programs, and webhook consumers.',
    mimeType: 'text/markdown',
  },
];

const RESOURCE_CONTENTS = {
  'apishield://rules/variance-breaking-catalog': JSON.stringify(
    {
      version: SERVER_VERSION,
      ruleCount: BREAKING_RULES_CATALOG.length,
      rules: BREAKING_RULES_CATALOG,
    },
    null,
    2
  ),
  'apishield://guides/rfc8594-sunset-and-bff-shims': [
    '# RFC 8594 Sunset Headers & BFF Compatibility Shims',
    '',
    '1. **Contravariant Requests**: Never add required headers, query parameters, or body fields without server-side fallback defaults on an active `/v1` route.',
    '2. **Covariant Responses**: Never delete documented fields, demote required fields to optional, flip `nullable: false` to `true`, or widen enums consumed by strict mobile/mini-program decoders without gating.',
    '3. **RFC 8594 Deprecation Signaling**: Emit `Deprecation: true`, `Sunset: <HTTP-date>`, and `Link: </v2>; rel="successor-version"` while monitoring legacy v1 traffic down to zero.',
  ].join('\n'),
};

function loadTextFromInlineOrPath(inlineVal, pathVal, label) {
  if (typeof inlineVal === 'string' && inlineVal.trim()) {
    return inlineVal;
  }
  if (typeof pathVal === 'string' && pathVal.trim()) {
    const abs = path.resolve(pathVal.trim());
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) {
      throw new Error(`FILE_NOT_FOUND: ${label} file does not exist at ${abs}`);
    }
    return fs.readFileSync(abs, 'utf8');
  }
  throw new Error(`Missing required ${label} input (provide inline text or a valid file path).`);
}

function wrapPayloadWithEndpoint(rawJsonStr, endpointLabel) {
  const parsed = JSON.parse(rawJsonStr);
  if (
    endpointLabel &&
    typeof endpointLabel === 'string' &&
    endpointLabel.trim() &&
    !(parsed && typeof parsed === 'object' && !Array.isArray(parsed) && parsed.__apishieldEnvelope === true)
  ) {
    return JSON.stringify({
      __apishieldEnvelope: true,
      endpoint: endpointLabel.trim(),
      response: parsed,
    });
  }
  return rawJsonStr;
}

function toHttpDate(isoDate) {
  const m = String(isoDate || '').trim().match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!m) return 'Mon, 01 Mar 2027 00:00:00 GMT';
  const dt = new Date(`${m[1]}-${m[2]}-${m[3]}T00:00:00Z`);
  return Number.isNaN(dt.getTime()) ? 'Mon, 01 Mar 2027 00:00:00 GMT' : dt.toUTCString();
}

export async function executeTool(toolName, args = {}) {
  if (toolName === 'diff_openapi_breaking_changes') {
    const baseRaw = loadTextFromInlineOrPath(args.baseSpec, args.basePath, 'baseSpec/basePath');
    const headRaw = loadTextFromInlineOrPath(args.headSpec, args.headPath, 'headSpec/headPath');
    const diff = diffApiContracts(baseRaw, headRaw, { mode: 'openapi' });
    return {
      contractKind: diff.contractKind,
      baseMeta: diff.baseMeta,
      headMeta: diff.headMeta,
      semverRecommendation: diff.semverRecommendation,
      verdict: diff.verdict,
      compatibilityScore: diff.compatibilityScore,
      requiresManualReview: diff.requiresManualReview,
      reviewStatus: diff.reviewStatus,
      reviewIssues: diff.reviewIssues,
      counts: diff.counts,
      topHazard: diff.topHazard,
      findings: diff.findings,
      nonBreakingChanges: args.onlyBreaking ? [] : diff.nonBreakingChanges,
    };
  }

  if (toolName === 'diff_json_payload_samples') {
    const beforeRaw = loadTextFromInlineOrPath(args.beforeJson, args.beforePath, 'beforeJson/beforePath');
    const afterRaw = loadTextFromInlineOrPath(args.afterJson, args.afterPath, 'afterJson/afterPath');
    const beforeParsed = JSON.parse(beforeRaw);
    const afterParsed = JSON.parse(afterRaw);
    const inferredBeforeSchema = inferSchemaFromJsonSample(beforeParsed);
    const inferredAfterSchema = inferSchemaFromJsonSample(afterParsed);

    const wrappedBefore = wrapPayloadWithEndpoint(beforeRaw, args.endpointLabel);
    const wrappedAfter = wrapPayloadWithEndpoint(afterRaw, args.endpointLabel);
    const diff = diffApiContracts(wrappedBefore, wrappedAfter, { mode: 'payload' });

    return {
      contractKind: 'json-payload',
      endpoint: args.endpointLabel || 'GET /payload/response-sample',
      semverRecommendation: diff.semverRecommendation,
      verdict: diff.verdict,
      compatibilityScore: diff.compatibilityScore,
      counts: diff.counts,
      inferredSchemas: {
        before: inferredBeforeSchema,
        after: inferredAfterSchema,
      },
      findings: diff.findings,
      nonBreakingChanges: diff.nonBreakingChanges,
    };
  }

  if (toolName === 'generate_api_release_changelog') {
    const baseRaw = loadTextFromInlineOrPath(args.baseSpec, args.basePath, 'baseSpec/basePath');
    const headRaw = loadTextFromInlineOrPath(args.headSpec, args.headPath, 'headSpec/headPath');
    const mode = args.mode || 'auto';
    const lang = args.language || 'en';
    const sunsetDate = typeof args.sunsetDate === 'string' && args.sunsetDate.trim() ? args.sunsetDate.trim() : '2027-03-01';
    const sunsetHttpDate = toHttpDate(sunsetDate);

    const diff = diffApiContracts(baseRaw, headRaw, { mode });
    const replaceSunset = (text) =>
      String(text || '')
        .replace(/2027-03-01/g, sunsetDate)
        .replace(/Mon, 01 Mar 2027 00:00:00 GMT/g, sunsetHttpDate);

    const rfc8594Headers =
      diff.findings.length > 0
        ? {
            Deprecation: 'true',
            Sunset: sunsetHttpDate,
            Link: '</v2>; rel="successor-version"',
          }
        : null;

    const bffChecklist = diff.findings.map((f, index) => ({
      step: index + 1,
      severity: f.severity,
      ruleId: f.ruleId,
      endpoint: `${f.method} ${f.path}`,
      location: f.location,
      actionEn: f.shimAdviceEn,
      actionZh: f.shimAdviceZh,
    }));

    return {
      semverRecommendation: diff.semverRecommendation,
      verdict: diff.verdict,
      compatibilityScore: diff.compatibilityScore,
      requiresManualReview: diff.requiresManualReview,
      reviewStatus: diff.reviewStatus,
      reviewIssues: diff.reviewIssues,
      counts: diff.counts,
      sunsetDate: diff.findings.length > 0 ? sunsetDate : null,
      rfc8594Headers,
      changelogMarkdown:
        lang === 'both'
          ? {
              en: replaceSunset(diff.changelogMarkdown.en),
              zh: replaceSunset(diff.changelogMarkdown.zh),
            }
          : lang === 'zh'
            ? replaceSunset(diff.changelogMarkdown.zh)
            : replaceSunset(diff.changelogMarkdown.en),
      bffAdapterShimGuide:
        lang === 'both'
          ? {
              en: replaceSunset(diff.migrationGuide.en),
              zh: replaceSunset(diff.migrationGuide.zh),
            }
          : lang === 'zh'
            ? replaceSunset(diff.migrationGuide.zh)
            : replaceSunset(diff.migrationGuide.en),
      bffChecklist,
    };
  }

  if (toolName === 'validate_contract_backward_compat') {
    const baseRaw = loadTextFromInlineOrPath(args.baseSpec, args.basePath, 'baseSpec/basePath');
    const headRaw = loadTextFromInlineOrPath(args.headSpec, args.headPath, 'headSpec/headPath');
    const mode = args.mode || 'auto';
    const strictMobileGate = args.strictMobileGate !== false;
    const allowResponseEnumWidening = Boolean(args.allowResponseEnumWidening);
    const minScore =
      typeof args.minCompatibilityScore === 'number' && Number.isFinite(args.minCompatibilityScore)
        ? Math.max(0, Math.min(100, args.minCompatibilityScore))
        : 100;

    const diff = diffApiContracts(baseRaw, headRaw, { mode });
    const filteredFindings = diff.findings.filter((f) => {
      if (
        allowResponseEnumWidening &&
        f.ruleId === 'ENUM_VARIANCE_ASYMMETRY' &&
        String(f.location || '').startsWith('res[')
      ) {
        return false;
      }
      return true;
    });

    const criticalCount = filteredFindings.filter((f) => f.severity === 'CRITICAL').length;
    const highCount = filteredFindings.filter((f) => f.severity === 'HIGH').length;
    const adjustedScore = diff.requiresManualReview
      ? null
      : Math.max(0, Math.min(100, 100 - (criticalCount * 26 + highCount * 16)));
    const blockingFindings = filteredFindings.filter(
      (f) => f.severity === 'CRITICAL' || (strictMobileGate && f.severity === 'HIGH')
    );

    const passed = !diff.requiresManualReview && blockingFindings.length === 0 && adjustedScore >= minScore;
    const effectiveSemver =
      filteredFindings.length > 0 ? 'MAJOR' : diff.requiresManualReview ? 'MANUAL_REVIEW' : diff.nonBreakingChanges.length > 0 ? 'MINOR' : 'PATCH';
    let gateVerdict = 'BLOCK_BREAKING_CHANGES';
    if (passed) gateVerdict = 'PASS_BACKWARD_COMPATIBLE';
    else if (blockingFindings.length === 0 && diff.requiresManualReview) gateVerdict = 'MANUAL_REVIEW';

    return {
      passed,
      exitCode: passed ? 0 : 2,
      gateVerdict,
      requiresManualReview: diff.requiresManualReview,
      reviewStatus: diff.reviewStatus,
      reviewIssues: diff.reviewIssues,
      strictMobileGate,
      allowResponseEnumWidening,
      compatibilityScore: adjustedScore,
      minCompatibilityScore: minScore,
      semverRecommendation: effectiveSemver,
      counts: {
        blocking: blockingFindings.length,
        critical: criticalCount,
        high: highCount,
        nonBreaking: diff.nonBreakingChanges.length,
      },
      blockingFindings,
    };
  }

  throw new Error(`Unknown tool: ${toolName}`);
}

export function createJsonRpcHandler() {
  return async function handleMessage(msg) {
    if (!msg || typeof msg !== 'object' || !msg.method) return null;
    const { id, method, params } = msg;

    if (id === undefined || id === null) return null;

    try {
      if (method === 'initialize') {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: params?.protocolVersion || '2024-11-05',
            capabilities: { tools: {}, prompts: {}, resources: {} },
            serverInfo: { name: 'apishield-mcp', version: SERVER_VERSION },
            instructions: SERVER_INSTRUCTIONS,
          },
        };
      }
      if (method === 'ping' || method === 'logging/setLevel') {
        return { jsonrpc: '2.0', id, result: {} };
      }
      if (method === 'tools/list') {
        return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
      }
      if (method === 'prompts/list') {
        return { jsonrpc: '2.0', id, result: { prompts: PROMPTS } };
      }
      if (method === 'prompts/get') {
        const promptName = params?.name;
        const found = PROMPTS.find((p) => p.name === promptName);
        if (!found) {
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: `Unknown prompt: ${promptName}` },
          };
        }
        const userText =
          promptName === 'audit-openapi-pull-request'
            ? `Run diff_openapi_breaking_changes and validate_contract_backward_compat to audit breaking variance changes between baseline and candidate specs:\n\n--- BASELINE SPEC ---\n${params?.arguments?.baseSpec || '<baseSpec>'}\n\n--- CANDIDATE SPEC ---\n${params?.arguments?.headSpec || '<headSpec>'}`
            : `Run generate_api_release_changelog (sunsetDate: "${params?.arguments?.sunsetDate || '2027-06-01'}") to produce RFC 8594 Sunset headers, BFF compatibility shims, and a customer-facing Markdown changelog:\n\n--- BASELINE ---\n${params?.arguments?.baseSpec || '<baseSpec>'}\n\n--- CANDIDATE ---\n${params?.arguments?.headSpec || '<headSpec>'}`;
        return {
          jsonrpc: '2.0',
          id,
          result: {
            description: found.description,
            messages: [{ role: 'user', content: { type: 'text', text: userText } }],
          },
        };
      }
      if (method === 'resources/list') {
        return { jsonrpc: '2.0', id, result: { resources: RESOURCES } };
      }
      if (method === 'resources/read') {
        const uri = params?.uri;
        const meta = RESOURCES.find((r) => r.uri === uri);
        if (!meta || !(uri in RESOURCE_CONTENTS)) {
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: `Unknown resource URI: ${uri}` },
          };
        }
        return {
          jsonrpc: '2.0',
          id,
          result: {
            contents: [{ uri: meta.uri, mimeType: meta.mimeType, text: RESOURCE_CONTENTS[uri] }],
          },
        };
      }
      if (method === 'resources/templates/list') {
        return { jsonrpc: '2.0', id, result: { resourceTemplates: [] } };
      }
      if (method === 'tools/call') {
        const toolName = params?.name;
        const toolArgs = params?.arguments || {};
        const output = await executeTool(toolName, toolArgs);
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(output, null, 2) }],
          },
        };
      }
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32000, message: err?.message || String(err) },
      };
    }
  };
}

export function startStdioServer(stdin = process.stdin, stdout = process.stdout) {
  const handle = createJsonRpcHandler();
  let buffer = Buffer.alloc(0);
  let processing = false;

  async function processBuffer() {
    if (processing) return;
    processing = true;
    try {
      while (buffer.length > 0) {
        let trimIdx = 0;
        while (
          trimIdx < buffer.length &&
          (buffer[trimIdx] === 13 || buffer[trimIdx] === 10 || buffer[trimIdx] === 32 || buffer[trimIdx] === 9)
        ) {
          trimIdx += 1;
        }
        if (trimIdx > 0) {
          buffer = buffer.subarray(trimIdx);
          if (buffer.length === 0) return;
        }

        const headStr = buffer.subarray(0, Math.min(buffer.length, 64)).toString('utf8');
        if (/^Content-Length:/i.test(headStr)) {
          const sepIdx = buffer.indexOf('\r\n\r\n');
          if (sepIdx === -1) return;
          const headerText = buffer.subarray(0, sepIdx).toString('utf8');
          const m = headerText.match(/Content-Length:\s*(\d+)/i);
          if (!m) {
            buffer = Buffer.alloc(0);
            return;
          }
          const len = Number(m[1]);
          const bodyStart = sepIdx + 4;
          if (buffer.length < bodyStart + len) return;
          const bodyBuf = buffer.subarray(bodyStart, bodyStart + len);
          buffer = buffer.subarray(bodyStart + len);
          const msg = JSON.parse(bodyBuf.toString('utf8'));
          const reply = await handle(msg);
          if (reply) {
            const payload = Buffer.from(JSON.stringify(reply), 'utf8');
            stdout.write(`Content-Length: ${payload.length}\r\n\r\n`);
            stdout.write(payload);
          }
        } else {
          const nlIdx = buffer.indexOf('\n');
          if (nlIdx === -1) return;
          const line = buffer.subarray(0, nlIdx).toString('utf8').trim();
          buffer = buffer.subarray(nlIdx + 1);
          if (!line) continue;
          const msg = JSON.parse(line);
          const reply = await handle(msg);
          if (reply) stdout.write(`${JSON.stringify(reply)}\n`);
        }
      }
    } finally {
      processing = false;
    }
  }

  stdin.on('data', (chunk) => {
    const bufChunk = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
    buffer = Buffer.concat([buffer, bufChunk]);
    void processBuffer();
  });
}
