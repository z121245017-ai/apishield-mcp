/**
 * ApiShield Engine — Zero-Dependency Contravariant/Covariant OpenAPI (3.0/3.1/Swagger 2.0)
 * & Raw JSON Payload Breaking-Change Auditor.
 *
 * Pure ES module with zero external dependencies and zero network calls.
 * Safe to run in Node.js >= 18 for CLI, MCP Server, and GitHub Action CI pipelines.
 */

export const BREAKING_RULES_CATALOG = [
  {
    ruleId: 'ENDPOINT_OR_METHOD_REMOVED',
    defaultSeverity: 'CRITICAL',
    variance: 'ENDPOINT_CONTRACT',
    labelZh: '接口路径或 HTTP 方法被直接下线',
    labelEn: 'Endpoint Path or HTTP Method Removed'
  },
  {
    ruleId: 'REQ_REQUIRED_PARAM_OR_PROP_ADDED',
    defaultSeverity: 'CRITICAL',
    variance: 'REQUEST_CONTRAVARIANT',
    labelZh: '请求逆变违规：新增必填参数/请求头或选填改必填（无默认值）',
    labelEn: 'Contravariant Request Violation: Required Param/Header/Property Added Without Default'
  },
  {
    ruleId: 'RES_REQUIRED_PROP_REMOVED_OR_MADE_OPTIONAL',
    defaultSeverity: 'CRITICAL',
    variance: 'RESPONSE_COVARIANT',
    labelZh: '响应协变违规：删除返回字段或必填字段降级为可缺省',
    labelEn: 'Covariant Response Violation: Response Property Removed or Demoted to Optional'
  },
  {
    ruleId: 'TYPE_OR_FORMAT_INCOMPATIBLE',
    defaultSeverity: 'CRITICAL',
    variance: 'SCHEMA_TYPE_SAFETY',
    labelZh: '字段数据类型或整数精度格式不兼容变更',
    labelEn: 'Incompatible Data Type or Numeric Precision Format Change'
  },
  {
    ruleId: 'NULLABILITY_ASYMMETRY',
    defaultSeverity: 'CRITICAL',
    variance: 'VARIANCE_NULL_SAFETY',
    labelZh: '可空性非对称破坏（请求禁空 / 响应变可空致客户端空指针闪退）',
    labelEn: 'Nullability Asymmetry (Request Disallows Null / Response Becomes Nullable -> Client Crash)'
  },
  {
    ruleId: 'ENUM_VARIANCE_ASYMMETRY',
    defaultSeverity: 'HIGH',
    variance: 'VARIANCE_ENUM_SAFETY',
    labelZh: '枚举变型非对称破坏（请求收窄拒单 / 响应扩容击穿客户端强类型枚举解码）',
    labelEn: 'Enum Variance Asymmetry (Request Enum Narrowed / Response Enum Widened Breaking Exhaustive Decoders)'
  },
  {
    ruleId: 'AUTH_OR_STATUS_BREAKING',
    defaultSeverity: 'CRITICAL',
    variance: 'ENDPOINT_CONTRACT',
    labelZh: '公开接口新增鉴权锁死或删除既有 2xx 成功状态码',
    labelEn: 'New Auth Requirement on Public Route or Existing 2xx Success Status Removed'
  },
  {
    ruleId: 'STRING_MAX_LENGTH_INCOMPATIBLE',
    defaultSeverity: 'CRITICAL',
    variance: 'SCHEMA_TYPE_SAFETY',
    labelZh: '字符串最大长度变更导致请求或响应不兼容',
    labelEn: 'Incompatible String Maximum Length'
  },
  {
    ruleId: 'MEDIA_TYPE_REMOVED',
    defaultSeverity: 'CRITICAL',
    variance: 'ENDPOINT_CONTRACT',
    labelZh: '移除既有请求或响应媒体类型',
    labelEn: 'Previously Declared Media Type Removed'
  }
];

const HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'options', 'head'];

/**
 * Strip inline `# ...` comments outside single/double quotes.
 */
function stripInlineYamlComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) {
      if (inSingle && line[i + 1] === "'") {
        i += 1;
        continue;
      }
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      if (inDouble && line[i - 1] === '\\') continue;
      inDouble = !inDouble;
    } else if (ch === '#' && !inSingle && !inDouble) {
      if (i === 0 || /\s/.test(line[i - 1])) {
        return line.slice(0, i).trimEnd();
      }
    }
  }
  return line.trimEnd();
}

function unquoteYamlString(raw) {
  const s = raw.trim();
  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) {
    return s
      .slice(1, -1)
      .replace(/\\n/g, '\n')
      .replace(/\\t/g, '\t')
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, '\\');
  }
  if (s.length >= 2 && s.startsWith("'") && s.endsWith("'")) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  return s;
}

function splitTopLevelFlow(inner, delimiter = ',') {
  const parts = [];
  let depthBracket = 0;
  let depthBrace = 0;
  let inSingle = false;
  let inDouble = false;
  let start = 0;

  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && inner[i - 1] !== '\\') {
      inDouble = !inDouble;
    } else if (!inSingle && !inDouble) {
      if (ch === '[') depthBracket += 1;
      else if (ch === ']') depthBracket = Math.max(0, depthBracket - 1);
      else if (ch === '{') depthBrace += 1;
      else if (ch === '}') depthBrace = Math.max(0, depthBrace - 1);
      else if (ch === delimiter && depthBracket === 0 && depthBrace === 0) {
        parts.push(inner.slice(start, i));
        start = i + 1;
      }
    }
  }
  parts.push(inner.slice(start));
  return parts;
}

function splitKeyColon(text) {
  let inSingle = false;
  let inDouble = false;
  let depthBracket = 0;
  let depthBrace = 0;

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "'" && !inDouble) {
      if (inSingle && text[i + 1] === "'") {
        i += 1;
        continue;
      }
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && text[i - 1] !== '\\') {
      inDouble = !inDouble;
    } else if (!inSingle && !inDouble) {
      if (ch === '[') depthBracket += 1;
      else if (ch === ']') depthBracket = Math.max(0, depthBracket - 1);
      else if (ch === '{') depthBrace += 1;
      else if (ch === '}') depthBrace = Math.max(0, depthBrace - 1);
      else if (ch === ':' && depthBracket === 0 && depthBrace === 0) {
        const nextCh = text[i + 1];
        if (nextCh === undefined || /\s/.test(nextCh)) {
          return {
            key: unquoteYamlString(text.slice(0, i).trim()),
            rest: text.slice(i + 1).trim()
          };
        }
      }
    }
  }
  return null;
}

export function parseYamlScalar(raw) {
  const s = raw.trim();
  if (s === '' || s === 'null' || s === 'Null' || s === 'NULL' || s === '~') return null;
  if (s === 'true' || s === 'True' || s === 'TRUE') return true;
  if (s === 'false' || s === 'False' || s === 'FALSE') return false;

  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return unquoteYamlString(s);
  }

  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return splitTopLevelFlow(inner, ',')
      .map((p) => p.trim())
      .filter((p) => p.length > 0)
      .map((p) => parseYamlScalar(p));
  }

  if (s.startsWith('{') && s.endsWith('}')) {
    const inner = s.slice(1, -1).trim();
    const obj = {};
    if (!inner) return obj;
    for (const entry of splitTopLevelFlow(inner, ',')) {
      const trimmed = entry.trim();
      if (!trimmed) continue;
      const kv = splitKeyColon(trimmed);
      if (kv) {
        obj[kv.key] = parseYamlScalar(kv.rest);
      }
    }
    return obj;
  }

  if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?$/.test(s)) {
    const num = Number(s);
    if (Number.isSafeInteger(num) || !Number.isNaN(num)) return num;
  }

  return s;
}

function parseYamlBlock(tokens, startIdx, minIndent) {
  if (startIdx >= tokens.length || tokens[startIdx].indent < minIndent) {
    return { value: null, nextIdx: startIdx };
  }

  const blockIndent = tokens[startIdx].indent;
  const firstText = tokens[startIdx].text;
  const isSeq = firstText === '-' || firstText.startsWith('- ');

  if (isSeq) {
    const arr = [];
    let idx = startIdx;
    while (idx < tokens.length && tokens[idx].indent === blockIndent) {
      const t = tokens[idx].text;
      if (!(t === '-' || t.startsWith('- '))) break;
      const afterDash = t.slice(1).trim();
      const lineNo = tokens[idx].lineNo;
      idx += 1;

      if (afterDash === '') {
        if (idx < tokens.length && tokens[idx].indent > blockIndent) {
          const nested = parseYamlBlock(tokens, idx, blockIndent + 1);
          arr.push(nested.value);
          idx = nested.nextIdx;
        } else {
          arr.push(null);
        }
        continue;
      }

      const inlineKv = splitKeyColon(afterDash);
      const hasNestedLines = idx < tokens.length && tokens[idx].indent > blockIndent;

      if (inlineKv || hasNestedLines) {
        const subTokens = [{ indent: blockIndent + 2, text: afterDash, lineNo }];
        while (idx < tokens.length && tokens[idx].indent > blockIndent) {
          subTokens.push(tokens[idx]);
          idx += 1;
        }
        const nested = parseYamlBlock(subTokens, 0, blockIndent + 1);
        arr.push(nested.value);
      } else {
        arr.push(parseYamlScalar(afterDash));
      }
    }
    return { value: arr, nextIdx: idx };
  }

  const obj = {};
  let idx = startIdx;
  while (idx < tokens.length && tokens[idx].indent === blockIndent) {
    const lineText = tokens[idx].text;
    if (lineText === '-' || lineText.startsWith('- ')) break;

    const kv = splitKeyColon(lineText);
    if (!kv) {
      idx += 1;
      continue;
    }
    idx += 1;

    if (kv.rest === '|' || kv.rest === '|-' || kv.rest === '>' || kv.rest === '>-') {
      const folded = kv.rest.startsWith('>');
      const blockLines = [];
      let contentIndent = null;
      while (idx < tokens.length && tokens[idx].indent > blockIndent) {
        if (contentIndent === null) contentIndent = tokens[idx].indent;
        const pad = ' '.repeat(Math.max(0, tokens[idx].indent - contentIndent));
        blockLines.push(pad + tokens[idx].text);
        idx += 1;
      }
      obj[kv.key] = blockLines.join(folded ? ' ' : '\n');
    } else if (kv.rest !== '') {
      obj[kv.key] = parseYamlScalar(kv.rest);
    } else if (
      idx < tokens.length &&
      (tokens[idx].indent > blockIndent ||
        (tokens[idx].indent === blockIndent && (tokens[idx].text === '-' || tokens[idx].text.startsWith('- '))))
    ) {
      const childMin = tokens[idx].indent > blockIndent ? blockIndent + 1 : blockIndent;
      const child = parseYamlBlock(tokens, idx, childMin);
      obj[kv.key] = child.value;
      idx = child.nextIdx;
    } else {
      obj[kv.key] = null;
    }
  }

  return { value: obj, nextIdx: idx };
}

/**
 * Zero-dependency clean indented OpenAPI YAML subset parser.
 */
export function parseIndentedYamlSubset(yamlText) {
  const rawLines = String(yamlText || '').replace(/\r\n/g, '\n').split('\n');
  const tokens = [];

  for (let i = 0; i < rawLines.length; i += 1) {
    const raw = rawLines[i];
    if (!raw.trim()) continue;
    const stripped = stripInlineYamlComment(raw);
    const trimmed = stripped.trim();
    if (!trimmed || trimmed === '---' || trimmed === '...') continue;
    const indentMatch = stripped.match(/^(\s*)/);
    const indent = indentMatch ? indentMatch[1].replace(/\t/g, '  ').length : 0;
    tokens.push({ indent, text: trimmed, lineNo: i + 1 });
  }

  if (tokens.length === 0) return {};
  const parsed = parseYamlBlock(tokens, 0, 0);
  return parsed.value ?? {};
}

/**
 * Resolve a local JSON pointer (`#/components/schemas/Order` or `#/definitions/Order`).
 */
export function resolveJsonPointer(rootDoc, pointer) {
  if (typeof pointer !== 'string' || !pointer.startsWith('#/')) return null;
  const parts = pointer
    .slice(2)
    .split('/')
    .map((seg) => seg.replace(/~1/g, '/').replace(/~0/g, '~'));

  let cur = rootDoc;
  for (const seg of parts) {
    if (cur === null || typeof cur !== 'object' || !Object.hasOwn(cur, seg)) {
      return null;
    }
    cur = cur[seg];
  }
  return cur;
}

function resolveReferencedObject(raw, rootDoc) {
  let current = raw;
  const refs = new Set();
  while (current && typeof current.$ref === 'string') {
    if (refs.has(current.$ref)) return null;
    refs.add(current.$ref);
    current = resolveJsonPointer(rootDoc, current.$ref);
  }
  return current && typeof current === 'object' ? current : null;
}

function redactReference(reference) {
  const cleaned = reference.replace(/[\u0000-\u001F\u007F]/g, '');
  const hashIndex = cleaned.indexOf('#');
  const rawBase = hashIndex < 0 ? cleaned : cleaned.slice(0, hashIndex);
  const rawFragment = hashIndex < 0 ? '' : cleaned.slice(hashIndex);
  const fragment = /^#[A-Za-z0-9_./%~:-]*$/.test(rawFragment) ? rawFragment : '';
  const base = rawBase.split('?', 1)[0];
  if (!/^(?:[a-z][a-z0-9+.-]*:|[\\/]{2})/i.test(base)) return base + fragment;
  try {
    const url = new URL(base, 'https://example.invalid/');
    if (!['http:', 'https:'].includes(url.protocol)) return `${url.protocol}[redacted]${fragment}`;
    url.username = '';
    url.password = '';
    const rendered = url.href;
    return (/^[\\/]{2}/.test(base) ? rendered.slice(url.protocol.length) : rendered) + fragment;
  } catch {
    return `[invalid external reference]${fragment}`;
  }
}

function escapeReviewMarkdown(value) {
  return String(value)
    .replace(/[\r\n]+/g, ' ')
    .replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
    .replace(/[\\`*_{}\[\]#!|()]/g, '\\$&');
}

// Trace only references reachable from documented paths. Do not resolve external URLs
// or mistake arbitrary example/default data for schema references.
function inspectReferences(doc) {
  const issues = [];
  const visited = new WeakSet();
  const dataKeys = new Set(['example', 'examples', 'default', 'enum', 'const']);
  const namedEntryMaps = new Set([
    'properties', 'patternProperties', 'dependentSchemas', '$defs', 'definitions',
    'responses', 'content', 'headers', 'encoding', 'links', 'callbacks'
  ]);
  const walk = (node, location, namedEntries = false) => {
    if (!node || typeof node !== 'object' || visited.has(node)) return;
    visited.add(node);
    if (!namedEntries && typeof node.$ref === 'string') {
      const reference = node.$ref;
      const target = resolveJsonPointer(doc, reference);
      if (target === null) {
        issues.push({ reason: 'UNRESOLVED_REFERENCE', location, reference: redactReference(reference) });
      } else {
        walk(target, reference);
      }
    }
    for (const [key, value] of Object.entries(node)) {
      if (!namedEntries && (dataKeys.has(key) || key.startsWith('x-'))) continue;
      const segment = key.replace(/~/g, '~0').replace(/\//g, '~1');
      walk(value, `${location}/${segment}`, !namedEntries && namedEntryMaps.has(key));
    }
  };
  walk(doc.paths, '#/paths', true);
  return issues;
}

function stringMaxLength(schema) {
  return Number.isInteger(schema?.maxLength) && schema.maxLength >= 0 ? schema.maxLength : undefined;
}

function intersectMaxLengths(left, right) {
  if (left === undefined) return right;
  if (right === undefined) return left;
  return Math.min(left, right);
}

/**
 * Recursively dereference & normalize an OpenAPI 3.0 / 3.1 / Swagger 2.0 schema with cycle guard.
 */
export function resolveAndNormalizeSchema(rawSchema, rootDoc, visitedRefs = new Set()) {
  if (!rawSchema || typeof rawSchema !== 'object') {
    return { type: 'any', nullable: false, properties: {}, required: [] };
  }

  let working = rawSchema;
  let refChain = visitedRefs;

  if (typeof working.$ref === 'string') {
    const refPtr = working.$ref;
    if (refChain.has(refPtr)) {
      return {
        type: 'object',
        nullable: Boolean(working.nullable),
        $circularRef: refPtr,
        properties: {},
        required: []
      };
    }
    const target = resolveJsonPointer(rootDoc, refPtr);
    if (!target) {
      return {
        type: 'object',
        nullable: Boolean(working.nullable),
        $unresolvedRef: refPtr,
        properties: {},
        required: []
      };
    }
    refChain = new Set(refChain);
    refChain.add(refPtr);
    const resolvedBase = resolveAndNormalizeSchema(target, rootDoc, refChain);
    // Support OpenAPI 3.1 sibling keywords next to $ref (e.g. nullable / description / default)
    return {
      ...resolvedBase,
      maxLength: intersectMaxLengths(resolvedBase.maxLength, stringMaxLength(working)),
      nullable: Boolean(resolvedBase.nullable || working.nullable),
      default: working.default !== undefined ? working.default : resolvedBase.default
    };
  }

  // Handle allOf composition
  if (Array.isArray(working.allOf) && working.allOf.length > 0) {
    const mergedProps = {};
    const mergedReq = new Set();
    let baseType = 'object';
    let nullable = Boolean(working.nullable);
    let maxLength = stringMaxLength(working);
    let unresolvedRef;
    for (const sub of working.allOf) {
      const normSub = resolveAndNormalizeSchema(sub, rootDoc, refChain);
      if (normSub.type && normSub.type !== 'any') baseType = normSub.type;
      if (normSub.nullable) nullable = true;
      maxLength = intersectMaxLengths(maxLength, normSub.maxLength);
      unresolvedRef ??= normSub.$unresolvedRef;
      for (const [k, v] of Object.entries(normSub.properties || {})) {
        mergedProps[k] = v;
      }
      for (const r of normSub.required || []) mergedReq.add(r);
    }
    return {
      type: baseType,
      format: working.format || undefined,
      maxLength,
      ...(unresolvedRef === undefined ? {} : { $unresolvedRef: unresolvedRef }),
      nullable,
      properties: mergedProps,
      required: [...mergedReq],
      default: working.default
    };
  }

  // Handle OpenAPI 3.1 `anyOf` / `oneOf` nullable union (`[{ $ref / type }, { type: 'null' }]`)
  const unionList = Array.isArray(working.anyOf)
    ? working.anyOf
    : Array.isArray(working.oneOf)
      ? working.oneOf
      : null;

  if (unionList && unionList.length > 0) {
    const nonNullBranches = unionList.filter((b) => !(b && b.type === 'null'));
    const hasNullBranch = nonNullBranches.length < unionList.length;
    if (nonNullBranches.length === 1) {
      const inner = resolveAndNormalizeSchema(nonNullBranches[0], rootDoc, refChain);
      return {
        ...inner,
        maxLength: intersectMaxLengths(inner.maxLength, stringMaxLength(working)),
        nullable: Boolean(inner.nullable || hasNullBranch || working.nullable),
        default: working.default !== undefined ? working.default : inner.default
      };
    }
  }

  // Normalize OpenAPI 3.1 `type: ['string', 'null']`
  let normType = working.type;
  let nullable = Boolean(working.nullable);

  if (Array.isArray(normType)) {
    const filtered = normType.filter((t) => t !== 'null');
    if (filtered.length < normType.length) nullable = true;
    normType = filtered.length === 1 ? filtered[0] : filtered.join('|') || 'null';
  }

  if (normType === 'null') {
    nullable = true;
  }

  if (!normType) {
    if (working.properties || working.additionalProperties) normType = 'object';
    else if (working.items) normType = 'array';
    else if (Array.isArray(working.enum)) normType = typeof working.enum[0] === 'number' ? 'number' : 'string';
    else normType = 'any';
  }

  const properties = {};
  if (working.properties && typeof working.properties === 'object') {
    for (const [propName, propSchema] of Object.entries(working.properties)) {
      properties[propName] = resolveAndNormalizeSchema(propSchema, rootDoc, refChain);
    }
  }

  const required = Array.isArray(working.required) ? working.required.map(String) : [];
  let enumValues = undefined;
  if (Array.isArray(working.enum)) {
    const nonNullEnums = working.enum.filter((v) => v !== null);
    if (nonNullEnums.length < working.enum.length) nullable = true;
    enumValues = nonNullEnums.map((v) => String(v));
  }

  const items = working.items ? resolveAndNormalizeSchema(working.items, rootDoc, refChain) : undefined;

  return {
    type: String(normType),
    format: working.format ? String(working.format) : undefined,
    maxLength: stringMaxLength(working),
    nullable,
    enum: enumValues,
    properties,
    required,
    items,
    default: working.default,
    inferredFromNullSample: Boolean(working.inferredFromNullSample)
  };
}

/**
 * Infer a normalized JSON Schema directly from a raw API JSON payload sample!
 */
export function inferSchemaFromJsonSample(value) {
  if (value === null || value === undefined) {
    return {
      type: 'null',
      nullable: true,
      inferredFromNullSample: true,
      properties: {},
      required: []
    };
  }

  if (Array.isArray(value)) {
    if (value.length === 0) {
      return {
        type: 'array',
        nullable: false,
        items: { type: 'any', nullable: false, properties: {}, required: [] },
        properties: {},
        required: []
      };
    }
    const itemSchemas = value.map((el) => inferSchemaFromJsonSample(el));
    return {
      type: 'array',
      nullable: false,
      items: mergeInferredSampleSchemas(itemSchemas),
      properties: {},
      required: []
    };
  }

  if (typeof value === 'object') {
    const properties = {};
    const required = [];
    for (const [k, v] of Object.entries(value)) {
      properties[k] = inferSchemaFromJsonSample(v);
      required.push(k);
    }
    return {
      type: 'object',
      nullable: false,
      properties,
      required
    };
  }

  if (typeof value === 'number') {
    const isInt = Number.isInteger(value);
    const format = isInt && Math.abs(value) > 2147483647 ? 'int64' : undefined;
    return {
      type: isInt ? 'integer' : 'number',
      format,
      nullable: false,
      properties: {},
      required: []
    };
  }

  if (typeof value === 'boolean') {
    return { type: 'boolean', nullable: false, properties: {}, required: [] };
  }

  const strVal = String(value);
  let format = undefined;
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(strVal)) format = 'date-time';
  else if (/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(strVal)) format = 'uuid';

  return {
    type: 'string',
    format,
    nullable: false,
    properties: {},
    required: []
  };
}

function mergeInferredSampleSchemas(schemas) {
  const nonNull = schemas.filter((s) => s.type !== 'null');
  const hadNull = nonNull.length < schemas.length;
  if (nonNull.length === 0) {
    return { type: 'null', nullable: true, inferredFromNullSample: true, properties: {}, required: [] };
  }
  const primary = nonNull[0];
  if (primary.type === 'object') {
    const allKeys = new Set();
    for (const s of nonNull) {
      for (const k of Object.keys(s.properties || {})) allKeys.add(k);
    }
    const mergedProps = {};
    const mergedReq = [];
    for (const k of allKeys) {
      const presentSchemas = nonNull.filter((s) => k in (s.properties || {})).map((s) => s.properties[k]);
      mergedProps[k] = mergeInferredSampleSchemas(presentSchemas);
      if (presentSchemas.length === nonNull.length) {
        mergedReq.push(k);
      }
    }
    return {
      type: 'object',
      nullable: hadNull,
      properties: mergedProps,
      required: mergedReq
    };
  }

  let finalType = primary.type;
  if (nonNull.some((s) => s.type === 'number') && nonNull.some((s) => s.type === 'integer')) {
    finalType = 'number';
  }
  return {
    ...primary,
    type: finalType,
    nullable: Boolean(primary.nullable || hadNull)
  };
}

function normalizeMediaSchemas(contentObj, rootDoc) {
  const media = new Map();
  if (!contentObj || typeof contentObj !== 'object') return media;
  for (const [key, entry] of Object.entries(contentObj)) {
    media.set(key.toLowerCase(), entry?.schema ? resolveAndNormalizeSchema(entry.schema, rootDoc) : null);
  }
  return media;
}

function preferredMediaKey(media) {
  const keys = [...media.keys()];
  const preferredKey =
    keys.find((k) => k === 'application/json') ||
    keys.find((k) => k.includes('json')) ||
    keys[0];
  return preferredKey;
}

function normalizeSecurityArray(secList) {
  if (!Array.isArray(secList)) return [];
  // Returns list of alternative requirement sets (each set is sorted array of scheme names)
  return secList
    .filter((item) => item && typeof item === 'object')
    .map((item) => Object.keys(item).sort());
}

/**
 * Parse text (JSON or YAML) and normalize into canonical contract model:
 * `{ contractKind, specVersion, title, operations: Map<opKey, NormalizedOperation> }`
 */
export function parseAndNormalizeContract(rawInput, modeHint = 'auto') {
  let doc = rawInput;
  let sourceFormat = 'object';

  if (typeof rawInput === 'string') {
    const trimmed = rawInput.trim();
    if (!trimmed) {
      throw new Error('Contract input cannot be empty.');
    }
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      doc = JSON.parse(trimmed);
      sourceFormat = 'json';
    } else {
      try {
        doc = JSON.parse(trimmed);
        sourceFormat = 'json';
      } catch {
        doc = parseIndentedYamlSubset(trimmed);
        sourceFormat = 'yaml';
      }
    }
  }

  if (!doc || typeof doc !== 'object') {
    throw new Error('Parsed API input must be a JSON/YAML object or array.');
  }

  const isOpenApiDoc =
    modeHint !== 'payload' &&
    !Array.isArray(doc) &&
    (typeof doc.openapi !== 'undefined' ||
      typeof doc.swagger !== 'undefined' ||
      (doc.paths && typeof doc.paths === 'object'));

  if (!isOpenApiDoc) {
    // Raw JSON Payload Mode!
    const hasEnvelope =
      !Array.isArray(doc) &&
      typeof doc === 'object' &&
      ('response' in doc || 'request' in doc) &&
      (typeof doc.endpoint === 'string' || typeof doc.__apishieldEnvelope === 'boolean');

    let method = 'POST';
    let routePath = '/json-payload/sample';
    let reqSample = undefined;
    let resSample = doc;

    if (hasEnvelope) {
      if (typeof doc.endpoint === 'string') {
        const parts = doc.endpoint.trim().split(/\s+/);
        if (parts.length >= 2) {
          method = parts[0].toUpperCase();
          routePath = parts[1];
        } else if (parts[0].startsWith('/')) {
          routePath = parts[0];
        }
      }
      reqSample = doc.request;
      resSample = doc.response;
    } else {
      method = 'GET';
      routePath = '/payload/response-sample';
    }

    const opKey = `${method} ${routePath}`;
    const operations = new Map();
    operations.set(opKey, {
      opKey,
      method,
      path: routePath,
      summary: 'Inferred from Raw JSON Payload Sample',
      security: [],
      parameters: new Map(),
      requestBody:
        reqSample !== undefined
          ? {
              required: true,
              schema: inferSchemaFromJsonSample(reqSample)
            }
          : null,
      responses: new Map([
        [
          '200',
          {
            status: '200',
            schema: inferSchemaFromJsonSample(resSample)
          }
        ]
      ])
    });

    return {
      contractKind: 'json-payload',
      sourceFormat,
      specVersion: 'JSON Sample Inference',
      title: 'Raw JSON Payload Contract',
      version: 'sample',
      operations
    };
  }

  const specVersion = doc.openapi
    ? `OpenAPI ${String(doc.openapi)}`
    : doc.swagger
      ? `Swagger ${String(doc.swagger)}`
      : 'OpenAPI 3.0';
  const isSwagger2 = Boolean(doc.swagger && String(doc.swagger).startsWith('2'));
  const rootSecurity = normalizeSecurityArray(doc.security);
  const operations = new Map();
  const unresolvedPaths = new Set();
  const reviewIssues = inspectReferences(doc);
  const pathsObj = doc.paths && typeof doc.paths === 'object' ? doc.paths : {};
  const normalizeReferenceObject = (raw, location) => {
    const resolved = resolveReferencedObject(raw, doc);
    if (!resolved && typeof raw?.$ref === 'string') {
      const reference = redactReference(raw.$ref);
      if (!reviewIssues.some((issue) => issue.reference === reference)) {
        reviewIssues.push({ reason: 'UNRESOLVED_REFERENCE', location, reference });
      }
    }
    return resolved;
  };

  for (const [routePath, pathItemRaw] of Object.entries(pathsObj)) {
    if (!pathItemRaw || typeof pathItemRaw !== 'object') continue;
    const pathItem = normalizeReferenceObject(pathItemRaw, routePath);
    if (!pathItem) {
      unresolvedPaths.add(routePath);
      continue;
    }

    const pathParams = Array.isArray(pathItem.parameters) ? pathItem.parameters : [];

    for (const m of HTTP_METHODS) {
      const op = pathItem[m];
      if (!op || typeof op !== 'object') continue;

      const methodUpper = m.toUpperCase();
      const opKey = `${methodUpper} ${routePath}`;

      // Merge path + operation parameters
      const mergedParams = new Map();
      const rawParamsList = [...pathParams, ...(Array.isArray(op.parameters) ? op.parameters : [])];
      let swaggerBodySchema = null;
      let swaggerBodyRequired = false;
      let unresolvedParameters = false;
      const swaggerFormProps = {};
      const swaggerFormReq = [];

      for (const pRaw of rawParamsList) {
        if (!pRaw || typeof pRaw !== 'object') continue;
        const p = normalizeReferenceObject(pRaw, `${opKey} parameter`);
        if (!p) unresolvedParameters = true;
        if (!p || !p.name || !p.in) continue;

        if (isSwagger2 && p.in === 'body') {
          swaggerBodyRequired = Boolean(p.required);
          swaggerBodySchema = resolveAndNormalizeSchema(p.schema || { type: 'object' }, doc);
          continue;
        }
        if (isSwagger2 && p.in === 'formData') {
          swaggerFormProps[p.name] = resolveAndNormalizeSchema(p.schema || p, doc);
          if (p.required) swaggerFormReq.push(p.name);
          continue;
        }

        const paramSchema = p.schema
          ? resolveAndNormalizeSchema(p.schema, doc)
          : resolveAndNormalizeSchema(p, doc);

        const paramId = `${p.in}:${p.name}`;
        mergedParams.set(paramId, {
          paramId,
          name: String(p.name),
          in: String(p.in),
          required: p.in === 'path' ? true : Boolean(p.required),
          default: paramSchema.default !== undefined ? paramSchema.default : p.default,
          schema: paramSchema
        });
      }

      // Normalize Request Body
      let requestBody = null;
      let unresolvedRequestBody = false;
      if (op.requestBody) {
        const rb = normalizeReferenceObject(op.requestBody, `${opKey} requestBody`);
        if (!rb) {
          unresolvedRequestBody = true;
        } else {
          const media = normalizeMediaSchemas(rb.content, doc);
          requestBody = {
            required: Boolean(rb.required),
            schema: media.get(preferredMediaKey(media)) || null,
            media
          };
        }
      } else if (swaggerBodySchema) {
        requestBody = {
          required: swaggerBodyRequired,
          schema: swaggerBodySchema
        };
      } else if (Object.keys(swaggerFormProps).length > 0) {
        requestBody = {
          required: swaggerFormReq.length > 0,
          schema: {
            type: 'object',
            nullable: false,
            properties: swaggerFormProps,
            required: swaggerFormReq
          }
        };
      }

      // Normalize Responses
      const responses = new Map();
      const rawResponses = op.responses && typeof op.responses === 'object' ? op.responses : {};
      for (const [statusCodeRaw, resObjRaw] of Object.entries(rawResponses)) {
        if (!resObjRaw || typeof resObjRaw !== 'object') continue;
        const statusCode = String(statusCodeRaw);
        const resObj = normalizeReferenceObject(resObjRaw, `${opKey} response ${statusCode}`);
        const media = normalizeMediaSchemas(resObj?.content, doc);
        const resSchema = media.size > 0
          ? media.get(preferredMediaKey(media))
          : resObj?.schema
            ? resolveAndNormalizeSchema(resObj.schema, doc)
            : null;

        responses.set(statusCode, {
          status: statusCode,
          description: resObj?.description ? String(resObj.description) : '',
          schema: resSchema,
          media: isSwagger2 ? undefined : media,
          unresolved: !resObj
        });
      }

      const effectiveSecurity =
        op.security !== undefined ? normalizeSecurityArray(op.security) : rootSecurity;

      operations.set(opKey, {
        opKey,
        method: methodUpper,
        path: routePath,
        summary: op.summary ? String(op.summary) : '',
        security: effectiveSecurity,
        parameters: mergedParams,
        unresolvedParameters,
        requestBody,
        unresolvedRequestBody,
        responses
      });
    }
  }

  return {
    contractKind: 'openapi',
    sourceFormat,
    specVersion,
    title: (doc.info && doc.info.title) ? String(doc.info.title) : 'OpenAPI Contract',
    version: (doc.info && doc.info.version) ? String(doc.info.version) : '1.0.0',
    operations,
    unresolvedPaths,
    reviewIssues
  };
}

function formatSchemaShort(s) {
  if (!s) return 'none';
  let base = s.type || 'any';
  if (s.format) base += `<${s.format}>`;
  if (Array.isArray(s.enum) && s.enum.length > 0) {
    base += `[${s.enum.join(', ')}]`;
  }
  if (s.maxLength !== undefined) base += ` (maxLength: ${s.maxLength})`;
  if (s.nullable) base += ' | null';
  return base;
}

function areTypesCompatible(oldSchema, newSchema, direction) {
  const t1 = oldSchema.type;
  const t2 = newSchema.type;

  // Null-sample transition in inferred payload mode is handled by NULLABILITY_ASYMMETRY
  if (newSchema.inferredFromNullSample && t2 === 'null') {
    return { compatible: true };
  }
  if (oldSchema.inferredFromNullSample && t1 === 'null') {
    return { compatible: true };
  }

  if (t1 === 'any' || t2 === 'any') return { compatible: true };

  if (t1 !== t2) {
    // Request contravariant: widening integer -> number is backward compatible!
    if (direction === 'REQUEST' && t1 === 'integer' && t2 === 'number') {
      return { compatible: true, safeNote: 'REQ_TYPE_WIDENED_INT_TO_NUMBER' };
    }
    // Response covariant: narrowing number -> integer is backward compatible!
    if (direction === 'RESPONSE' && t1 === 'number' && t2 === 'integer') {
      return { compatible: true, safeNote: 'RES_TYPE_NARROWED_NUMBER_TO_INT' };
    }
    return {
      compatible: false,
      reasonZh: `类型由 ${t1} 变为 ${t2}`,
      reasonEn: `type changed from ${t1} to ${t2}`
    };
  }

  // Format precision compatibility (e.g. int64 -> int32 or int32 -> int64 overflow)
  const f1 = oldSchema.format || '';
  const f2 = newSchema.format || '';
  if (f1 && f2 && f1 !== f2) {
    if ((f1 === 'int64' && f2 === 'int32') || (direction === 'RESPONSE' && f1 === 'int32' && f2 === 'int64')) {
      return {
        compatible: false,
        reasonZh: `整数位宽格式由 ${t1}<${f1}> 变为 ${t2}<${f2}>`,
        reasonEn: `numeric format changed from ${t1}<${f1}> to ${t2}<${f2}>`
      };
    }
  }

  return { compatible: true };
}

function maxAllowedStringLength(schema) {
  const limit = schema.maxLength ?? Infinity;
  if (!Array.isArray(schema.enum) || schema.enum.length === 0) return limit;
  return Math.min(limit, schema.enum.reduce((max, value) => Math.max(max, [...value].length), 0));
}

/**
 * Recursive variance-aware schema comparator.
 * `direction`: `'REQUEST'` (Contravariant) | `'RESPONSE'` (Covariant)
 */
function diffSchemas({
  oldSchema,
  newSchema,
  direction,
  method,
  routePath,
  locationPath,
  findings,
  nonBreakingChanges,
  depth = 0
}) {
  if (!oldSchema || !newSchema || depth > 16) return;
  if (oldSchema.$circularRef || newSchema.$circularRef || oldSchema.$unresolvedRef || newSchema.$unresolvedRef) return;

  const dirTag = direction === 'REQUEST' ? 'REQUEST_CONTRAVARIANT' : 'RESPONSE_COVARIANT';

  // 1. Nullability Asymmetry Check
  const oldNull = Boolean(oldSchema.nullable);
  const newNull = Boolean(newSchema.nullable);

  if (direction === 'REQUEST') {
    if (oldNull && !newNull) {
      findings.push({
        ruleId: 'NULLABILITY_ASYMMETRY',
        severity: 'CRITICAL',
        breaking: true,
        direction: dirTag,
        method,
        path: routePath,
        location: locationPath,
        beforeSummary: `${formatSchemaShort(oldSchema)} (nullable: true)`,
        afterSummary: `${formatSchemaShort(newSchema)} (nullable: false)`,
        titleZh: `请求字段 ${locationPath} 取消可空（nullable: true → false），旧客户端传 null 将被 400 拒单`,
        titleEn: `Request field ${locationPath} flipped nullable: true -> false; legacy callers sending null get HTTP 400`,
        impactZh: '逆变规则下收紧入参可空性属于破坏性变更，存量 App / 小程序传入 null 值会触发网关参数校验失败。',
        impactEn: 'Tightening request nullability violates contravariance; deployed clients sending null payloads fail validation.',
        shimAdviceZh: `在 BFF / Controller 层保留兼容归一化：\`req.${locationPath.split('.').pop()} = req.${locationPath.split('.').pop()} ?? defaultVal\`，待旧版下线后再开启强非空校验。`,
        shimAdviceEn: `Keep request normalization in BFF/validator (\`val ?? fallback\`) until legacy app builds sunset.`
      });
    } else if (!oldNull && newNull) {
      nonBreakingChanges.push({
        kind: 'REQ_NULLABLE_RELAXED',
        direction: dirTag,
        method,
        path: routePath,
        location: locationPath,
        summaryZh: `请求字段 ${locationPath} 放宽为允许传 null（逆变安全兼容）`,
        summaryEn: `Request field ${locationPath} relaxed to nullable: true (contravariant safe)`
      });
    }
  } else {
    // RESPONSE (Covariant)
    if (!oldNull && newNull) {
      const propShort = locationPath.split('.').pop();
      findings.push({
        ruleId: 'NULLABILITY_ASYMMETRY',
        severity: 'CRITICAL',
        breaking: true,
        direction: dirTag,
        method,
        path: routePath,
        location: locationPath,
        beforeSummary: `${formatSchemaShort(oldSchema)} (non-null)`,
        afterSummary: `${formatSchemaShort(newSchema)} (nullable: true)`,
        titleZh: `响应字段 ${locationPath} 变为可返回 null，将直接触发 iOS Swift / Kotlin / 小程序空指针崩溃`,
        titleEn: `Response field ${locationPath} became nullable (false -> true), crashing non-null Swift/Kotlin/TS clients`,
        impactZh: '协变规则下放宽出参为 null 会击穿客户端非空类型声明（如 Swift String 解码失败整页白屏、小程序 reading property of null）。',
        impactEn: 'Returning null on a previously non-null response field triggers Swift Codable key/value mismatch and Kotlin NPE crashes.',
        shimAdviceZh: `在网关或序列化层兜底空安全默认值：\`${propShort}: row.${propShort} ?? ""\`（数值兜底 \`0\`，数组兜底 \`[]\`），新语义改放新字段或 \`/v2\`。`,
        shimAdviceEn: `Coalesce null to a safe zero-value in your BFF serializer (\`${propShort}: data.${propShort} ?? ""\`) for v1 callers.`
      });
    } else if (oldNull && !newNull) {
      nonBreakingChanges.push({
        kind: 'RES_NULLABLE_TIGHTENED',
        direction: dirTag,
        method,
        path: routePath,
        location: locationPath,
        summaryZh: `响应字段 ${locationPath} 收紧为保证非空（协变安全加固）`,
        summaryEn: `Response field ${locationPath} tightened from nullable to non-null (covariant safe)`
      });
    }
  }

  // 2. Type & Precision Compatibility Check
  const typeCompat = areTypesCompatible(oldSchema, newSchema, direction);
  if (!typeCompat.compatible) {
    const propShort = locationPath.split('.').pop();
    findings.push({
      ruleId: 'TYPE_OR_FORMAT_INCOMPATIBLE',
      severity: 'CRITICAL',
      breaking: true,
      direction: dirTag,
      method,
      path: routePath,
      location: locationPath,
      beforeSummary: formatSchemaShort(oldSchema),
      afterSummary: formatSchemaShort(newSchema),
      titleZh: `${direction === 'REQUEST' ? '请求' : '响应'}字段 ${locationPath} ${typeCompat.reasonZh}`,
      titleEn: `${direction === 'REQUEST' ? 'Request' : 'Response'} field ${locationPath} ${typeCompat.reasonEn}`,
      impactZh: 'JSON 反序列化器与前端计算逻辑（如金额整分变字符串、数组变对象、int64 截断）会立即抛错或算错金额。',
      impactEn: 'Strict JSON decoders (Codable/Jackson/Zod) and arithmetic handlers fail immediately on wire-type or precision shifts.',
      shimAdviceZh: `保持原字段 \`${propShort}\` 为 \`${formatSchemaShort(oldSchema)}\` 不变，并并行双写新字段 \`${propShort}V2\` 供新版客户端读取。`,
      shimAdviceEn: `Preserve \`${propShort}\` as \`${formatSchemaShort(oldSchema)}\` and emit a parallel \`${propShort}V2\` field during dual-read migration.`
    });
    return;
  }

  // maxLength counts Unicode code points. Validate against the direction of the contract.
  if (oldSchema.type === 'string' && newSchema.type === 'string') {
    const compatible = direction === 'REQUEST'
      ? maxAllowedStringLength(oldSchema) <= (newSchema.maxLength ?? Infinity)
      : maxAllowedStringLength(newSchema) <= (oldSchema.maxLength ?? Infinity);
    if (!compatible) {
      findings.push({
        ruleId: 'STRING_MAX_LENGTH_INCOMPATIBLE',
        severity: 'CRITICAL',
        breaking: true,
        direction: dirTag,
        method,
        path: routePath,
        location: locationPath,
        beforeSummary: formatSchemaShort(oldSchema),
        afterSummary: formatSchemaShort(newSchema),
        titleZh: `字段 ${locationPath} 的字符串最大长度变更不兼容`,
        titleEn: `Incompatible maxLength change at ${locationPath}`,
        impactZh: direction === 'REQUEST' ? '旧版允许的请求字符串可能被拒绝。' : '新版响应可能超过旧客户端接受的长度。',
        impactEn: direction === 'REQUEST' ? 'A previously valid request string can be rejected.' : 'A new response string can exceed the previous limit.',
        shimAdviceZh: '对现有接口保留旧长度约束，或在新契约中发布变更。',
        shimAdviceEn: 'Preserve the previous length contract for existing callers or version the change.'
      });
    }
  }

  // 3. Enum Variance Asymmetry Check
  const oldEnums = Array.isArray(oldSchema.enum) ? oldSchema.enum : null;
  const newEnums = Array.isArray(newSchema.enum) ? newSchema.enum : null;

  if (direction === 'REQUEST') {
    if (!oldEnums && newEnums && newEnums.length > 0) {
      findings.push({
        ruleId: 'ENUM_VARIANCE_ASYMMETRY',
        severity: 'CRITICAL',
        breaking: true,
        direction: dirTag,
        method,
        path: routePath,
        location: locationPath,
        beforeSummary: 'string (unconstrained)',
        afterSummary: `enum [${newEnums.join(', ')}]`,
        titleZh: `请求字段 ${locationPath} 从自由字符串收窄为固定枚举 [${newEnums.join(', ')}]`,
        titleEn: `Request field ${locationPath} constrained from free string to enum [${newEnums.join(', ')}]`,
        impactZh: '存量客户端传入枚举列表之外的历史值将被直接拦截拒单。',
        impactEn: 'Callers sending previously valid strings outside the new enum set will be rejected.',
        shimAdviceZh: '先在服务端对非标准旧入参做映射兼容并打点观测，确认 0 流量后再开启强枚举拒绝。',
        shimAdviceEn: 'Map legacy string values at the ingress layer and log metrics before enforcing strict enum validation.'
      });
    } else if (oldEnums && newEnums) {
      const removedVals = oldEnums.filter((v) => !newEnums.includes(v));
      const addedVals = newEnums.filter((v) => !oldEnums.includes(v));
      if (removedVals.length > 0) {
        findings.push({
          ruleId: 'ENUM_VARIANCE_ASYMMETRY',
          severity: 'CRITICAL',
          breaking: true,
          direction: dirTag,
          method,
          path: routePath,
          location: locationPath,
          beforeSummary: `enum [${oldEnums.join(', ')}]`,
          afterSummary: `enum [${newEnums.join(', ')}]`,
          titleZh: `请求枚举 ${locationPath} 收窄删除了 [${removedVals.join(', ')}]，旧版客户端发起请求将报错`,
          titleEn: `Request enum ${locationPath} narrowed (removed: ${removedVals.join(', ')})`,
          impactZh: '逆变规则下删减请求枚举值会导致仍在展示旧选项的 App / 小程序提交失败。',
          impactEn: 'Removing accepted request enum members breaks live mobile/web clients still offering those choices.',
          shimAdviceZh: `在服务端网关继续接收 \`${removedVals.join('/')}\` 并内部路由降级或返回友好业务提示码，勿直接 HTTP 400。`,
          shimAdviceEn: `Continue accepting \`${removedVals.join(', ')}\` in the request validator and map or gracefully degrade server-side.`
        });
      }
      if (addedVals.length > 0) {
        nonBreakingChanges.push({
          kind: 'REQ_ENUM_WIDENED',
          direction: dirTag,
          method,
          path: routePath,
          location: locationPath,
          summaryZh: `请求枚举 ${locationPath} 扩充支持新值 [${addedVals.join(', ')}]（逆变向下兼容）`,
          summaryEn: `Request enum ${locationPath} widened with [${addedVals.join(', ')}] (contravariant safe)`
        });
      }
    }
  } else {
    // RESPONSE (Covariant)
    if (oldEnums && newEnums) {
      const addedVals = newEnums.filter((v) => !oldEnums.includes(v));
      const removedVals = oldEnums.filter((v) => !newEnums.includes(v));
      if (addedVals.length > 0) {
        findings.push({
          ruleId: 'ENUM_VARIANCE_ASYMMETRY',
          severity: 'HIGH',
          breaking: true,
          direction: dirTag,
          method,
          path: routePath,
          location: locationPath,
          beforeSummary: `enum [${oldEnums.join(', ')}]`,
          afterSummary: `enum [${newEnums.join(', ')}]`,
          titleZh: `响应枚举 ${locationPath} 扩容新增 [${addedVals.join(', ')}]，将击穿客户端强类型枚举 / 穷尽 switch`,
          titleEn: `Response enum ${locationPath} widened with [${addedVals.join(', ')}], breaking exhaustive client enum decoders`,
          impactZh: 'iOS Swift Codable / Kotlin / Java 若未配 unknown 默认回退，收到未知枚举字串会直接抛解码异常导致整单列表挂死。',
          impactEn: 'Swift/Kotlin/Rust exhaustive enum decoders without an unknown fallback throw deserialization exceptions on unrecognized values.',
          shimAdviceZh: `通过请求头 \`X-App-Version\` 对旧版客户端将 \`${addedVals[0]}\` 降级映射为既有状态 \`${oldEnums[oldEnums.length - 1] || 'UNKNOWN'}\`，细粒度状态放扩展字段 \`subStatus\`。`,
          shimAdviceEn: `Gate new enum values behind \`X-Client-Version\`, mapping \`${addedVals[0]}\` back to \`${oldEnums[oldEnums.length - 1] || 'DEFAULT'}\` for older clients.`
        });
      }
      if (removedVals.length > 0) {
        nonBreakingChanges.push({
          kind: 'RES_ENUM_NARROWED',
          direction: dirTag,
          method,
          path: routePath,
          location: locationPath,
          summaryZh: `响应枚举 ${locationPath} 收敛不再下发 [${removedVals.join(', ')}]（协变安全兼容）`,
          summaryEn: `Response enum ${locationPath} narrowed by retiring [${removedVals.join(', ')}] (covariant safe)`
        });
      }
    }
  }

  // 4. Object Properties Variance Check
  if (oldSchema.type === 'object' || newSchema.type === 'object') {
    const oldProps = oldSchema.properties || {};
    const newProps = newSchema.properties || {};
    const oldReqSet = new Set(oldSchema.required || []);
    const newReqSet = new Set(newSchema.required || []);

    const allKeys = new Set([...Object.keys(oldProps), ...Object.keys(newProps)]);

    for (const propKey of allKeys) {
      const childLoc = `${locationPath}.${propKey}`;
      const inOld = Object.prototype.hasOwnProperty.call(oldProps, propKey);
      const inNew = Object.prototype.hasOwnProperty.call(newProps, propKey);

      if (direction === 'REQUEST') {
        if (!inOld && inNew) {
          const addedSchema = newProps[propKey];
          const isReq = newReqSet.has(propKey);
          const hasDefault = addedSchema && addedSchema.default !== undefined;
          if (isReq && !hasDefault) {
            findings.push({
              ruleId: 'REQ_REQUIRED_PARAM_OR_PROP_ADDED',
              severity: 'CRITICAL',
              breaking: true,
              direction: dirTag,
              method,
              path: routePath,
              location: childLoc,
              beforeSummary: 'absent',
              afterSummary: `required ${formatSchemaShort(addedSchema)}`,
              titleZh: `请求体新增无默认值的必填字段 ${childLoc}`,
              titleEn: `Added required request property ${childLoc} without server default`,
              impactZh: '线上存量客户端未传该新字段，升级瞬间所有旧版提交将 100% 校验失败报错。',
              impactEn: 'Existing clients do not send this field; every legacy request will fail schema validation immediately.',
              shimAdviceZh: `将该字段改为选填（从 \`required\` 移除），并在服务端为缺省请求填充安全默认值。`,
              shimAdviceEn: `Make \`${propKey}\` optional in v1 and populate a deterministic server-side default when omitted.`
            });
          } else {
            nonBreakingChanges.push({
              kind: 'REQ_OPTIONAL_PROP_ADDED',
              direction: dirTag,
              method,
              path: routePath,
              location: childLoc,
              summaryZh: `请求体新增选填/带默认值字段 ${childLoc}（向下兼容）`,
              summaryEn: `Added optional/defaulted request property ${childLoc} (backward compatible)`
            });
          }
        } else if (inOld && !inNew) {
          // Removing a previously required/accepted request field when clients still send it: safe if server ignores unknown fields, warn if required removed? Actually relaxing request is generally safe unless strict additionalProperties: false, record as non-breaking or note.
          nonBreakingChanges.push({
            kind: 'REQ_PROP_RETIRED',
            direction: dirTag,
            method,
            path: routePath,
            location: childLoc,
            summaryZh: `请求体退休字段 ${childLoc}（请确认网关未开启 additionalProperties: false 强拒未知字段）`,
            summaryEn: `Retired request property ${childLoc} (ensure server ignores extra fields from legacy callers)`
          });
        } else if (inOld && inNew) {
          const wasReq = oldReqSet.has(propKey);
          const nowReq = newReqSet.has(propKey);
          const hasDefault = newProps[propKey] && newProps[propKey].default !== undefined;
          if (!wasReq && nowReq && !hasDefault) {
            findings.push({
              ruleId: 'REQ_REQUIRED_PARAM_OR_PROP_ADDED',
              severity: 'CRITICAL',
              breaking: true,
              direction: dirTag,
              method,
              path: routePath,
              location: childLoc,
              beforeSummary: `optional ${formatSchemaShort(oldProps[propKey])}`,
              afterSummary: `required ${formatSchemaShort(newProps[propKey])}`,
              titleZh: `请求体选填字段 ${childLoc} 被升级为必填且无默认值`,
              titleEn: `Optional request property ${childLoc} promoted to required without default`,
              impactZh: '未传该选填项的存量调用方将在新版发布后立即收到 400/422 错误。',
              impactEn: 'Callers omitting this previously optional field will immediately receive HTTP 400/422.',
              shimAdviceZh: `保持 \`${propKey}\` 为选填并在业务层补齐兜底逻辑，或仅在 \`/v2\` 新路由强制必填。`,
              shimAdviceEn: `Keep \`${propKey}\` optional on v1 and apply a server fallback when omitted.`
            });
          } else if (wasReq && !nowReq) {
            nonBreakingChanges.push({
              kind: 'REQ_PROP_RELAXED_TO_OPTIONAL',
              direction: dirTag,
              method,
              path: routePath,
              location: childLoc,
              summaryZh: `请求体字段 ${childLoc} 由必填放宽为选填（逆变安全兼容）`,
              summaryEn: `Request property ${childLoc} relaxed from required to optional (contravariant safe)`
            });
          }
          diffSchemas({
            oldSchema: oldProps[propKey],
            newSchema: newProps[propKey],
            direction,
            method,
            routePath,
            locationPath: childLoc,
            findings,
            nonBreakingChanges,
            depth: depth + 1
          });
        }
      } else {
        // RESPONSE (Covariant)
        if (inOld && !inNew) {
          findings.push({
            ruleId: 'RES_REQUIRED_PROP_REMOVED_OR_MADE_OPTIONAL',
            severity: 'CRITICAL',
            breaking: true,
            direction: dirTag,
            method,
            path: routePath,
            location: childLoc,
            beforeSummary: `${oldReqSet.has(propKey) ? 'required' : 'documented'} ${formatSchemaShort(oldProps[propKey])}`,
            afterSummary: 'removed',
            titleZh: `响应体删除了既有字段 ${childLoc}，依赖该字段的旧客户端将渲染异常或闪退`,
            titleEn: `Response property ${childLoc} removed, breaking typed decoders and UI bindings`,
            impactZh: '已发版客户端仍在读取或反序列化该属性，直接移除会导致数据缺失、金额显示 NaN 或解码抛错。',
            impactEn: 'Live mobile/mini-program/partner clients reading or decoding this key will crash or render broken state.',
            shimAdviceZh: `恢复输出 \`${propKey}\`（标记 \`deprecated: true\` 保留至少一个 Sunset 周期），待旧版流量归零后再下线。`,
            shimAdviceEn: `Restore \`${propKey}\` with \`deprecated: true\` and retain a BFF compatibility projection through the sunset window.`
          });
        } else if (!inOld && inNew) {
          nonBreakingChanges.push({
            kind: 'RES_PROP_ADDED',
            direction: dirTag,
            method,
            path: routePath,
            location: childLoc,
            summaryZh: `响应体新增字段 ${childLoc}（协变向下兼容）`,
            summaryEn: `Added response property ${childLoc} (covariant backward compatible)`
          });
        } else if (inOld && inNew) {
          const wasReq = oldReqSet.has(propKey);
          const nowReq = newReqSet.has(propKey);
          if (wasReq && !nowReq) {
            findings.push({
              ruleId: 'RES_REQUIRED_PROP_REMOVED_OR_MADE_OPTIONAL',
              severity: 'CRITICAL',
              breaking: true,
              direction: dirTag,
              method,
              path: routePath,
              location: childLoc,
              beforeSummary: `required ${formatSchemaShort(oldProps[propKey])}`,
              afterSummary: `optional ${formatSchemaShort(newProps[propKey])}`,
              titleZh: `响应体必填字段 ${childLoc} 被降级为可缺省（optional），将击穿强类型客户端解码`,
              titleEn: `Required response property ${childLoc} demoted to optional, breaking non-optional client models`,
              impactZh: 'Swift Codable / Kotlin / TypeScript 强类型 SDK 按必返字段生成非可选属性，一旦服务端省略该键即整包解码失败。',
              impactEn: 'Generated SDKs treat required response keys as non-optional; omitting the key fails entire payload decoding.',
              shimAdviceZh: `继续将 \`${propKey}\` 保持在 \`required\` 列表中并始终返回确定性兜底值。`,
              shimAdviceEn: `Keep \`${propKey}\` in \`required\` and always emit a deterministic fallback value.`
            });
          } else if (!wasReq && nowReq) {
            nonBreakingChanges.push({
              kind: 'RES_PROP_PROMOTED_REQUIRED',
              direction: dirTag,
              method,
              path: routePath,
              location: childLoc,
              summaryZh: `响应体字段 ${childLoc} 升级为始终必返（协变安全加固）`,
              summaryEn: `Response property ${childLoc} promoted from optional to always-present required (covariant safe)`
            });
          }
          diffSchemas({
            oldSchema: oldProps[propKey],
            newSchema: newProps[propKey],
            direction,
            method,
            routePath,
            locationPath: childLoc,
            findings,
            nonBreakingChanges,
            depth: depth + 1
          });
        }
      }
    }
  }

  // 5. Array Items Variance Check
  if (oldSchema.type === 'array' && newSchema.type === 'array' && oldSchema.items && newSchema.items) {
    diffSchemas({
      oldSchema: oldSchema.items,
      newSchema: newSchema.items,
      direction,
      method,
      routePath,
      locationPath: `${locationPath}[]`,
      findings,
      nonBreakingChanges,
      depth: depth + 1
    });
  }
}

function isSecurityTightened(oldSec, newSec) {
  const oldPublic = oldSec.length === 0 || oldSec.some((s) => s.length === 0);
  const newPublic = newSec.length === 0 || newSec.some((s) => s.length === 0);

  if (oldPublic && !newPublic) {
    return {
      tightened: true,
      before: 'public (no auth)',
      after: newSec.map((s) => s.join('+')).join(' | ')
    };
  }
  if (!oldPublic && !newPublic) {
    // Every previously valid auth option should remain satisfied by at least one option in newSec
    for (const oldCombo of oldSec) {
      const stillSupported = newSec.some((newCombo) =>
        newCombo.every((reqScheme) => oldCombo.includes(reqScheme))
      );
      if (!stillSupported) {
        return {
          tightened: true,
          before: oldSec.map((s) => s.join('+')).join(' | '),
          after: newSec.map((s) => s.join('+')).join(' | ')
        };
      }
    }
  }
  return { tightened: false };
}

function compareMediaSchemas(oldMedia, newMedia, context) {
  const primaryKey = preferredMediaKey(oldMedia);
  for (const [mediaType, oldSchema] of oldMedia) {
    const mediaFamily = `${mediaType.split('/')[0]}/*`;
    const nextKey = [mediaType, mediaFamily, '*/*'].find((key) => newMedia.has(key));
    const location = mediaType === primaryKey ? context.locationPath : `${context.locationPath}[${mediaType}]`;
    if (nextKey === undefined) {
      context.findings.push({
        ruleId: 'MEDIA_TYPE_REMOVED',
        severity: 'CRITICAL',
        breaking: true,
        direction: context.direction === 'REQUEST' ? 'REQUEST_CONTRAVARIANT' : 'RESPONSE_COVARIANT',
        method: context.method,
        path: context.routePath,
        location: `${context.locationPath}.content[${mediaType}]`,
        beforeSummary: mediaType,
        afterSummary: 'media type removed',
        titleZh: `移除原接口声明的媒体类型 ${mediaType}`,
        titleEn: `Removed the previously declared media type ${mediaType}`,
        impactZh: '既有调用方指定的请求或响应格式可能不再可用。',
        impactEn: 'Existing callers using this request or response format can no longer rely on it.',
        shimAdviceZh: '继续提供原格式，或通过版本升级迁移。',
        shimAdviceEn: 'Keep the original media type available or version the change.'
      });
      continue;
    }
    diffSchemas({ ...context, oldSchema, newSchema: newMedia.get(nextKey), locationPath: location });
  }
}

function buildMigrationAndChangelog({ baseContract, headContract, findings, nonBreakingChanges, semverRecommendation, reviewIssues }) {
  const nextSunsetDate = '2027-03-01';
  const shimLinesZh = [];
  const shimLinesEn = [];

  if (reviewIssues.length > 0) {
    shimLinesZh.push('// MANUAL_REVIEW：契约引用无法核实。请先将引用展开到输入文件中，再重新审计。');
    shimLinesEn.push('// MANUAL_REVIEW: Contract references could not be verified. Supply bundled specs and rerun.');
  }
  if (findings.length === 0 && reviewIssues.length === 0) {
    shimLinesZh.push('// 本次实现覆盖的规则未检出破坏性变更。');
    shimLinesZh.push(`// 推荐直接按 ${semverRecommendation} 版本号滚动发布。`);
    shimLinesEn.push('// No breaking changes found by the implemented compatibility rules.');
    shimLinesEn.push(`// Recommended version bump: ${semverRecommendation}.`);
  }
  if (findings.length > 0) {
    shimLinesZh.push(`// ApiShield BFF 向下兼容适配垫片与 Sunset 渐进下线方案（推荐版本跳跃：${semverRecommendation}）`);
    shimLinesZh.push('// 1. 响应头注入 RFC 8594 标准弃用预告，观测存量旧版客户端真实尾流：');
    shimLinesZh.push(`res.setHeader('Deprecation', 'true');`);
    shimLinesZh.push(`res.setHeader('Sunset', 'Mon, 01 Mar 2027 00:00:00 GMT');`);
    shimLinesZh.push(`res.setHeader('Link', '</v2>; rel="successor-version"');`);
    shimLinesZh.push('');
    shimLinesZh.push('// 2. 针对本次检出的破坏项逐条挂载网关兼容层（避免旧版小程序 / iOS / Android 闪退）：');

    shimLinesEn.push(`// ApiShield BFF Backward-Compatible Shim & RFC 8594 Sunset Plan (Recommended Bump: ${semverRecommendation})`);
    shimLinesEn.push('// 1. Emit standard deprecation & sunset headers while tracking legacy client traffic:');
    shimLinesEn.push(`res.setHeader('Deprecation', 'true');`);
    shimLinesEn.push(`res.setHeader('Sunset', 'Mon, 01 Mar 2027 00:00:00 GMT');`);
    shimLinesEn.push(`res.setHeader('Link', '</v2>; rel="successor-version"');`);
    shimLinesEn.push('');
    shimLinesEn.push('// 2. Apply targeted request/response shims for legacy clients:');

    findings.forEach((f, idx) => {
      shimLinesZh.push(`// [${idx + 1}] ${f.method} ${f.path} (${f.ruleId} @ ${f.location})`);
      shimLinesZh.push(`// -> ${f.shimAdviceZh}`);
      shimLinesEn.push(`// [${idx + 1}] ${f.method} ${f.path} (${f.ruleId} @ ${f.location})`);
      shimLinesEn.push(`// -> ${f.shimAdviceEn}`);
    });
  }

  // Build Customer-Facing Changelog Markdown (ZH & EN)
  const mdZh = [];
  mdZh.push(`# 接口变更公告（${headContract.title} · 建议版本级别：\`${semverRecommendation}\`）`);
  mdZh.push('');
  mdZh.push(`- **对比基准**：\`${baseContract.specVersion}\`（${baseContract.version}） → \`${headContract.specVersion}\`（${headContract.version}）`);
  mdZh.push(`- **破坏性变更数**：\`${findings.length}\` 处 | **向下兼容增量变更**：\`${nonBreakingChanges.length}\` 处`);
  if (findings.length > 0) {
    mdZh.push(`- **旧版兼容过渡截止日（Sunset）**：\`${nextSunsetDate}\`（请移动端与外部调用方在此日期前升级至新契约）`);
    mdZh.push('');
    mdZh.push('## ⚠️ 破坏性变更与升级必改清单（Breaking Changes）');
    mdZh.push('');
    mdZh.push('| 级别 | 接口路径 | 位置 | 旧契约 | 新契约 | 调用方适配指南 |');
    mdZh.push('| :--- | :--- | :--- | :--- | :--- | :--- |');
    for (const f of findings) {
      mdZh.push(
        `| **${f.severity}** | \`${f.method} ${f.path}\` | \`${f.location}\` | \`${f.beforeSummary}\` | \`${f.afterSummary}\` | ${f.shimAdviceZh} |`
      );
    }
  }
  if (nonBreakingChanges.length > 0) {
    mdZh.push('');
    mdZh.push('## ✨ 向下兼容新增与放宽能力（Non-Breaking Additions）');
    mdZh.push('');
    for (const nb of nonBreakingChanges) {
      mdZh.push(`- \`${nb.method} ${nb.path}\`（\`${nb.location}\`）：${nb.summaryZh}`);
    }
  }

  const mdEn = [];
  mdEn.push(`# API Release Changelog (${headContract.title} · Recommended SemVer: \`${semverRecommendation}\`)`);
  mdEn.push('');
  mdEn.push(`- **Compared Specs**: \`${baseContract.specVersion}\` (${baseContract.version}) → \`${headContract.specVersion}\` (${headContract.version})`);
  mdEn.push(`- **Breaking Hazards**: \`${findings.length}\` | **Backward-Compatible Additions**: \`${nonBreakingChanges.length}\``);
  if (findings.length > 0) {
    mdEn.push(`- **Legacy v1 Sunset Date**: \`${nextSunsetDate}\``);
    mdEn.push('');
    mdEn.push('## ⚠️ Breaking Changes & Integrator Migration Matrix');
    mdEn.push('');
    mdEn.push('| Severity | Endpoint | Location | Previous | Next | Migration / BFF Shim Action |');
    mdEn.push('| :--- | :--- | :--- | :--- | :--- | :--- |');
    for (const f of findings) {
      mdEn.push(
        `| **${f.severity}** | \`${f.method} ${f.path}\` | \`${f.location}\` | \`${f.beforeSummary}\` | \`${f.afterSummary}\` | ${f.shimAdviceEn} |`
      );
    }
  }
  if (nonBreakingChanges.length > 0) {
    mdEn.push('');
    mdEn.push('## ✨ Backward-Compatible Enhancements');
    mdEn.push('');
    for (const nb of nonBreakingChanges) {
      mdEn.push(`- \`${nb.method} ${nb.path}\` (\`${nb.location}\`): ${nb.summaryEn}`);
    }
  }

  if (reviewIssues.length > 0) {
    mdZh.push('', '## MANUAL_REVIEW · 契约需复核', '', '请提供展开引用的规范文件，复核完成前暂勿据此放行。');
    mdEn.push('', '## MANUAL_REVIEW · Incomplete contract analysis', '', 'Supply bundled specs and rerun before approving the release.');
    for (const { side, location, reference } of reviewIssues) {
      const entry = `- ${side} · ${escapeReviewMarkdown(location)} → ${escapeReviewMarkdown(reference)}`;
      mdZh.push(entry);
      mdEn.push(entry);
    }
  }

  return {
    migrationGuide: {
      zh: shimLinesZh.join('\n'),
      en: shimLinesEn.join('\n')
    },
    changelogMarkdown: {
      zh: mdZh.join('\n'),
      en: mdEn.join('\n')
    }
  };
}

/**
 * Core deterministic API contract diff (`diffApiContracts`).
 */
export function diffApiContracts(baseInput, headInput, options = {}) {
  const mode = options.mode || 'auto';
  const baseContract = parseAndNormalizeContract(baseInput, mode);
  const headContract = parseAndNormalizeContract(headInput, mode);

  const findings = [];
  const nonBreakingChanges = [];
  const reviewIssues = [
    ...(baseContract.reviewIssues ?? []).map((issue) => ({ side: 'base', ...issue })),
    ...(headContract.reviewIssues ?? []).map((issue) => ({ side: 'head', ...issue }))
  ];
  const requiresManualReview = reviewIssues.length > 0;

  // Compare every operation in Base against Head
  for (const [opKey, oldOp] of baseContract.operations.entries()) {
    const newOp = headContract.operations.get(opKey);
    if (!newOp) {
      if (headContract.unresolvedPaths?.has(oldOp.path)) continue;
      findings.push({
        ruleId: 'ENDPOINT_OR_METHOD_REMOVED',
        severity: 'CRITICAL',
        breaking: true,
        direction: 'ENDPOINT_CONTRACT',
        method: oldOp.method,
        path: oldOp.path,
        location: opKey,
        beforeSummary: `${oldOp.method} ${oldOp.path} (active)`,
        afterSummary: 'removed (HTTP 404/405)',
        titleZh: `接口 ${oldOp.method} ${oldOp.path} 被直接删除下线`,
        titleEn: `Endpoint ${oldOp.method} ${oldOp.path} was removed`,
        impactZh: '驻留在用户手机上的旧版 App 与小程序仍在调用该路由，上线后将直接返回 404 / 405 导致业务中断。',
        impactEn: 'Live mobile apps, mini-programs, and external webhooks calling this route will immediately fail with HTTP 404/405.',
        shimAdviceZh: `保留 \`${oldOp.method} ${oldOp.path}\` 代理转发至新内部服务，响应头附加 \`Sunset\` 并观测 30 天零流量后再下线。`,
        shimAdviceEn: `Keep \`${oldOp.method} ${oldOp.path}\` as a thin proxy adapter to the new handler until legacy client traffic drops to 0.`
      });
      continue;
    }

    // 1. Auth & Security Check
    const secCheck = isSecurityTightened(oldOp.security, newOp.security);
    if (secCheck.tightened) {
      findings.push({
        ruleId: 'AUTH_OR_STATUS_BREAKING',
        severity: 'CRITICAL',
        breaking: true,
        direction: 'ENDPOINT_CONTRACT',
        method: oldOp.method,
        path: oldOp.path,
        location: 'security',
        beforeSummary: secCheck.before,
        afterSummary: secCheck.after,
        titleZh: `接口 ${oldOp.method} ${oldOp.path} 新增鉴权要求或移除了既有鉴权方式`,
        titleEn: `Security requirement tightened on ${oldOp.method} ${oldOp.path} (${secCheck.before} -> ${secCheck.after})`,
        impactZh: '未携带新凭证头的免登录页面或旧版合作伙伴回调将直接触发 HTTP 401 / 403。',
        impactEn: 'Unauthenticated callers or integrations using the retired auth scheme will immediately fail with HTTP 401/403.',
        shimAdviceZh: '在网关支持双鉴权过渡期或将强鉴权能力挂载于独立新路径 `/v2/...`。',
        shimAdviceEn: 'Accept both legacy and new auth schemes during a dual-auth window, or expose the protected route on `/v2/...`.'
      });
    }

    // 2. Request Parameters (query, header, path, cookie)
    const allParamIds = new Set([...oldOp.parameters.keys(), ...newOp.parameters.keys()]);
    for (const paramId of allParamIds) {
      const oldP = oldOp.parameters.get(paramId);
      const newP = newOp.parameters.get(paramId);
      const locLabel = `param.${paramId}`;

      if (!oldP && newP) {
        if (oldOp.unresolvedParameters) continue;
        const hasDefault = newP.default !== undefined;
        if (newP.required && !hasDefault) {
          findings.push({
            ruleId: 'REQ_REQUIRED_PARAM_OR_PROP_ADDED',
            severity: 'CRITICAL',
            breaking: true,
            direction: 'REQUEST_CONTRAVARIANT',
            method: oldOp.method,
            path: oldOp.path,
            location: locLabel,
            beforeSummary: 'absent',
            afterSummary: `required ${newP.in} (${formatSchemaShort(newP.schema)})`,
            titleZh: `新增无默认值的必填请求参数/请求头 ${newP.in}:${newP.name}`,
            titleEn: `Added required ${newP.in} parameter "${newP.name}" without default`,
            impactZh: '旧版客户端不会自动携带新请求头或查询参数，发布后旧请求将被网关直接拦截返回 400。',
            impactEn: 'Deployed clients do not send this header/query parameter and will fail validation with HTTP 400.',
            shimAdviceZh: `将 \`${newP.name}\` 设为选填，若旧客户端未传则在服务端自动生成幂等键或回退默认值。`,
            shimAdviceEn: `Keep \`${newP.name}\` optional on v1 and synthesize a server fallback when absent.`
          });
        } else {
          nonBreakingChanges.push({
            kind: 'REQ_OPTIONAL_PARAM_ADDED',
            direction: 'REQUEST_CONTRAVARIANT',
            method: oldOp.method,
            path: oldOp.path,
            location: locLabel,
            summaryZh: `新增选填请求参数 ${newP.in}:${newP.name}（向下兼容）`,
            summaryEn: `Added optional ${newP.in} parameter "${newP.name}" (backward compatible)`
          });
        }
      } else if (oldP && newP) {
        if (!oldP.required && newP.required && newP.default === undefined) {
          findings.push({
            ruleId: 'REQ_REQUIRED_PARAM_OR_PROP_ADDED',
            severity: 'CRITICAL',
            breaking: true,
            direction: 'REQUEST_CONTRAVARIANT',
            method: oldOp.method,
            path: oldOp.path,
            location: locLabel,
            beforeSummary: `optional ${oldP.in}`,
            afterSummary: `required ${newP.in}`,
            titleZh: `既有选填参数 ${newP.in}:${newP.name} 被改为必填`,
            titleEn: `Optional ${newP.in} parameter "${newP.name}" became required without default`,
            impactZh: '省略该参数的既有调用方将立即报错。',
            impactEn: 'Existing callers omitting this parameter will fail with HTTP 400.',
            shimAdviceZh: `恢复 \`${newP.name}\` 为选填并在服务端提供默认兜底值。`,
            shimAdviceEn: `Restore \`${newP.name}\` as optional with a deterministic default.`
          });
        } else if (oldP.required && !newP.required) {
          nonBreakingChanges.push({
            kind: 'REQ_PARAM_RELAXED',
            direction: 'REQUEST_CONTRAVARIANT',
            method: oldOp.method,
            path: oldOp.path,
            location: locLabel,
            summaryZh: `请求参数 ${newP.in}:${newP.name} 由必填放宽为选填（逆变安全兼容）`,
            summaryEn: `Parameter ${newP.in}:${newP.name} relaxed from required to optional (contravariant safe)`
          });
        }
        diffSchemas({
          oldSchema: oldP.schema,
          newSchema: newP.schema,
          direction: 'REQUEST',
          method: oldOp.method,
          routePath: oldOp.path,
          locationPath: locLabel,
          findings,
          nonBreakingChanges
        });
      }
    }

    // 3. Request Body Check
    if (!oldOp.requestBody && newOp.requestBody && !oldOp.unresolvedRequestBody) {
      if (newOp.requestBody.required) {
        findings.push({
          ruleId: 'REQ_REQUIRED_PARAM_OR_PROP_ADDED',
          severity: 'CRITICAL',
          breaking: true,
          direction: 'REQUEST_CONTRAVARIANT',
          method: oldOp.method,
          path: oldOp.path,
          location: 'requestBody',
          beforeSummary: 'no body',
          afterSummary: `required ${formatSchemaShort(newOp.requestBody.schema)}`,
          titleZh: `接口 ${oldOp.method} ${oldOp.path} 新增必填请求体 requestBody`,
          titleEn: `Added required requestBody on ${oldOp.method} ${oldOp.path}`,
          impactZh: '原先不传 Body 的调用方将直接触发 400/415 错误。',
          impactEn: 'Callers sending empty bodies will immediately fail with HTTP 400/415.',
          shimAdviceZh: '将 `requestBody.required` 设为 `false` 并允许空对象 `{}` 默认兜底。',
          shimAdviceEn: 'Mark `requestBody.required: false` and default empty payloads to `{}`.'
        });
      } else {
        nonBreakingChanges.push({
          kind: 'REQ_OPTIONAL_BODY_ADDED',
          direction: 'REQUEST_CONTRAVARIANT',
          method: oldOp.method,
          path: oldOp.path,
          location: 'requestBody',
          summaryZh: '新增选填请求体 requestBody（向下兼容）',
          summaryEn: 'Added optional requestBody (backward compatible)'
        });
      }
    } else if (oldOp.requestBody && newOp.requestBody) {
      if (!oldOp.requestBody.required && newOp.requestBody.required) {
        findings.push({
          ruleId: 'REQ_REQUIRED_PARAM_OR_PROP_ADDED',
          severity: 'CRITICAL',
          breaking: true,
          direction: 'REQUEST_CONTRAVARIANT',
          method: oldOp.method,
          path: oldOp.path,
          location: 'requestBody',
          beforeSummary: 'optional requestBody',
          afterSummary: 'required requestBody',
          titleZh: `接口 ${oldOp.method} ${oldOp.path} 将选填 requestBody 升级为必填`,
          titleEn: `Promoted optional requestBody to required on ${oldOp.method} ${oldOp.path}`,
          impactZh: '未传请求体的既有请求将被网关拒绝。',
          impactEn: 'Requests omitting the optional body will fail validation.',
          shimAdviceZh: '保持 `requestBody.required: false` 兼容空包请求。',
          shimAdviceEn: 'Keep `requestBody.required: false` for v1 callers.'
        });
      }
      const requestContext = {
        oldSchema: oldOp.requestBody.schema,
        newSchema: newOp.requestBody.schema,
        direction: 'REQUEST',
        method: oldOp.method,
        routePath: oldOp.path,
        locationPath: 'req.body',
        findings,
        nonBreakingChanges
      };
      if (oldOp.requestBody.media && newOp.requestBody.media) {
        compareMediaSchemas(oldOp.requestBody.media, newOp.requestBody.media, requestContext);
      } else {
        diffSchemas(requestContext);
      }
    }

    // 4. Responses Check (2xx Status Removal & Covariant Response Schema Diff)
    for (const [status, oldRes] of oldOp.responses.entries()) {
      const is2xx = /^2(?:\d\d|XX)$/i.test(status);
      const newRes = newOp.responses.get(status);
      if (!newRes) {
        if (is2xx) {
          findings.push({
            ruleId: 'AUTH_OR_STATUS_BREAKING',
            severity: 'CRITICAL',
            breaking: true,
            direction: 'ENDPOINT_CONTRACT',
            method: oldOp.method,
            path: oldOp.path,
            location: `res.${status}`,
            beforeSummary: `HTTP ${status} documented`,
            afterSummary: 'status removed',
            titleZh: `删除了既有成功响应状态码 HTTP ${status}`,
            titleEn: `Removed documented success status code HTTP ${status} on ${oldOp.method} ${oldOp.path}`,
            impactZh: '按状态码分支判断（如强校验 `res.status === 201`）的客户端会将新状态码误判为失败。',
            impactEn: 'Clients checking exact HTTP status codes (e.g., `status === 201`) will treat the response as an error.',
            shimAdviceZh: `对旧版调用方继续返回 HTTP ${status} 状态码及原响应包结构。`,
            shimAdviceEn: `Preserve HTTP ${status} for v1 callers or negotiate behavior via \`Accept-Version\`.`
          });
        }
        continue;
      }

      if (!is2xx || oldRes.unresolved || newRes.unresolved) continue;
      if (oldRes.media?.size > 0 && newRes.media) {
        compareMediaSchemas(oldRes.media, newRes.media, {
          direction: 'RESPONSE',
          method: oldOp.method,
          routePath: oldOp.path,
          locationPath: `res[${status}]`,
          findings,
          nonBreakingChanges
        });
      } else if (oldRes.schema && newRes.schema) {
        diffSchemas({
          oldSchema: oldRes.schema,
          newSchema: newRes.schema,
          direction: 'RESPONSE',
          method: oldOp.method,
          routePath: oldOp.path,
          locationPath: `res[${status}]`,
          findings,
          nonBreakingChanges
        });
      } else if (oldRes.schema && !newRes.schema) {
        findings.push({
          ruleId: 'RES_REQUIRED_PROP_REMOVED_OR_MADE_OPTIONAL',
          severity: 'CRITICAL',
          breaking: true,
          direction: 'RESPONSE_COVARIANT',
          method: oldOp.method,
          path: oldOp.path,
          location: `res[${status}]`,
          beforeSummary: formatSchemaShort(oldRes.schema),
          afterSummary: 'empty body',
          titleZh: `成功状态码 HTTP ${status} 的 JSON 响应体被清空移除`,
          titleEn: `Removed response body schema for HTTP ${status} on ${oldOp.method} ${oldOp.path}`,
          impactZh: '调用 `res.json()` 解析返回包的客户端将直接抛出 JSON 解析异常。',
          impactEn: 'Clients calling `response.json()` will immediately throw an unexpected EOF syntax error.',
          shimAdviceZh: `保留 HTTP ${status} 的 JSON 响应结构，勿直接改为空响应。`,
          shimAdviceEn: `Keep returning a valid JSON payload matching the v1 schema on HTTP ${status}.`
        });
      }
    }
  }

  // Record newly added endpoints in Head as non-breaking MINOR additions
  for (const [opKey, newOp] of headContract.operations.entries()) {
    if (!baseContract.operations.has(opKey) && !baseContract.unresolvedPaths?.has(newOp.path)) {
      nonBreakingChanges.push({
        kind: 'ENDPOINT_ADDED',
        direction: 'ENDPOINT_CONTRACT',
        method: newOp.method,
        path: newOp.path,
        location: opKey,
        summaryZh: `新增接口路由 ${newOp.method} ${newOp.path}（向下兼容增量能力）`,
        summaryEn: `Added new endpoint ${newOp.method} ${newOp.path} (backward-compatible MINOR addition)`
      });
    }
  }

  const criticalCount = findings.filter((f) => f.severity === 'CRITICAL').length;
  const highCount = findings.filter((f) => f.severity === 'HIGH').length;
  const breakingCount = findings.filter((f) => f.breaking).length;

  let semverRecommendation = 'PATCH';
  let verdict = 'READY_PATCH';
  if (breakingCount > 0) {
    semverRecommendation = 'MAJOR';
    verdict = 'BLOCK_RELEASE';
  } else if (requiresManualReview) {
    semverRecommendation = 'MANUAL_REVIEW';
    verdict = 'INCONCLUSIVE';
  } else if (nonBreakingChanges.length > 0) {
    semverRecommendation = 'MINOR';
    verdict = 'READY_MINOR';
  }

  const penalty = criticalCount * 26 + highCount * 16;
  const compatibilityScore = requiresManualReview ? null : Math.max(0, Math.min(100, 100 - penalty));

  const docsOut = buildMigrationAndChangelog({
    baseContract,
    headContract,
    findings,
    nonBreakingChanges,
    semverRecommendation,
    reviewIssues
  });

  return {
    contractKind: headContract.contractKind,
    baseMeta: {
      specVersion: baseContract.specVersion,
      title: baseContract.title,
      version: baseContract.version,
      operationCount: baseContract.operations.size
    },
    headMeta: {
      specVersion: headContract.specVersion,
      title: headContract.title,
      version: headContract.version,
      operationCount: headContract.operations.size
    },
    semverRecommendation,
    verdict,
    compatibilityScore,
    requiresManualReview,
    reviewStatus: requiresManualReview ? 'MANUAL_REVIEW' : null,
    reviewIssues,
    counts: {
      breaking: breakingCount,
      critical: criticalCount,
      high: highCount,
      nonBreaking: nonBreakingChanges.length,
      total: findings.length,
      manualReview: reviewIssues.length
    },
    topHazard: findings.length > 0 ? findings[0] : null,
    findings,
    nonBreakingChanges,
    migrationGuide: docsOut.migrationGuide,
    changelogMarkdown: docsOut.changelogMarkdown
  };
}
