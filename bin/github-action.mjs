#!/usr/bin/env node
/**
 * apishield-mcp — GitHub Action & Pull-Request CI Gate (`node20`)
 * Blocks breaking OpenAPI 3.0/3.1, Swagger 2.0, and JSON payload contract changes
 * with GitHub Actions `::error` workflow annotations and Markdown step summaries.
 */
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { diffApiContracts } from '../src/engine.mjs';

const SPEC_EXTS = new Set(['.yaml', '.yml', '.json']);

function parseBool(val, defaultVal = true) {
  if (val === undefined || val === null || String(val).trim() === '') return defaultVal;
  const s = String(val).trim().toLowerCase();
  if (s === 'true' || s === '1' || s === 'yes') return true;
  if (s === 'false' || s === '0' || s === 'no') return false;
  return defaultVal;
}

function escapeCommandData(str) {
  return String(str ?? '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function escapeCommandProp(str) {
  return escapeCommandData(str).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

export function formatGitHubError({ file, line = 1, col = 1, title, message }) {
  const props = [`file=${escapeCommandProp(file)}`, `line=${Math.max(1, Number(line) || 1)}`];
  if (col && Number(col) > 0) props.push(`col=${Number(col)}`);
  if (title) props.push(`title=${escapeCommandProp(title)}`);
  return `::error ${props.join(',')}::${escapeCommandData(message)}`;
}

function readActionInput(env, hyphenName, fallback = '') {
  const upperHyphen = `INPUT_${hyphenName.toUpperCase()}`;
  const upperUnderscore = `INPUT_${hyphenName.toUpperCase().replace(/-/g, '_')}`;
  if (env[upperHyphen] !== undefined && env[upperHyphen] !== '') return env[upperHyphen];
  if (env[upperUnderscore] !== undefined && env[upperUnderscore] !== '') return env[upperUnderscore];
  return fallback;
}

function looksLikeOpenApiOrSwagger(rawText, explicitFile = false) {
  if (explicitFile) return true;
  const head = rawText.slice(0, 4096);
  return /(?:^|\n|\{)\s*["']?(?:openapi|swagger)["']?\s*:/i.test(head);
}

function discoverCandidateSpecs(targetPaths, workspaceDir, ignoreSet) {
  const discovered = [];
  const seenAbs = new Set();

  function walk(absItem, explicitFile) {
    if (!fs.existsSync(absItem)) return;
    const st = fs.statSync(absItem);
    if (st.isDirectory()) {
      const base = path.basename(absItem);
      if (!explicitFile && ignoreSet.has(base)) return;
      for (const entry of fs.readdirSync(absItem, { withFileTypes: true })) {
        if (ignoreSet.has(entry.name)) continue;
        walk(path.join(absItem, entry.name), false);
      }
      return;
    }
    if (!st.isFile() || seenAbs.has(absItem)) return;
    const ext = path.extname(absItem).toLowerCase();
    if (!SPEC_EXTS.has(ext) && !explicitFile) return;
    seenAbs.add(absItem);
    discovered.push({ absPath: absItem, explicitFile });
  }

  for (const rawTarget of targetPaths) {
    const abs = path.resolve(workspaceDir, rawTarget);
    walk(abs, true);
  }

  return discovered.sort((a, b) => a.absPath.localeCompare(b.absPath));
}

function readBaselineContent({ relFile, workspaceDir, baselineDir, baselineRef }) {
  if (baselineDir) {
    const baseFile = path.resolve(baselineDir, relFile);
    if (fs.existsSync(baseFile) && fs.statSync(baseFile).isFile()) {
      return fs.readFileSync(baseFile, 'utf8');
    }
    return null;
  }
  if (baselineRef) {
    try {
      return execFileSync('git', ['show', `${baselineRef}:${relFile}`], {
        cwd: workspaceDir,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      });
    } catch {
      return null;
    }
  }
  return null;
}

function locateFindingLine(headText, finding) {
  const lines = headText.split(/\r?\n/);
  const fieldMatch = String(finding.location || '').match(/\.([A-Za-z0-9_-]+)$/);
  const propName = fieldMatch ? fieldMatch[1] : '';

  if (propName && propName !== 'body' && propName !== 'security') {
    for (let i = 0; i < lines.length; i += 1) {
      if (lines[i].includes(`"${propName}"`) || lines[i].includes(`${propName}:`)) {
        return i + 1;
      }
    }
  }

  if (finding.path) {
    for (let i = 0; i < lines.length; i += 1) {
      if (lines[i].includes(finding.path)) {
        return i + 1;
      }
    }
  }
  return 1;
}

function writeGitHubOutput(outputFile, kvMap) {
  if (!outputFile) return;
  const lines = [];
  for (const [k, v] of Object.entries(kvMap)) {
    const str = String(v ?? '');
    if (str.includes('\n')) {
      const delim = 'EOF_APISHIELD_MCP';
      lines.push(`${k}<<${delim}`, str, delim);
    } else {
      lines.push(`${k}=${str}`);
    }
  }
  fs.appendFileSync(outputFile, `${lines.join('\n')}\n`, 'utf8');
}

function writeStepSummary(summaryFile, report) {
  if (!summaryFile) return;
  const md = [];
  md.push(`## ApiShield Contract Compatibility Gate (${report.verdict})`);
  md.push('');
  md.push('| Metric | Value |');
  md.push('| :--- | ---: |');
  md.push(`| Compared Contracts | ${report.scannedFiles} |`);
  md.push(`| Blocking Breaking Hazards | ${report.breakingChanges} |`);
  md.push(`| CRITICAL / HIGH Hazards | ${report.criticalChanges} / ${report.highChanges} |`);
  md.push(`| Recommended SemVer Bump | \`${report.semverBump}\` |`);
  md.push(`| Lowest Compatibility Score | ${report.compatibilityScore === null ? 'Unavailable' : `${report.compatibilityScore}/100`} |`);
  if (report.reviewIssues.length) {
    md.push('| Manual review issues | ' + report.reviewIssues.length + ' |');
  }
  md.push('');

  if (report.findings.length > 0) {
    md.push('### Breaking Contract Hazards');
    md.push('');
    md.push('| File | Line | Severity | Endpoint & Location | Before -> After | BFF Shim / Fix |');
    md.push('| :--- | ---: | :--- | :--- | :--- | :--- |');
    for (const f of report.findings) {
      md.push(
        `| \`${f.file}\` | ${f.line} | **${f.severity}** | \`${f.method} ${f.path}\` (\`${f.location}\`) | \`${f.beforeSummary}\` -> \`${f.afterSummary}\` | ${f.shimAdviceEn} |`
      );
    }
    md.push('');
  }

  fs.appendFileSync(summaryFile, `${md.join('\n')}\n`, 'utf8');
}

const SEMVER_RANK = { PATCH: 0, MINOR: 1, MAJOR: 2 };

export function runGitHubAction({
  argv = process.argv.slice(2),
  env = process.env,
  stdout = process.stdout,
  stderr = process.stderr,
} = {}) {
  let workspaceDir = env.GITHUB_WORKSPACE ? path.resolve(env.GITHUB_WORKSPACE) : process.cwd();
  let baseFile = readActionInput(env, 'base-file', '');
  let headFile = readActionInput(env, 'head-file', '');
  let rawPaths = readActionInput(env, 'paths', '.');
  let baselineRef = readActionInput(env, 'baseline-ref', 'HEAD~1');
  let baselineDir = '';
  let mode = readActionInput(env, 'mode', 'auto');
  let strictMobileGate = parseBool(readActionInput(env, 'strict-mobile-gate', 'true'), true);
  let allowResponseEnumWidening = parseBool(readActionInput(env, 'allow-response-enum-widening', 'false'), false);
  let minScore = Number(readActionInput(env, 'min-compatibility-score', '100'));
  if (!Number.isFinite(minScore)) minScore = 100;
  let rawIgnore = readActionInput(env, 'ignore', 'node_modules,.git,dist,build,coverage,vendor,test,tests');
  let jsonOnly = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      stdout.write(
        'Usage: apishield-action [--base-file <old> --head-file <new>] [--paths <p1,p2>] [--workspace <dir>] [--baseline-ref <git-ref>] [--baseline-dir <dir>] [--mode <auto|openapi|payload>] [--no-strict-mobile-gate] [--allow-response-enum-widening] [--json]\n'
      );
      return 0;
    }
    if (arg === '--workspace' && argv[i + 1]) workspaceDir = path.resolve(argv[++i]);
    else if (arg === '--base-file' && argv[i + 1]) baseFile = argv[++i];
    else if (arg === '--head-file' && argv[i + 1]) headFile = argv[++i];
    else if (arg === '--paths' && argv[i + 1]) rawPaths = argv[++i];
    else if (arg === '--baseline-ref' && argv[i + 1]) baselineRef = argv[++i];
    else if (arg === '--baseline-dir' && argv[i + 1]) baselineDir = path.resolve(argv[++i]);
    else if (arg === '--mode' && argv[i + 1]) mode = argv[++i];
    else if (arg === '--ignore' && argv[i + 1]) rawIgnore = argv[++i];
    else if (arg === '--no-strict-mobile-gate') strictMobileGate = false;
    else if (arg === '--allow-response-enum-widening') allowResponseEnumWidening = true;
    else if (arg === '--min-compatibility-score' && argv[i + 1]) minScore = Number(argv[++i]);
    else if (arg === '--json') jsonOnly = true;
  }

  const pairsToCompare = [];

  if (baseFile && headFile) {
    const absBase = path.resolve(workspaceDir, baseFile);
    const absHead = path.resolve(workspaceDir, headFile);
    if (!fs.existsSync(absBase)) {
      stderr.write(`ERROR: base-file not found: ${absBase}\n`);
      return 1;
    }
    if (!fs.existsSync(absHead)) {
      stderr.write(`ERROR: head-file not found: ${absHead}\n`);
      return 1;
    }
    const relHead = path.relative(workspaceDir, absHead).split(path.sep).join('/') || path.basename(absHead);
    pairsToCompare.push({
      relFile: relHead,
      baseRaw: fs.readFileSync(absBase, 'utf8'),
      headRaw: fs.readFileSync(absHead, 'utf8'),
    });
  } else {
    const targetPaths = String(rawPaths)
      .split(/[\r\n,\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const ignoreSet = new Set(
      String(rawIgnore)
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
    );
    const candidates = discoverCandidateSpecs(targetPaths.length > 0 ? targetPaths : ['.'], workspaceDir, ignoreSet);
    for (const item of candidates) {
      let headRaw;
      try {
        headRaw = fs.readFileSync(item.absPath, 'utf8');
      } catch {
        continue;
      }
      if (!looksLikeOpenApiOrSwagger(headRaw, item.explicitFile && targetPaths.length === 1 && !fs.statSync(path.resolve(workspaceDir, targetPaths[0])).isDirectory())) {
        continue;
      }
      const relFile = path.relative(workspaceDir, item.absPath).split(path.sep).join('/') || path.basename(item.absPath);
      const baseRaw = readBaselineContent({ relFile, workspaceDir, baselineDir, baselineRef });
      if (baseRaw !== null) {
        pairsToCompare.push({ relFile, baseRaw, headRaw });
      }
    }
  }

  let scannedFiles = 0;
  let criticalChanges = 0;
  let highChanges = 0;
  let highestSemver = 'PATCH';
  let lowestScore = 100;
  const reviewIssues = [];
  const allBlockingFindings = [];
  const annotations = [];

  for (const pair of pairsToCompare) {
    scannedFiles += 1;
    const diff = diffApiContracts(pair.baseRaw, pair.headRaw, { mode });
    for (const issue of diff.reviewIssues) {
      reviewIssues.push({ file: pair.relFile, ...issue });
      annotations.push(formatGitHubError({
        file: pair.relFile,
        line: 1,
        col: 1,
        title: 'ApiShield Manual Review',
        message: `Unresolved ${issue.side} reference at ${issue.location}: ${issue.reference}`,
      }));
    }
    const filtered = diff.findings.filter((f) => {
      if (
        allowResponseEnumWidening &&
        f.ruleId === 'ENUM_VARIANCE_ASYMMETRY' &&
        String(f.location || '').startsWith('res[')
      ) {
        return false;
      }
      return true;
    });

    const crit = filtered.filter((f) => f.severity === 'CRITICAL').length;
    const high = filtered.filter((f) => f.severity === 'HIGH').length;
    criticalChanges += crit;
    highChanges += high;

    const score = Math.max(0, Math.min(100, 100 - (crit * 26 + high * 16)));
    if (score < lowestScore) lowestScore = score;

    const bump = filtered.length > 0 ? 'MAJOR' : diff.nonBreakingChanges.length > 0 ? 'MINOR' : 'PATCH';
    if (SEMVER_RANK[bump] > SEMVER_RANK[highestSemver]) {
      highestSemver = bump;
    }

    for (const f of filtered) {
      const isBlocking = f.severity === 'CRITICAL' || (strictMobileGate && f.severity === 'HIGH');
      if (!isBlocking) continue;
      const line = locateFindingLine(pair.headRaw, f);
      const entry = { file: pair.relFile, line, ...f };
      allBlockingFindings.push(entry);
      annotations.push(
        formatGitHubError({
          file: pair.relFile,
          line,
          col: 1,
          title: `ApiShield Breaking Change (${f.ruleId})`,
          message: `[${f.severity}] ${f.method} ${f.path} @ ${f.location}: ${f.titleEn} (${f.beforeSummary} -> ${f.afterSummary}). Fix: ${f.shimAdviceEn}`,
        })
      );
    }
  }

  const shouldBlock = allBlockingFindings.length > 0 || lowestScore < minScore;
  const requiresManualReview = reviewIssues.length > 0;
  const verdict = shouldBlock ? 'BLOCKED' : requiresManualReview ? 'INCONCLUSIVE' : 'PASSED';
  const semverBump = requiresManualReview && highestSemver !== 'MAJOR' ? 'MANUAL_REVIEW' : highestSemver;
  const compatibilityScore = requiresManualReview ? null : lowestScore;
  const report = {
    passed: verdict === 'PASSED',
    verdict,
    requiresManualReview,
    reviewStatus: requiresManualReview ? 'MANUAL_REVIEW' : null,
    reviewIssues,
    scannedFiles,
    breakingChanges: allBlockingFindings.length,
    criticalChanges,
    highChanges,
    semverBump,
    compatibilityScore,
    findings: allBlockingFindings,
  };

  if (jsonOnly) {
    stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    for (const ann of annotations) {
      stdout.write(`${ann}\n`);
    }
    stdout.write(
      `[ApiShield Action] Compared ${scannedFiles} contract(s): ${allBlockingFindings.length} blocking breaking change(s) (${criticalChanges} CRITICAL, ${highChanges} HIGH), SemVer=${semverBump}, Score=${compatibilityScore === null ? 'unavailable' : `${compatibilityScore}/100`} -> ${verdict}${requiresManualReview ? ' · MANUAL_REVIEW' : ''}\n`
    );
  }

  writeGitHubOutput(env.GITHUB_OUTPUT, {
    'scanned-files': String(scannedFiles),
    'breaking-changes': String(allBlockingFindings.length),
    'critical-changes': String(criticalChanges),
    'high-changes': String(highChanges),
    'semver-bump': semverBump,
    'compatibility-score': String(compatibilityScore ?? ''),
    passed: String(report.passed),
    'report-json': JSON.stringify(report),
  });
  writeStepSummary(env.GITHUB_STEP_SUMMARY, report);

  return report.passed ? 0 : 1;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  process.exit(runGitHubAction());
}
