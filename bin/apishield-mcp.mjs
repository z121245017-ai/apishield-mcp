#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { diffApiContracts } from '../src/engine.mjs';
import { SERVER_VERSION, TOOLS, executeTool, startStdioServer } from '../src/mcpServer.mjs';

const args = process.argv.slice(2);

if (args.includes('--help') || args.includes('-h')) {
  console.log(
    [
      `apishield-mcp v${SERVER_VERSION} — Offline OpenAPI & JSON Payload Breaking-Change MCP Server & CLI`,
      '',
      'Usage:',
      '  apishield-mcp                                          Start MCP stdio server (NDJSON + Content-Length)',
      '  apishield-mcp --list                                   List available MCP tool schemas',
      '  apishield-mcp --cli <tool> [jsonArgs]                  Invoke one MCP tool directly and print JSON',
      '  apishield-mcp --base <old> --head <new> [--strict]     Audit OpenAPI/Swagger or JSON payload files (exit 2 on breaking)',
      '  apishield-mcp --version                                Print version',
      '',
    ].join('\n')
  );
  process.exit(0);
}

if (args.includes('--version') || args.includes('-v')) {
  console.log(SERVER_VERSION);
  process.exit(0);
}

if (args.includes('--list')) {
  console.log(JSON.stringify(TOOLS, null, 2));
  process.exit(0);
}

const cliIdx = args.indexOf('--cli');
if (cliIdx !== -1) {
  const toolName = args[cliIdx + 1];
  const rawJson = args[cliIdx + 2] || '{}';
  if (!toolName) {
    console.error('Missing tool name after --cli');
    process.exit(1);
  }
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    console.error(`Invalid JSON arguments: ${err.message}`);
    process.exit(1);
  }
  executeTool(toolName, parsed)
    .then((res) => {
      console.log(JSON.stringify(res, null, 2));
    })
    .catch((err) => {
      console.error(err?.message || String(err));
      process.exit(1);
    });
} else if (args.includes('--base') || args.includes('-b') || args.includes('--head') || args.includes('-n')) {
  let baseFile = null;
  let headFile = null;
  let mode = 'auto';
  let strict = false;
  let jsonOut = false;

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--base' || a === '-b') baseFile = args[++i] || null;
    else if (a === '--head' || a === '-n') headFile = args[++i] || null;
    else if (a === '--mode' || a === '-m') mode = String(args[++i] || 'auto').toLowerCase();
    else if (a === '--strict') strict = true;
    else if (a === '--json') jsonOut = true;
  }

  if (!baseFile || !headFile) {
    console.error('Both --base <file> and --head <file> are required.');
    process.exit(1);
  }

  try {
    const absBase = path.resolve(baseFile);
    const absHead = path.resolve(headFile);
    const baseRaw = fs.readFileSync(absBase, 'utf8');
    const headRaw = fs.readFileSync(absHead, 'utf8');
    const diff = diffApiContracts(baseRaw, headRaw, { mode });
    const shouldBlock = diff.counts.critical > 0 || (strict && diff.counts.breaking > 0);
    const status = shouldBlock ? 'BLOCKED' : diff.requiresManualReview ? 'MANUAL_REVIEW' : 'PASS';

    if (jsonOut) {
      console.log(
        JSON.stringify(
          {
            status,
            verdict: diff.verdict,
            requiresManualReview: diff.requiresManualReview,
            reviewIssues: diff.reviewIssues,
            semverRecommendation: diff.semverRecommendation,
            compatibilityScore: diff.compatibilityScore,
            counts: diff.counts,
            findings: diff.findings,
            nonBreakingChanges: diff.nonBreakingChanges,
          },
          null,
          2
        )
      );
    } else {
      console.log(
        `[ApiShield] ${path.basename(absBase)} -> ${path.basename(absHead)} · Status: ${status} · SemVer: ${diff.semverRecommendation} · Score: ${diff.compatibilityScore === null ? 'unavailable' : `${diff.compatibilityScore}/100`}`
      );
      for (const f of diff.findings) {
        console.log(`  [${f.severity}] ${f.ruleId} (${f.method} ${f.path} @ ${f.location}): ${f.beforeSummary} -> ${f.afterSummary}`);
      }
      for (const issue of diff.reviewIssues) {
        console.log(`  [MANUAL_REVIEW] ${issue.side} ${issue.location}: unresolved reference ${issue.reference}`);
      }
    }
    process.exit(status === 'PASS' ? 0 : 2);
  } catch (err) {
    console.error(err?.message || String(err));
    process.exit(1);
  }
} else {
  startStdioServer();
}
