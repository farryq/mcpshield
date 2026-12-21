#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import chalk from 'chalk';
import { Command } from 'commander';
import { renderHtmlReport, renderMarkdownReport, renderTerminalReport } from './reporter.js';
import { buildDemoReport, scanDirectory } from './scanner.js';
import {
  filterReportWithBaseline,
  loadBaseline,
  renderSarifReport,
  saveBaseline,
} from './sarif_baseline.js';
import { hardenMcpConfig, loadConfig } from './config_extra.js';

const program = new Command();

program
  .name('mcpshield')
  .description(
    '1-second local security & supply-chain auditor for MCP configs & SKILL.md — catch tool poisoning, unpinned npx, and leaked env secrets.'
  )
  .version('0.7.0')
  .argument('[dir]', 'Workspace directory to scan', '.')
  .option('-f, --format <type>', 'Output format: table | json | markdown | html | sarif | summary', 'table')
  .option('-o, --out <path>', 'Write report to file')
  .option('--harden <file>', 'Auto-harden an mcp.json file (replace hardcoded env secrets with ${VAR} & strip NODE_TLS_REJECT_UNAUTHORIZED=0)')
  .option('--dry-run', 'Preview --harden output without modifying the file', false)
  .option('--config <path>', 'Path to .mcpshieldrc.json config file')
  .option('--ignore-rule <list>', 'Comma-separated rule IDs to ignore')
  .option('--save-baseline <path>', 'Save current findings as baseline JSON')
  .option('--baseline <path>', 'Filter out findings present in baseline JSON')
  .option('--fail-on <severity>', 'Exit with code 1 on findings at or above severity: critical | high | medium | low')
  .option('--fail-on-high', 'Exit with code 1 if any critical or high finding is detected', false)
  .option('--demo', 'Run with realistic demo MCP & skill vulnerabilities', false)
  .action((dir: string, opts) => {
    try {
      if (opts.harden && !opts.demo) {
        const src = path.resolve(String(opts.harden));
        const res = hardenMcpConfig(fs.readFileSync(src, 'utf8'));
        const dest = opts.out ? path.resolve(String(opts.out)) : src;
        if (opts.dryRun) {
          console.log(
            chalk.yellow(`[dry-run] Would harden ${dest}`) +
              chalk.gray(` (redactedSecrets=${res.redactedSecrets}, removedInsecureTls=${res.removedInsecureTls})`)
          );
          console.log(res.hardenedJson);
          return;
        }
        fs.writeFileSync(dest, res.hardenedJson, 'utf8');
        console.log(
          chalk.green(`✓ Hardened ${dest}`) +
            chalk.gray(` (redactedSecrets=${res.redactedSecrets}, removedInsecureTls=${res.removedInsecureTls})`)
        );
        return;
      }

      const cfg = opts.demo ? {} : loadConfig(dir, opts.config ? String(opts.config) : undefined);
      let report = opts.demo ? buildDemoReport() : scanDirectory(dir);

      const ignoreList = [
        ...(cfg.ignoreRules ?? []),
        ...(opts.ignoreRule ? String(opts.ignoreRule).split(',').map((s) => s.trim()) : []),
      ].filter(Boolean);

      if (ignoreList.length > 0) {
        const ignore = new Set(ignoreList);
        const kept = report.findings.filter((f) => !ignore.has(f.id));
        const counts = { critical: 0, high: 0, medium: 0, low: 0 };
        for (const f of kept) counts[f.severity]++;
        report = { ...report, findings: kept, counts };
      }

      if (!opts.demo && opts.saveBaseline) {
        const saved = saveBaseline(path.resolve(String(opts.saveBaseline)), report.findings);
        console.log(chalk.green(`✓ Baseline saved (${saved.count} finding(s))`));
      }

      const effBaseline = opts.baseline ? String(opts.baseline) : cfg.baseline;
      if (!opts.demo && effBaseline && fs.existsSync(effBaseline)) {
        report = filterReportWithBaseline(report, loadBaseline(effBaseline)).report;
      }

      const fmt = String(opts.format).toLowerCase();
      let output: string;
      if (fmt === 'json') output = JSON.stringify(report, null, 2);
      else if (fmt === 'markdown') output = renderMarkdownReport(report);
      else if (fmt === 'html') output = renderHtmlReport(report);
      else if (fmt === 'sarif') output = renderSarifReport(report);
      else if (fmt === 'summary')
        output = `mcpshield: ${report.findings.length} finding(s) | critical=${report.counts.critical}, high=${report.counts.high}, medium=${report.counts.medium}, low=${report.counts.low}`;
      else output = renderTerminalReport(report);

      if (opts.out) {
        const dest = path.resolve(String(opts.out));
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.writeFileSync(dest, output, 'utf8');
        console.log(chalk.green(`✓ Report written to ${dest}`));
      } else {
        console.log(output);
      }

      const effFail = Boolean(opts.failOnHigh) || Boolean(cfg.failOnHigh);
      if (!opts.demo && effFail && (report.counts.critical > 0 || report.counts.high > 0)) {
        process.exitCode = 1;
      }
      if (!opts.demo && opts.failOn) {
        const order = ['low', 'medium', 'high', 'critical'];
        const threshold = order.indexOf(String(opts.failOn).toLowerCase());
        if (threshold >= 0 && report.findings.some((f) => order.indexOf(f.severity) >= threshold)) {
          process.exitCode = 1;
        }
      }
    } catch (err) {
      console.error(chalk.red(`Error: ${err instanceof Error ? err.message : String(err)}`));
      process.exitCode = 2;
    }
  });

program.parse();
