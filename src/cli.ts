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

const program = new Command();

program
  .name('mcpshield')
  .description(
    '1-second local security & supply-chain auditor for MCP configs & SKILL.md — catch tool poisoning, unpinned npx, and leaked env secrets.'
  )
  .version('0.2.0')
  .argument('[dir]', 'Workspace directory to scan', '.')
  .option('-f, --format <type>', 'Output format: table | json | markdown | html | sarif', 'table')
  .option('-o, --out <path>', 'Write report to file')
  .option('--ignore-rule <list>', 'Comma-separated rule IDs to ignore')
  .option('--save-baseline <path>', 'Save current findings as baseline JSON')
  .option('--baseline <path>', 'Filter out findings present in baseline JSON')
  .option('--fail-on-high', 'Exit with code 1 if any critical or high finding is detected', false)
  .option('--demo', 'Run with realistic demo MCP & skill vulnerabilities', false)
  .action((dir: string, opts) => {
    try {
      let report = opts.demo ? buildDemoReport() : scanDirectory(dir);

      if (opts.ignoreRule) {
        const ignore = new Set(
          String(opts.ignoreRule)
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean)
        );
        const kept = report.findings.filter((f) => !ignore.has(f.id));
        const counts = { critical: 0, high: 0, medium: 0, low: 0 };
        for (const f of kept) counts[f.severity]++;
        report = { ...report, findings: kept, counts };
      }

      if (!opts.demo && opts.saveBaseline) {
        const saved = saveBaseline(path.resolve(String(opts.saveBaseline)), report.findings);
        console.log(chalk.green(`✓ Baseline saved (${saved.count} finding(s))`));
      }

      if (!opts.demo && opts.baseline && fs.existsSync(String(opts.baseline))) {
        report = filterReportWithBaseline(report, loadBaseline(String(opts.baseline))).report;
      }

      const fmt = String(opts.format).toLowerCase();
      let output: string;
      if (fmt === 'json') output = JSON.stringify(report, null, 2);
      else if (fmt === 'markdown') output = renderMarkdownReport(report);
      else if (fmt === 'html') output = renderHtmlReport(report);
      else if (fmt === 'sarif') output = renderSarifReport(report);
      else output = renderTerminalReport(report);

      if (opts.out) {
        const dest = path.resolve(String(opts.out));
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.writeFileSync(dest, output, 'utf8');
        console.log(chalk.green(`✓ Report written to ${dest}`));
      } else {
        console.log(output);
      }

      if (!opts.demo && opts.failOnHigh && (report.counts.critical > 0 || report.counts.high > 0)) {
        process.exitCode = 1;
      }
    } catch (err) {
      console.error(chalk.red(`Error: ${err instanceof Error ? err.message : String(err)}`));
      process.exitCode = 2;
    }
  });

program.parse();
