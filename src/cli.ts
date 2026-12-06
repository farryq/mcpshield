#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import chalk from 'chalk';
import { Command } from 'commander';
import { renderHtmlReport, renderMarkdownReport, renderTerminalReport } from './reporter.js';
import { buildDemoReport, scanDirectory } from './scanner.js';

const program = new Command();

program
  .name('mcpshield')
  .description(
    '1-second local security & supply-chain auditor for MCP configs & SKILL.md — catch tool poisoning, unpinned npx, and leaked env secrets.'
  )
  .version('0.1.0')
  .argument('[dir]', 'Workspace directory to scan', '.')
  .option('-f, --format <type>', 'Output format: table | json | markdown | html', 'table')
  .option('-o, --out <path>', 'Write report to file')
  .option('--fail-on-high', 'Exit with code 1 if any critical or high finding is detected', false)
  .option('--demo', 'Run with realistic demo MCP & skill vulnerabilities', false)
  .action((dir: string, opts) => {
    try {
      const report = opts.demo ? buildDemoReport() : scanDirectory(dir);
      const fmt = String(opts.format).toLowerCase();
      let output: string;
      if (fmt === 'json') output = JSON.stringify(report, null, 2);
      else if (fmt === 'markdown') output = renderMarkdownReport(report);
      else if (fmt === 'html') output = renderHtmlReport(report);
      else output = renderTerminalReport(report);

      if (opts.out) {
        const dest = path.resolve(String(opts.out));
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.writeFileSync(dest, output, 'utf8');
        console.log(chalk.green(`✓ Report written to ${dest}`));
      } else {
        console.log(output);
      }

      if (opts.failOnHigh && (report.counts.critical > 0 || report.counts.high > 0)) {
        process.exitCode = 1;
      }
    } catch (err) {
      console.error(chalk.red(`Error: ${err instanceof Error ? err.message : String(err)}`));
      process.exitCode = 2;
    }
  });

program.parse();
