import chalk from 'chalk';
import Table from 'cli-table3';
import type { ShieldReport } from './scanner.js';

export function renderTerminalReport(report: ShieldReport): string {
  const lines: string[] = [];
  lines.push(chalk.bold.cyan('\n  mcpshield — Local MCP & Agent Skill Security Audit\n'));
  const gradeColor =
    report.grade === 'A' ? chalk.green : report.grade === 'B' ? chalk.cyan : report.grade === 'C' ? chalk.yellow : chalk.red;
  lines.push(
    `  Security Score: ${gradeColor.bold(`${report.score}/100 (Grade ${report.grade})`)} · Scanned ${report.scannedFiles.length} file(s)`
  );
  lines.push(
    `  Findings      : ${chalk.red(`${report.counts.critical} critical`)} · ${chalk.yellow(`${report.counts.high} high`)} · ${report.counts.medium} medium · ${report.counts.low} low\n`
  );

  if (report.findings.length === 0) {
    lines.push(chalk.green('  ✓ No MCP or skill security issues detected.\n'));
    return lines.join('\n');
  }

  const table = new Table({
    head: ['Severity', 'Rule', 'Target', 'Issue'],
    colWidths: [12, 28, 26, 48],
    wordWrap: true,
    style: { head: ['cyan'] },
  });
  for (const f of report.findings) {
    const sev = f.severity === 'critical' ? chalk.red.bold('CRITICAL') : f.severity === 'high' ? chalk.yellow('HIGH') : f.severity.toUpperCase();
    table.push([sev, f.id, `${f.file} (${f.subject})`, `${f.message}\nFix: ${f.remediation}`]);
  }
  lines.push(table.toString());
  return `${lines.join('\n')}\n`;
}

export function renderMarkdownReport(report: ShieldReport): string {
  const rows = report.findings.map(
    (f) => `| **${f.severity.toUpperCase()}** | \`${f.id}\` | \`${f.file}\` (${f.subject}) | ${f.message} |`
  );
  return [
    '## mcpshield Security Audit Report',
    '',
    `- **Score**: **${report.score}/100 (Grade ${report.grade})**`,
    `- **Summary**: ${report.counts.critical} critical · ${report.counts.high} high · ${report.counts.medium} medium`,
    '',
    '| Severity | Rule | Target | Finding |',
    '| :---: | :--- | :--- | :--- |',
    ...(rows.length ? rows : ['| OK | — | — | No issues found |']),
    '',
  ].join('\n');
}

export function renderHtmlReport(report: ShieldReport): string {
  const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const rows = report.findings
    .map(
      (f) =>
        `<tr><td class="${esc(f.severity)}">${esc(f.severity.toUpperCase())}</td><td><code>${esc(f.id)}</code></td><td><code>${esc(f.file)}</code> (${esc(f.subject)})</td><td>${esc(f.message)}<br><small>Fix: ${esc(f.remediation)}</small></td></tr>`
    )
    .join('');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>mcpshield Report</title><style>body{background:#0b1020;color:#e5e7eb;font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem}table{width:100%;border-collapse:collapse}th,td{border-bottom:1px solid #1f2937;padding:.6rem;text-align:left}th{color:#38bdf8}.critical{color:#f87171;font-weight:700}.high{color:#fbbf24;font-weight:700}</style></head><body><h1>mcpshield Security Audit (${report.score}/100 · Grade ${report.grade})</h1><table><thead><tr><th>Severity</th><th>Rule</th><th>Target</th><th>Finding</th></tr></thead><tbody>${rows || '<tr><td colspan="4">No issues found.</td></tr>'}</tbody></table></body></html>`;
}
