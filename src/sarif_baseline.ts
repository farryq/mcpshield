import fs from 'node:fs';
import type { ShieldFinding, ShieldReport } from './scanner.js';

export interface BaselineFile {
  version: 1;
  generatedAt: string;
  count: number;
  fingerprints: string[];
}

export function findingFingerprint(f: ShieldFinding): string {
  return `${f.file}::${f.id}::${f.subject}`;
}

export function saveBaseline(destPath: string, findings: ShieldFinding[]): BaselineFile {
  const fps = Array.from(new Set(findings.map(findingFingerprint))).sort();
  const payload: BaselineFile = {
    version: 1,
    generatedAt: new Date().toISOString(),
    count: fps.length,
    fingerprints: fps,
  };
  fs.writeFileSync(destPath, JSON.stringify(payload, null, 2) + '\n', 'utf8');
  return payload;
}

export function loadBaseline(srcPath: string): Set<string> {
  const raw = JSON.parse(fs.readFileSync(srcPath, 'utf8')) as BaselineFile;
  return new Set(Array.isArray(raw.fingerprints) ? raw.fingerprints : []);
}

export function filterReportWithBaseline(
  report: ShieldReport,
  baselineSet: Set<string>
): { report: ShieldReport; suppressedByBaseline: number } {
  const kept: ShieldFinding[] = [];
  let suppressedByBaseline = 0;

  for (const f of report.findings) {
    if (baselineSet.has(findingFingerprint(f))) suppressedByBaseline++;
    else kept.push(f);
  }

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of kept) counts[f.severity]++;

  const penalty = counts.critical * 30 + counts.high * 15 + counts.medium * 7 + counts.low * 3;
  const score = Math.max(0, 100 - penalty);
  const grade: ShieldReport['grade'] =
    score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' : score >= 45 ? 'D' : 'F';

  return {
    suppressedByBaseline,
    report: {
      ...report,
      findings: kept,
      counts,
      score,
      grade,
    },
  };
}

export function renderSarifReport(report: ShieldReport): string {
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'mcpshield',
            version: '0.2.0',
            informationUri: 'https://github.com/farryq/mcpshield',
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.id,
          level: f.severity === 'critical' ? 'error' : f.severity === 'high' ? 'warning' : 'note',
          message: { text: `[${f.subject}] ${f.message} Fix: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: 1 },
              },
            },
          ],
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}
