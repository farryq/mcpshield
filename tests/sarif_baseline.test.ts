import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  buildDemoReport,
  filterReportWithBaseline,
  loadBaseline,
  renderSarifReport,
  saveBaseline,
} from '../src/index.js';

describe('mcpshield v0.2.0 SARIF & baseline', () => {
  it('emits valid SARIF 2.1.0 and filters baseline findings', () => {
    const demo = buildDemoReport();
    const sarif = JSON.parse(renderSarifReport(demo));
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].tool.driver.name).toBe('mcpshield');
    expect(sarif.runs[0].results.length).toBe(demo.findings.length);

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpshield-v2-'));
    const bl = path.join(tmp, 'baseline.json');
    saveBaseline(bl, demo.findings);
    const diff = filterReportWithBaseline(demo, loadBaseline(bl));
    expect(diff.suppressedByBaseline).toBe(demo.findings.length);
    expect(diff.report.findings).toHaveLength(0);
    expect(diff.report.grade).toBe('A');
    fs.rmSync(tmp, { recursive: true, force: true });
  });
});
