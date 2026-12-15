export {
  buildDemoReport,
  scanDirectory,
  type Severity,
  type ShieldFinding,
  type ShieldReport,
  type ShieldRuleId,
} from './scanner.js';
export { hardenMcpConfig, type HardenMcpResult } from './config_extra.js';
export { renderHtmlReport, renderMarkdownReport, renderTerminalReport } from './reporter.js';
export {
  findingFingerprint,
  saveBaseline,
  loadBaseline,
  filterReportWithBaseline,
  renderSarifReport,
  type BaselineFile,
} from './sarif_baseline.js';
