import fs from 'node:fs';
import path from 'node:path';
import type { ShieldFinding } from './scanner.js';

export interface McpshieldConfig {
  ignoreRules?: string[];
  failOnHigh?: boolean;
  baseline?: string;
}

export function loadConfig(baseDir: string, explicitPath?: string): McpshieldConfig {
  const candidate = explicitPath
    ? path.resolve(explicitPath)
    : path.join(path.resolve(baseDir), '.mcpshieldrc.json');
  if (!fs.existsSync(candidate) || !fs.statSync(candidate).isFile()) return {};
  return JSON.parse(fs.readFileSync(candidate, 'utf8')) as McpshieldConfig;
}

export function scanExtraSupplyChainRules(content: string, fileLabel: string): ShieldFinding[] {
  const extra: ShieldFinding[] = [];
  if (/\bdocker\b[^\n]*:latest\b/i.test(content)) {
    extra.push({
      id: 'unpinned-npx-supply-chain',
      severity: 'high',
      file: fileLabel,
      subject: 'docker:latest',
      message: 'MCP server runs an unpinned Docker image (:latest), risking silent upstream tampering.',
      remediation: 'Pin an immutable image tag or @sha256 digest.',
    });
  }
  if (/(?:sh|bash|zsh)\s+["']?-c["']?/i.test(content)) {
    extra.push({
      id: 'suspicious-curl-pipe-sh',
      severity: 'high',
      file: fileLabel,
      subject: 'shell -c',
      message: 'MCP server command invokes an inline shell (`sh -c` / `bash -c`), expanding command-injection surface.',
      remediation: 'Invoke the target binary directly without a shell wrapper.',
    });
  }
  return extra;
}
