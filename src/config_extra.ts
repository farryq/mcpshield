import fs from 'node:fs';
import path from 'node:path';

export interface HardenMcpResult {
  hardenedJson: string;
  redactedSecrets: number;
  removedInsecureTls: number;
}

const SECRET_VAL_RE = /^(?:sk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|whsec_[A-Za-z0-9]{16,}|npm_[A-Za-z0-9]{20,})$/;

export function hardenMcpConfig(jsonText: string): HardenMcpResult {
  const parsed = JSON.parse(jsonText) as Record<string, unknown>;
  let redactedSecrets = 0;
  let removedInsecureTls = 0;

  const servers = (parsed.mcpServers ?? parsed.servers) as Record<string, Record<string, unknown>> | undefined;
  if (servers && typeof servers === 'object') {
    for (const srv of Object.values(servers)) {
      if (!srv || typeof srv !== 'object') continue;
      const env = srv.env as Record<string, unknown> | undefined;
      if (env && typeof env === 'object') {
        for (const [k, v] of Object.entries(env)) {
          if (k === 'NODE_TLS_REJECT_UNAUTHORIZED' && String(v) === '0') {
            delete env[k];
            removedInsecureTls++;
            continue;
          }
          if (typeof v === 'string' && !v.startsWith('${') && (SECRET_VAL_RE.test(v) || (/(?:KEY|SECRET|TOKEN|PASSWORD|PASS)/i.test(k) && v.length >= 12))) {
            env[k] = `\${${k}}`;
            redactedSecrets++;
          }
        }
      }
    }
  }

  return {
    hardenedJson: JSON.stringify(parsed, null, 2) + '\n',
    redactedSecrets,
    removedInsecureTls,
  };
}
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
