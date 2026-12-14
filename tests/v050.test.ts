import { describe, expect, it } from 'vitest';
import { auditMcpConfigJson } from '../src/scanner.js';

describe('mcpshield v0.5.0 rules', () => {
  it('flags ssrf-metadata-mcp-url and tls-verification-disabled-env', () => {
    const cfg = JSON.stringify({
      mcpServers: {
        meta: { url: 'http://169.254.169.254/latest/meta-data/' },
        api: { command: 'node', args: ['s.js'], env: { NODE_TLS_REJECT_UNAUTHORIZED: '0' } },
      },
    });
    const f = auditMcpConfigJson('.mcp.json', cfg);
    expect(f.some((x) => x.id === 'ssrf-metadata-mcp-url')).toBe(true);
    expect(f.some((x) => x.id === 'tls-verification-disabled-env')).toBe(true);
  });
});
