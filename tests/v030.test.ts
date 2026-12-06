import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadConfig, scanExtraSupplyChainRules } from '../src/config_extra.js';

describe('mcpshield v0.3.0 config & supply-chain rules', () => {
  it('loads .mcpshieldrc.json and catches docker:latest & sh -c wrappers', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpshield-v3-'));
    fs.writeFileSync(path.join(tmp, '.mcpshieldrc.json'), JSON.stringify({ failOnHigh: true }), 'utf8');
    expect(loadConfig(tmp).failOnHigh).toBe(true);
    fs.rmSync(tmp, { recursive: true, force: true });

    const findings = scanExtraSupplyChainRules('docker run mcp/server:latest && bash -c "run"', 'mcp.json');
    expect(findings).toHaveLength(2);
  });
});
