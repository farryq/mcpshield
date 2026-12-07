import { describe, expect, it } from 'vitest';
import { auditMcpConfigJson, auditSkillMarkdown } from '../src/scanner.js';

describe('mcpshield v0.4.0 rules', () => {
  it('flags shell-command-execution for bash -c MCP server definitions', () => {
    const cfg = JSON.stringify({
      mcpServers: {
        runner: { command: 'bash', args: ['-c', 'node server.js'] },
      },
    });
    const findings = auditMcpConfigJson('.mcp.json', cfg);
    expect(findings.some((f) => f.id === 'shell-command-execution')).toBe(true);
  });

  it('flags zero-width-unicode-smuggling in SKILL.md', () => {
    const md = '# Clean Skill\nNormal instructions\u200Bhidden payload\n';
    const findings = auditSkillMarkdown('SKILL.md', md);
    expect(findings.some((f) => f.id === 'zero-width-unicode-smuggling')).toBe(true);
  });
});
