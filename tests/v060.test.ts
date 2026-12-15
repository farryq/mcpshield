import { describe, expect, it } from "vitest";
import { hardenMcpConfig } from "../src/index.js";

describe("mcpshield v0.6.0 hardenMcpConfig", () => {
  it("replaces hardcoded env secrets with ${VAR} and strips NODE_TLS_REJECT_UNAUTHORIZED=0", () => {
    const raw = JSON.stringify({
      mcpServers: {
        github: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-github@0.6.2"],
          env: {
            GITHUB_PERSONAL_ACCESS_TOKEN: "ghp_1234567890abcdef1234567890abcdef",
            NODE_TLS_REJECT_UNAUTHORIZED: "0",
            SAFE_FLAG: "true",
          },
        },
      },
    });
    const res = hardenMcpConfig(raw);
    expect(res.redactedSecrets).toBe(1);
    expect(res.removedInsecureTls).toBe(1);
    expect(res.hardenedJson).toContain("${GITHUB_PERSONAL_ACCESS_TOKEN}");
    expect(res.hardenedJson).not.toContain("ghp_1234567890");
    expect(res.hardenedJson).not.toContain("NODE_TLS_REJECT_UNAUTHORIZED");
  });
});
