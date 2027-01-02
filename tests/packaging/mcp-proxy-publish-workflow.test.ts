/**
 * Guardrails for the one-off MCP proxy npm publish workflow.
 *
 * The proxy tarball is built in Odingard/cerberus-plugin. This repo only
 * publishes that verified artifact with the existing NPM_TOKEN. The workflow
 * must stay tag-scoped, skip provenance, and leave the core release path alone.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const PROXY_WORKFLOW = fileURLToPath(
  new URL('../../.github/workflows/publish-mcp-proxy.yml', import.meta.url),
);
const CORE_WORKFLOW = fileURLToPath(
  new URL('../../.github/workflows/publish.yml', import.meta.url),
);
const PACKAGE_JSON = fileURLToPath(new URL('../../package.json', import.meta.url));

describe('mcp-proxy publish workflow', () => {
  const workflow = readFileSync(PROXY_WORKFLOW, 'utf8').replace(/\r\n/g, '\n');
  const corePublish = readFileSync(CORE_WORKFLOW, 'utf8').replace(/\r\n/g, '\n');
  const pkg = JSON.parse(readFileSync(PACKAGE_JSON, 'utf8')) as {
    name: string;
    files: string[];
    dependencies: Record<string, string>;
  };

  it('triggers only on the exact proxy publish tag', () => {
    expect(workflow).toContain("tags:\n      - 'publish-mcp-proxy-v0.2.0'");
    expect(workflow).not.toMatch(/^\s*release:/m);
    expect(workflow).not.toMatch(/^\s*workflow_dispatch:/m);
    expect(workflow).not.toMatch(/^\s*pull_request:/m);
    expect(workflow).not.toMatch(/^\s*pull_request_target:/m);
    expect(workflow).toContain("github.ref == 'refs/tags/publish-mcp-proxy-v0.2.0'");
  });

  it('pins the released tarball checksum and expected metadata', () => {
    expect(workflow).toContain(
      'https://github.com/Odingard/cerberus-plugin/releases/download/mcp-proxy-v0.2.0/cerberus-ai-mcp-proxy-0.2.0.tgz',
    );
    expect(workflow).toContain('b61dcad14fa1ae53a7f8f5bf4f58f2bde47a8e5840d461bfeb9fc8d28045cdf4');
    expect(workflow).toContain("EXPECTED_NAME: '@cerberus-ai/mcp-proxy'");
    expect(workflow).toContain("EXPECTED_VERSION: '0.2.0'");
    expect(workflow).toContain("EXPECTED_CORE_DEP: '4.0.0'");
    expect(workflow).toContain('EXPECTED_MCP_NAME: io.github.andrebyrd-odingard/cerberus');
    expect(workflow).toContain('sha256sum --check --strict');
  });

  it('publishes the verified tarball without provenance or core republish', () => {
    expect(workflow).toContain('npm publish "./${TARBALL_NAME}" --access public --ignore-scripts');
    expect(workflow).not.toContain('--provenance');
    expect(workflow).not.toContain('id-token:');
    expect(workflow).not.toContain('npm publish --provenance');
    expect(workflow).toContain('already published — skipping.');
    expect(workflow).toContain('NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}');
    expect(workflow).not.toMatch(/npm publish --provenance --access public/);
  });

  it('does not expose the npm token to pull requests or untrusted install steps', () => {
    const tokenMentions = workflow.split('secrets.NPM_TOKEN').length - 1;
    expect(tokenMentions).toBe(1);
    expect(workflow).not.toContain('npm ci');
    expect(workflow).not.toContain('npm install');
    expect(workflow).toContain('persist-credentials: false');
  });

  it('leaves the core provenance publish workflow unchanged in trigger and package', () => {
    expect(corePublish).toContain('release:\n    types: [published]');
    expect(corePublish).toContain('workflow_dispatch:');
    expect(corePublish).toContain('npm publish --provenance --access public');
    expect(corePublish).not.toContain('mcp-proxy');
    expect(pkg.name).toBe('@cerberus-ai/core');
    expect(pkg.files).toEqual(['dist/', 'README.md', 'LICENSE']);
    expect(pkg.dependencies['@cerberus-ai/mcp-proxy']).toBeUndefined();
  });
});
