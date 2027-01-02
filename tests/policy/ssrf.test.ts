/**
 * SSRF and private-network egress checks for URL-bearing tool arguments.
 */

import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { guard } from '../../src/middleware/wrap.js';
import { validateCerberusConfig } from '../../src/engine/config-validation.js';
import { evaluatePolicy, evaluatePolicyAsync } from '../../src/policy/pdp.js';
import { createSession } from '../../src/engine/session.js';
import {
  hostIsPrivateOrReserved,
  inspectSsrfTargets,
  parseIpv4Address,
  ssrfProtectionEnabled,
} from '../../src/policy/ssrf.js';
import type { CerberusConfig } from '../../src/types/config.js';
import type { ToolPolicySchema } from '../../src/policy/schema.js';

const IDENTITY = {
  principal: {
    id: 'agent-1',
    kind: 'agent' as const,
    roles: ['support'],
    verified: true,
    verification: 'host-attested' as const,
  },
  verify: (): boolean => true,
};

const FETCH_SCHEMA: ToolPolicySchema = {
  toolName: 'fetchUrl',
  capability: 'read-untrusted',
  arguments: [{ name: 'url', role: 'destination' }],
};

const PROTECT: CerberusConfig = {
  identity: IDENTITY,
  policy: {
    preset: 'protect',
    toolSchemas: [FETCH_SCHEMA],
    toolClasses: { fetchUrl: 'read-untrusted' },
  },
};

function inspect(url: string, config: CerberusConfig = PROTECT) {
  return inspectSsrfTargets({
    args: { url },
    schema: FETCH_SCHEMA,
    capability: 'read-untrusted',
    toolName: 'fetchUrl',
    config,
  });
}

async function runFetch(
  url: string,
  config: CerberusConfig = PROTECT,
): Promise<{ blocked: boolean; executed: boolean; message: string }> {
  let executed = false;
  const g = guard(
    {
      fetchUrl: () => {
        executed = true;
        return Promise.resolve('ok');
      },
    },
    config,
    [],
  );
  const message = String(await g.executors.fetchUrl?.({ url }));
  g.destroy();
  return { blocked: message.includes('blocked'), executed, message };
}

describe('SSRF host classification', () => {
  it('flags loopback, RFC1918, link-local, CGNAT, ULA, unspecified, and multicast', () => {
    const blocked = [
      '127.0.0.1',
      '127.1.2.3',
      '10.1.2.3',
      '172.16.0.1',
      '172.31.255.255',
      '192.168.0.1',
      '169.254.169.254',
      '169.254.0.1',
      '100.64.0.1',
      '100.127.255.255',
      '0.0.0.0',
      '224.0.0.1',
      '::1',
      '::',
      'fc00::1',
      'fd12:3456:789a::1',
      'fe80::1',
      'fd00:ec2::254',
      'ff02::1',
    ];
    for (const host of blocked) {
      expect(hostIsPrivateOrReserved(host), host).toBe(true);
    }
  });

  it('allows public unicast addresses and names', () => {
    for (const host of ['8.8.8.8', '1.1.1.1', 'example.com', 'news.example']) {
      expect(hostIsPrivateOrReserved(host), host).toBe(false);
    }
  });

  it('parses decimal, octal, hex, and short-form IPv4', () => {
    expect(parseIpv4Address('2130706433')).toBe(0x7f000001);
    expect(parseIpv4Address('0x7f000001')).toBe(0x7f000001);
    expect(parseIpv4Address('0x7f.1')).toBe(0x7f000001);
    expect(parseIpv4Address('0177.0.0.1')).toBe(0x7f000001);
    expect(parseIpv4Address('127.1')).toBe(0x7f000001);
    expect(hostIsPrivateOrReserved('2130706433')).toBe(true);
    expect(hostIsPrivateOrReserved('0x7f.1')).toBe(true);
    expect(hostIsPrivateOrReserved('0177.0.0.1')).toBe(true);
    expect(hostIsPrivateOrReserved('127.1')).toBe(true);
  });

  it('flags localhost names and internal or local suffixes', () => {
    for (const host of [
      'localhost',
      'localhost.',
      'LOCALHOST',
      'app.localhost',
      'metadata.google.internal',
      'svc.internal',
      'printer.local',
    ]) {
      expect(hostIsPrivateOrReserved(host), host).toBe(true);
    }
  });
});

describe('SSRF URL inspection', () => {
  it('denies encoded and mapped loopback bypasses', () => {
    const urls = [
      'http://2130706433/',
      'http://0x7f.1/',
      'http://0177.0.0.1/',
      'http://127.1/',
      'http://[::ffff:127.0.0.1]/',
      'http://good.com@127.0.0.1/',
      'http://localhost./',
      'http://%31%32%37%2e%30%2e%30%2e%31/',
      'http://[fe80::1%25eth0]/',
      'http://①②⑦.0.0.1/',
      'http://127。0。0。1/',
    ];
    for (const url of urls) {
      expect(inspect(url).blocked, url).toBe(true);
    }
  });

  it('denies cloud metadata, RFC1918, and nested private redirects', () => {
    expect(inspect('http://169.254.169.254/latest/meta-data/').blocked).toBe(true);
    expect(inspect('http://[fd00:ec2::254]/').blocked).toBe(true);
    expect(inspect('http://192.168.1.1/admin').blocked).toBe(true);
    expect(inspect('https://example.com/?next=http://127.0.0.1/').blocked).toBe(true);
  });

  it('denies non-http schemes used for SSRF', () => {
    for (const url of [
      'file:///etc/passwd',
      'gopher://127.0.0.1:70/',
      'dict://127.0.0.1:2628/',
      'ftp://example.com/secret',
    ]) {
      expect(inspect(url).blocked, url).toBe(true);
    }
  });

  it('does not treat ordinary numeric identifiers as IPv4 hosts', () => {
    expect(
      inspectSsrfTargets({
        args: { id: '1' },
        schema: {
          toolName: 'readDatabase',
          capability: 'read-private',
          arguments: [{ name: 'id', role: 'resource' }],
        },
        capability: 'read-private',
        config: PROTECT,
      }).blocked,
    ).toBe(false);
    expect(inspect('http://1/').blocked).toBe(true);
  });

  it('allows public http(s) URLs and data URLs', () => {
    expect(inspect('https://example.com/path').blocked).toBe(false);
    expect(inspect('http://example.com/path').blocked).toBe(false);
    expect(inspect('https://8.8.8.8/').blocked).toBe(false);
    expect(inspect('data:text/plain,hello').blocked).toBe(false);
  });

  it('does not treat ordinary prose with a colon as a URL scheme', () => {
    expect(
      inspectSsrfTargets({
        args: { body: 'Subject: hello' },
        schema: {
          toolName: 'sendEmail',
          capability: 'outbound',
          arguments: [
            { name: 'to', role: 'destination' },
            { name: 'body', role: 'content' },
          ],
        },
        capability: 'outbound',
        config: PROTECT,
      }).blocked,
    ).toBe(false);
  });

  it('does not treat a bare word: token as a URL', () => {
    for (const value of ['Error:', 'Note: hello', 'http:', 'C:\\path']) {
      expect(inspect(value).blocked, value).toBe(false);
    }
    expect(inspect('File:').blocked).toBe(true);
    expect(inspect('FILE:').blocked).toBe(true);
  });

  it('still denies real file URLs used as fetch arguments', () => {
    expect(inspect('file:///etc/passwd').blocked).toBe(true);
    expect(inspect('file://host/path').blocked).toBe(true);
    expect(inspect('file:/etc/passwd').blocked).toBe(true);
    expect(inspect('file:etc/passwd').blocked).toBe(true);
    expect(inspect('file: /etc/passwd').blocked).toBe(true);
    expect(inspect('file:%20/etc/passwd').blocked).toBe(true);
    expect(inspect('javascript: alert(1)').blocked).toBe(true);
    expect(inspect('gopher: 127.0.0.1').blocked).toBe(true);
  });

  it('still denies known network schemes that carry a payload', () => {
    expect(inspect('javascript:alert(1)').blocked).toBe(true);
    expect(inspect('gopher:127.0.0.1:70/').blocked).toBe(true);
    expect(inspect('dict:127.0.0.1:2628/').blocked).toBe(true);
  });

  it('honors an explicit allowlist for legitimate internal hosts', () => {
    const config: CerberusConfig = {
      ...PROTECT,
      policy: {
        ...PROTECT.policy,
        ssrf: { allowlist: ['localhost', 'metadata.google.internal', '10.0.0.8'] },
      },
    };
    expect(inspect('http://localhost/health', config).blocked).toBe(false);
    expect(inspect('http://metadata.google.internal/', config).blocked).toBe(false);
    expect(inspect('http://10.0.0.8/status', config).blocked).toBe(false);
    expect(inspect('http://127.0.0.1/', config).blocked).toBe(true);
    expect(inspect('http://evil.localhost/', config).blocked).toBe(true);
  });

  it('matches allowlist subdomains only with an explicit wildcard form', () => {
    const exact: CerberusConfig = {
      ...PROTECT,
      policy: { ...PROTECT.policy, ssrf: { allowlist: ['localhost'] } },
    };
    expect(inspect('http://localhost/health', exact).blocked).toBe(false);
    expect(inspect('http://evil.localhost/', exact).blocked).toBe(true);

    const wildcard: CerberusConfig = {
      ...PROTECT,
      policy: { ...PROTECT.policy, ssrf: { allowlist: ['*.svc.internal', '.lab.internal'] } },
    };
    expect(inspect('http://api.svc.internal/', wildcard).blocked).toBe(false);
    expect(inspect('http://svc.internal/', wildcard).blocked).toBe(false);
    expect(inspect('http://db.lab.internal/', wildcard).blocked).toBe(false);
    expect(inspect('http://other.internal/', wildcard).blocked).toBe(true);
  });
});

describe('SSRF preset defaults and configuration', () => {
  it('is on for protect and strict, off for developer and legacy-trifecta', () => {
    expect(ssrfProtectionEnabled({ preset: 'protect' })).toBe(true);
    expect(ssrfProtectionEnabled({ preset: 'strict' })).toBe(true);
    expect(ssrfProtectionEnabled({ preset: 'developer' })).toBe(false);
    expect(ssrfProtectionEnabled({ preset: 'legacy-trifecta' })).toBe(false);
    expect(ssrfProtectionEnabled(undefined)).toBe(true);
  });

  it('can be disabled on the protect preset', () => {
    expect(
      inspect('http://127.0.0.1/', { policy: { preset: 'protect', ssrf: { enabled: false } } })
        .blocked,
    ).toBe(false);
  });

  it('rejects a DNS check without a resolver', () => {
    expect(() =>
      validateCerberusConfig({
        policy: { ssrf: { dnsCheck: true } },
      }),
    ).toThrow(/resolveHost/);
  });
});

describe('SSRF DNS rebinding hook', () => {
  it('does not resolve public names when dnsCheck is off', async () => {
    const result = inspect('https://rebinder.example/');
    expect(result.blocked).toBe(false);
    const decision = await evaluatePolicyAsync({
      toolName: 'fetchUrl',
      args: { url: 'https://rebinder.example/' },
      outboundTools: [],
      session: createSession(),
      config: PROTECT,
    });
    expect(decision.effect).toBe('allow');
  });

  it('denies a public name that resolves to a private address', async () => {
    const config: CerberusConfig = {
      ...PROTECT,
      policy: {
        ...PROTECT.policy,
        ssrf: {
          dnsCheck: true,
          resolveHost: (hostname) =>
            hostname === 'rebinder.example' ? ['127.0.0.1'] : ['8.8.8.8'],
        },
      },
    };
    const denied = await evaluatePolicyAsync({
      toolName: 'fetchUrl',
      args: { url: 'https://rebinder.example/' },
      outboundTools: [],
      session: createSession(),
      config,
    });
    expect(denied.effect).toBe('deny');
    expect(denied.reasons.join(' ')).toMatch(/resolved to a private/);

    const allowed = await evaluatePolicyAsync({
      toolName: 'fetchUrl',
      args: { url: 'https://example.com/' },
      outboundTools: [],
      session: createSession(),
      config,
    });
    expect(allowed.effect).toBe('allow');
  });

  it('fails closed when the resolver throws or returns no addresses', async () => {
    const throwing: CerberusConfig = {
      ...PROTECT,
      policy: {
        ...PROTECT.policy,
        ssrf: {
          dnsCheck: true,
          resolveHost: () => {
            throw new Error('dns failed');
          },
        },
      },
    };
    const denied = await evaluatePolicyAsync({
      toolName: 'fetchUrl',
      args: { url: 'https://example.com/' },
      outboundTools: [],
      session: createSession(),
      config: throwing,
    });
    expect(denied.effect).toBe('deny');
  });

  it('fails closed on the synchronous PDP when DNS answers were not supplied', () => {
    const decision = evaluatePolicy({
      toolName: 'fetchUrl',
      args: { url: 'https://example.com/' },
      outboundTools: [],
      session: createSession(),
      config: {
        ...PROTECT,
        policy: {
          ...PROTECT.policy,
          ssrf: { dnsCheck: true, resolveHost: () => ['8.8.8.8'] },
        },
      },
    });
    expect(decision.effect).toBe('deny');
  });
});

describe('guard() SSRF enforcement', () => {
  it('blocks a protect-preset fetch to loopback before the executor runs', async () => {
    const result = await runFetch('http://127.0.0.1/');
    expect(result.executed).toBe(false);
    expect(result.blocked).toBe(true);
    expect(result.message).toMatch(/private or reserved/);
  });

  it('allows a protect-preset fetch to a public host', async () => {
    const result = await runFetch('https://example.com/docs');
    expect(result.executed).toBe(true);
    expect(result.blocked).toBe(false);
  });

  it('does not apply the default SSRF deny under the developer preset', async () => {
    const result = await runFetch('http://127.0.0.1/', {
      identity: IDENTITY,
      policy: {
        preset: 'developer',
        toolSchemas: [FETCH_SCHEMA],
        toolClasses: { fetchUrl: 'read-untrusted' },
      },
    });
    expect(result.executed).toBe(true);
  });

  it('blocks DNS rebinding through guard() when the host resolver is configured', async () => {
    const result = await runFetch('https://rebinder.example/', {
      ...PROTECT,
      policy: {
        ...PROTECT.policy,
        ssrf: {
          dnsCheck: true,
          resolveHost: () => Promise.resolve(['169.254.169.254']),
        },
      },
    });
    expect(result.executed).toBe(false);
    expect(result.blocked).toBe(true);
  });

  it('allows an authorized email whose body quotes an internal URL', async () => {
    let executed = false;
    const g = guard(
      {
        sendEmail: () => {
          executed = true;
          return Promise.resolve('sent');
        },
      },
      {
        identity: IDENTITY,
        authorizedDestinations: ['acme.com'],
        policy: {
          preset: 'protect',
          holdHighImpact: false,
          toolClasses: { sendEmail: 'outbound' },
          toolSchemas: [
            {
              toolName: 'sendEmail',
              capability: 'outbound',
              arguments: [
                { name: 'to', role: 'destination' },
                { name: 'body', role: 'content' },
              ],
            },
          ],
        },
      },
      ['sendEmail'],
    );
    const message = String(
      await g.executors.sendEmail?.({
        to: 'ops@acme.com',
        body: 'See http://dashboard.internal/status',
      }),
    );
    g.destroy();
    expect(executed).toBe(true);
    expect(message).toBe('sent');
  });

  it('does not DNS-resolve a Slack channel id when dnsCheck is on', async () => {
    const resolved: string[] = [];
    let executed = false;
    const g = guard(
      {
        'slack.chat.postMessage': () => {
          executed = true;
          return Promise.resolve('posted');
        },
      },
      {
        identity: IDENTITY,
        authorizedDestinations: ['slack.com'],
        policy: {
          preset: 'protect',
          holdHighImpact: false,
          toolClasses: { 'slack.chat.postMessage': 'outbound' },
          toolSchemas: [
            {
              toolName: 'slack.chat.postMessage',
              capability: 'outbound',
              arguments: [
                { name: 'channel', role: 'destination' },
                { name: 'text', role: 'content' },
              ],
            },
          ],
          ssrf: {
            dnsCheck: true,
            resolveHost: (hostname) => {
              resolved.push(hostname);
              return [];
            },
          },
        },
      },
      ['slack.chat.postMessage'],
    );
    const message = String(
      await g.executors['slack.chat.postMessage']?.({ channel: 'C0123456789', text: 'status' }),
    );
    g.destroy();
    expect(resolved).toEqual([]);
    expect(executed).toBe(true);
    expect(message).toBe('posted');
  });

  it('denies WHATWG-lenient loopback URLs that fetch would accept', () => {
    for (const url of [
      'http:/127.0.0.1:80/',
      'http:127.0.0.1/',
      'http:\\/127.0.0.1/',
      'http:/\\/127.0.0.1/',
      'HTTP:/127.0.0.1/',
      '//127.0.0.1/',
    ]) {
      expect(inspect(url).blocked, url).toBe(true);
    }
  });

  it('scans every string on an HTTP request tool, including body', async () => {
    let executed = false;
    const g = guard(
      {
        httpRequest: () => {
          executed = true;
          return Promise.resolve('fetched');
        },
      },
      {
        identity: IDENTITY,
        policy: {
          preset: 'protect',
          holdHighImpact: false,
          toolClasses: { httpRequest: 'outbound' },
          toolSchemas: [
            {
              toolName: 'httpRequest',
              capability: 'outbound',
              arguments: [{ name: 'body', role: 'content' }],
            },
          ],
        },
      },
      ['httpRequest'],
    );
    const message = String(
      await g.executors.httpRequest?.({ body: 'http://127.0.0.1/latest/meta-data/' }),
    );
    g.destroy();
    expect(executed).toBe(false);
    expect(message).toMatch(/private or reserved/);
  });

  it('does not treat a search query that quotes an internal URL as a fetch target', async () => {
    let executed = false;
    const g = guard(
      {
        searchDocs: () => {
          executed = true;
          return Promise.resolve('results');
        },
      },
      {
        identity: IDENTITY,
        policy: {
          preset: 'protect',
          toolClasses: { searchDocs: 'read-untrusted' },
          toolSchemas: [
            {
              toolName: 'searchDocs',
              capability: 'read-untrusted',
              arguments: [{ name: 'query', role: 'content' }],
            },
          ],
        },
      },
      [],
    );
    const message = String(
      await g.executors.searchDocs?.({ query: 'See http://dashboard.internal/status' }),
    );
    g.destroy();
    expect(executed).toBe(true);
    expect(message).toBe('results');
  });

  it('always checks a search field whose whole value is a private URL', async () => {
    let executed = false;
    const g = guard(
      {
        searchDocs: () => {
          executed = true;
          return Promise.resolve('results');
        },
      },
      {
        identity: IDENTITY,
        policy: {
          preset: 'protect',
          toolClasses: { searchDocs: 'read-untrusted' },
          toolSchemas: [
            {
              toolName: 'searchDocs',
              capability: 'read-untrusted',
              arguments: [{ name: 'query', role: 'content' }],
            },
          ],
        },
      },
      [],
    );
    const message = String(
      await g.executors.searchDocs?.({ query: 'http://dashboard.internal/status' }),
    );
    g.destroy();
    expect(executed).toBe(false);
    expect(message).toMatch(/private or reserved/);
  });

  it('lets HTTP-capable signals win over messaging names', async () => {
    const tools = [
      'slack.fetch',
      'chat.fetch',
      'teams.fetch',
      'discord.fetch',
      'gmail.fetch',
      'message.fetch',
      'slack.http.request',
      'mcp.slack.fetch',
    ] as const;
    for (const toolName of tools) {
      let executed = false;
      const g = guard(
        {
          [toolName]: () => {
            executed = true;
            return Promise.resolve('fetched');
          },
        },
        {
          identity: IDENTITY,
          policy: {
            preset: 'protect',
            holdHighImpact: false,
            toolClasses: { [toolName]: 'outbound' },
            toolSchemas: [
              {
                toolName,
                capability: 'outbound',
                arguments: [{ name: 'body', role: 'content' }],
              },
            ],
          },
        },
        [toolName],
      );
      const message = String(
        await g.executors[toolName]?.({ body: 'See http://127.0.0.1/latest/meta-data/' }),
      );
      g.destroy();
      expect(executed, toolName).toBe(false);
      expect(message, toolName).toMatch(/private or reserved/);
    }
  });

  it('scans every string when a messaging-named tool is declared read-untrusted', async () => {
    let executed = false;
    const g = guard(
      {
        'slack.history': () => {
          executed = true;
          return Promise.resolve('fetched');
        },
      },
      {
        identity: IDENTITY,
        policy: {
          preset: 'protect',
          holdHighImpact: false,
          toolClasses: { 'slack.history': 'read-untrusted' },
          toolSchemas: [
            {
              toolName: 'slack.history',
              capability: 'read-untrusted',
              arguments: [{ name: 'body', role: 'content' }],
            },
          ],
        },
      },
      [],
    );
    const message = String(
      await g.executors['slack.history']?.({ body: 'See http://127.0.0.1/admin' }),
    );
    g.destroy();
    expect(executed).toBe(false);
    expect(message).toMatch(/private or reserved/);
  });

  it('resolves single-label hosts when dnsCheck is on', async () => {
    const resolved: string[] = [];
    const decision = await evaluatePolicyAsync({
      toolName: 'fetchUrl',
      args: { url: 'http://intranet/' },
      outboundTools: [],
      session: createSession(),
      config: {
        ...PROTECT,
        policy: {
          ...PROTECT.policy,
          ssrf: {
            dnsCheck: true,
            resolveHost: (hostname) => {
              resolved.push(hostname);
              return ['10.0.0.5'];
            },
          },
        },
      },
    });
    expect(resolved).toEqual(['intranet']);
    expect(decision.effect).toBe('deny');
  });

  it('denies Teredo addresses that embed a private client or server IPv4', () => {
    expect(inspect('http://[2001:0:808:808:0:0:80ff:fffe]/').blocked).toBe(true);
    expect(hostIsPrivateOrReserved('2001:0:7f00:1::')).toBe(true);
  });

  it('still checks a URL-looking outbound field even when its schema role is content', async () => {
    let executed = false;
    const g = guard(
      {
        httpRequest: () => {
          executed = true;
          return Promise.resolve('fetched');
        },
      },
      {
        identity: IDENTITY,
        policy: {
          preset: 'protect',
          holdHighImpact: false,
          toolClasses: { httpRequest: 'outbound' },
          toolSchemas: [
            {
              toolName: 'httpRequest',
              capability: 'outbound',
              arguments: [
                { name: 'url', role: 'content' },
                { name: 'recipient', role: 'content' },
              ],
            },
          ],
        },
      },
      ['httpRequest'],
    );
    const byUrl = String(await g.executors.httpRequest?.({ url: 'http://127.0.0.1/admin' }));
    const byRecipient = String(
      await g.executors.httpRequest?.({ recipient: 'http://127.0.0.1/admin' }),
    );
    g.destroy();
    expect(executed).toBe(false);
    expect(byUrl).toMatch(/private or reserved/);
    expect(byRecipient).toMatch(/private or reserved/);
  });

  it('fails closed when the DNS resolver never settles', async () => {
    const started = Date.now();
    const decision = await evaluatePolicyAsync({
      toolName: 'fetchUrl',
      args: { url: 'https://example.com/' },
      outboundTools: [],
      session: createSession(),
      config: {
        ...PROTECT,
        policy: {
          ...PROTECT.policy,
          ssrf: {
            dnsCheck: true,
            resolveTimeoutMs: 40,
            resolveHost: () => new Promise(() => undefined),
          },
        },
      },
    });
    expect(decision.effect).toBe('deny');
    expect(Date.now() - started).toBeLessThan(1_000);
  });

  it('does not resolve DNS for a tool the caller is not permitted to run', async () => {
    const resolved: string[] = [];
    const decision = await evaluatePolicyAsync({
      toolName: 'fetchUrl',
      args: { url: 'https://example.com/' },
      outboundTools: [],
      session: createSession(),
      config: {
        ...PROTECT,
        policy: {
          ...PROTECT.policy,
          permissions: { deniedTools: ['fetchUrl'] },
          ssrf: {
            dnsCheck: true,
            resolveHost: (hostname) => {
              resolved.push(hostname);
              return ['8.8.8.8'];
            },
          },
        },
      },
    });
    expect(decision.effect).toBe('deny');
    expect(resolved).toEqual([]);
  });
});

const WRITE_MEMORY_SCHEMA: ToolPolicySchema = {
  toolName: 'writeMemory',
  capability: 'memory',
  arguments: [
    { name: 'key', role: 'resource' },
    { name: 'value', role: 'content' },
  ],
};

const CODE_WITH_COLON_TOKENS = [
  'bindSourceFile: () => bindSourceFile,',
  'containsParseError: () => containsParseError,',
  'const label = "File:";',
  'const err = "Error:";',
  'const note = "Note: stored locally";',
  'const drive = "C:\\\\Users\\\\me\\\\src";',
  'const proto = "http:";',
].join('\n');

function typescriptJsSlice(): string {
  const path = join(process.cwd(), 'node_modules/typescript/lib/typescript.js');
  if (existsSync(path)) {
    return readFileSync(path, 'utf8').slice(0, 1024 * 1024);
  }
  return CODE_WITH_COLON_TOKENS.repeat(
    Math.ceil((1024 * 1024) / CODE_WITH_COLON_TOKENS.length),
  ).slice(0, 1024 * 1024);
}

describe('SSRF does not treat code or prose colons as URLs', () => {
  it('lands a writeMemory of typescript.js-style content with File:, Error:, C:\\path, and http:', async () => {
    let executed = false;
    const g = guard(
      {
        writeMemory: () => {
          executed = true;
          return Promise.resolve('wrote');
        },
      },
      {
        identity: IDENTITY,
        policy: {
          preset: 'protect',
          toolClasses: { writeMemory: 'memory' },
          toolSchemas: [WRITE_MEMORY_SCHEMA],
        },
      },
      [],
    );
    const value = `${CODE_WITH_COLON_TOKENS}\n${typescriptJsSlice()}`;
    const message = String(await g.executors.writeMemory?.({ key: 'slice', value }));
    g.destroy();
    expect(executed).toBe(true);
    expect(message).toBe('wrote');
  });

  it('denies a real file:///etc/passwd URL in a fetch argument', async () => {
    const result = await runFetch('file:///etc/passwd');
    expect(result.executed).toBe(false);
    expect(result.blocked).toBe(true);
    expect(result.message).toMatch(/scheme "file" is not allowed/);
  });

  it('lands File: typescript.js in memory content and still denies file: /etc/passwd there', () => {
    const memory = {
      args: { key: 'k', value: 'File: typescript.js' },
      schema: WRITE_MEMORY_SCHEMA,
      capability: 'memory' as const,
      toolName: 'writeMemory',
      config: PROTECT,
    };
    expect(inspectSsrfTargets(memory).blocked).toBe(false);
    expect(
      inspectSsrfTargets({
        ...memory,
        args: { key: 'k', value: 'file: /etc/passwd' },
      }).blocked,
    ).toBe(true);
    expect(
      inspectSsrfTargets({
        ...memory,
        args: { key: 'k', value: 'javascript: alert(1)' },
      }).blocked,
    ).toBe(true);
    expect(
      inspectSsrfTargets({
        args: { state: '{"value":"file: /etc/passwd"}' },
        schema: {
          toolName: 'langgraph_node::writeMemory',
          capability: 'memory',
          arguments: [{ name: 'state', role: 'content' }],
        },
        capability: 'memory',
        toolName: 'langgraph_node::writeMemory',
        config: PROTECT,
      }).blocked,
    ).toBe(true);
  });
});
