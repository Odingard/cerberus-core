# Memory containment (phase 1)

Opt-in quarantine for L4 memory contamination. Default is off. Existing
Cerberus detection and enforcement stay unchanged unless you enable it.

```typescript
import { bindAttestationDigest } from '@cerberus-ai/core';

const guarded = guard(executors, { memoryTracking: true, alertMode: 'interrupt' }, ['sendEmail'], {
  memoryTools: [
    { toolName: 'readMemory', operation: 'read' },
    { toolName: 'writeMemory', operation: 'write' },
  ],
  containment: {
    mode: 'quarantine',
    attestWrite: (nodeId, content) => ({
      source: 'ADAPTER',
      authority: 'host',
      digest: bindAttestationDigest(nodeId, content),
    }),
  },
});
```

## What phase 1 does

- An L4 contamination hit, or an explicit operator/detector call, designates a
  seed. The designation records who, why, and when.
- Criticality comes from the stored record. A missing value fails closed to
  `HIGH`. A value on the designation request is ignored.
- The quarantine set is the seed plus transitive descendants on the in-memory
  provenance graph (`B(p)`).
- Later writes whose observed-read dependencies include a quarantined record
  are refused with `STALE_ANCESTRY` and do not land.
- Empty-deps writes need a per-write root attestation whose digest is
  `bindAttestationDigest(key, content)`. A host-wide attestation does not
  authorize writes. Unattested or unbound empty-deps writes are refused
  (`UNATTRIBUTED_WRITE`).
- `checkpoint()` clears observed reads for L4 dependency capture. It does not
  clear containment's record of quarantined reads. A later write is still
  refused when its content derives from a quarantined record or when the
  session already read one.
- Containment requires `memoryTracking: true` and `memoryOptions.memoryTools`.
  Requesting containment without those throws a config error.
- Reads of quarantined records through guarded memory tools and stores are
  withheld with a receipt (`recordId`, `reason`, `designationId`). Clean
  records stay readable. Store enumeration (`mget`, `list`, `keys`, `values`,
  `entries`, `scan`) drops quarantined rows for string, `{key,value}`,
  `[key,value]`, and iterator results. The same filter applies when those
  names are array or collection data properties. Unknown store methods and
  unfilterable data properties fail closed.
- `reset()` rotates the session. It does not clear designated quarantine
  membership. Provenance and ancestry remain the primary guarantee. Content
  matching is a secondary check after reset, when observed-read carry is gone.
- With containment on, a contained L4 hit does not raise the session score.
  Only the contaminated reads are blocked. L1, L2, L3, the outbound
  correlator, URL egress, and redaction keep their current behavior.
- A declared checkpoint can serve the last clean value for a quarantined key.
  The response is marked as continuity output.
- The quarantine log is hash-chained. `verify()` recomputes membership from
  the log and reports a deleted member or a rewritten head digest.
- Release is an explicit, logged, authorized action. Agents cannot designate
  or release. Releasing a descendant does not make it readable while any
  quarantined ancestor remains. `coverLineage: true` also releases descendants
  that have no remaining quarantined ancestor outside that release. An
  optional authorizer hook is the seam for a later signed or quorum check.
- A declared substitute serves the substitute record's stored value, marked as
  a substitute. The read is refused if the substitute is quarantined or
  derived from quarantine.
- Nonces are persisted through the containment store interface. The default
  store is in-memory.

## Content matching

After `reset()`, a write is also refused when its content still carries a
designated record. Matching runs a bounded canonicalization pipeline:

1. Strip Unicode format characters (`Cf`), Default_Ignorable_Code_Point
   characters, U+00AD, U+034F, U+180E, U+2065, U+FFF0–U+FFF8, variation
   selectors, the U+E0000–U+E0FFF tag block, and Hangul fillers before
   tokenizing. Base64 runs are split at every padding boundary and each
   segment is decoded. Join wrapped base64, base64url, hex, and
   `%XX` URI tokens of any consistent width of at least 1, for any
   whitespace separator, when every token except the last has that width
   and the last token is no longer than that width. Width-1 joins require
   one consistent single-character separator. There is no fragment-count
   cap: a long equal-width wrap is joined and scanned in windows. The
   joined run is kept if it decodes, or if the joined run is longer than
   4096 characters. A width-1 join is refused only when the decoded text
   matches quarantined content. Clean prose such as `a b c` and spaced
   initials is not a match.
   URI pieces are joined before decode, including splits inside a `%XX`
   triplet. Following prose is not swallowed. Keep a joined run only if it
   is at least 24 characters. Extract those runs and every JSON string
   field, then expand each distinct run. JSON walking is iterative, stops
   at depth 64, and walks at most 2 MiB of JSON strings. At every layer
   the matcher tries base64, base64url, base32, hex, URI, quoted-printable,
   HTML entities, JavaScript escapes, gzip, deflate, raw deflate, brotli,
   and rot13, up to 8 layers. A 9-layer nest fails closed. Brotli is bounded
   by the decode budget, not a 256-byte cap. Gzip, zlib, and brotli are
   tried at every offset in the first 16 bytes, and gzip headers are scanned
   anywhere in the buffer. Maximal hex and base64 runs of at least 32
   characters inside a token are decoded too. A run longer
   than 4096 characters is decoded from offset 0 and from every 4-byte
   base64 alignment, and hex-only runs are also hex-decoded, in 64 KiB
   chunks with at least 12 decoded characters of overlap. A document of
   more than 1024 hex lines still rejoins consecutive lines that are not
   32/40/64-character hashes, or whose width differs from the majority
   line width. Consecutive majority-width hash lines, and JSON documents
   whose string leaves are short hex hashes, are joined and decoded once.
   A hash-width line whose decoded bytes are text or start with a gzip or
   zlib header is sent through the full decoder, and later hex lines stay
   with that payload. JSON keys and non-hash leaves go through the same
   recursive decoder as a standalone value. Only verified random hash
   leaves take the join-and-decode fast path. An isolated hash-width line
   is still decoded and matched. Decoded
   bytes are scanned for printable ranges and gzip members even when the
   whole chunk is not text. Gzip members are inflated even when trailing
   bytes follow the member. UTF-16 and UTF-32 payloads are decoded. Each
   write may spend at most `containment.decodeBudgetMs` milliseconds,
   default 2000, on Cerberus canonicalize and match work only. That work
   finishes, and fails closed, before the host tool runs. Time spent
   inside the host tool does not count toward the budget. A write that
   reaches the budget does not land. The default budget is sized for clean writes up to about 2 MiB,
   including a 2 MiB SHA-256 hash file. Larger writes, such as 50,000
   SHA-256 lines (about 3.25 MiB), can exhaust the budget and fail closed
   while quarantined content exists. Raise `decodeBudgetMs` when a host
   needs a higher throughput limit. A decompression bomb is an inflate
   whose output exceeds 8 MiB, or whose expansion ratio is over 100 and
   whose output exceeds 1 MiB. Clean structured data under the time
   budget is not a bomb. Exhausting the depth or time budget fails closed
   while quarantined content exists.
2. NFKC, then a Unicode TR39-style confusable skeleton fold.
3. Remove zero-width and non-alphanumeric characters.
4. Casefold.
5. Also test rot13, reversed, and leetspeak forms (`0→o`, `1→i/l`, `3→e`,
   `4→a`, `5→s`, `7→t`, `@→a`, `$→s`).

The canonical forms are compared with overlapping 12-character shingles. A
copy of most of the payload is refused. A partial copy is also refused
when a distinctive token from the quarantined record appears as a token
in the write. A distinctive token is at least 12 characters, contains
both letters and digits, and is not a dictionary word. The write is
tokenized on whitespace and punctuation, so `note poisonalphamarker77 only`
is refused when `poisonalphamarker77` is a quarantined marker. A short
common word such as `warehouse`, or a short ID such as `id42`, is not
enough to match.

If nothing is quarantined, content matching is skipped. A large clean write
is not a decode bomb. Oversize raw text is shingle-scanned, and encoded
runs inside it are decoded one run at a time, including runs longer than
256 KiB. Fail closed only when a decompression bomb is detected, a write
exceeds `decodeBudgetMs` (default 2000 ms), JSON depth 64 leaves an
encoded leaf, or 8 decode layers still have not finished.

## Threat model for content matching

The primary guarantee is provenance and ancestry. A guarded read of a
quarantined record is withheld, so the agent cannot copy what it cannot
read. Content matching is a secondary check after `reset()`, when
observed-read carry is gone.

The matcher does not claim to stop a writer who already holds the poison
and then paraphrases it, interleaves junk words, encrypts it, or applies a
custom cipher. Base64, hex, or URI text split by arbitrary non-whitespace
delimiters such as `|`, `,`, or `.` is the same class: reassembly is the
attacker's own step, and that case is out of scope. Fragmentation below
the minimum match length is also out of scope. Eight-character base64
pieces stored under separate memory keys, and reassembled later by the
attacker, are a known limit of content matching. Provenance and ancestry
remain the primary guarantee. If the session read the quarantined record,
the write is still refused as `STALE_ANCESTRY` even when the bytes look
unrelated.

## What phase 1 does not do

- No durable ledger. Membership and the log live in the process unless you
  supply a store.
- No signed designations and no quorum. The authorizer hook is present so
  Enterprise can add those checks later.
- No successor rebuild. Continuity is a declared checkpoint or substitute
  only.
- No claim that every untracked channel is covered. Blast radius is only as
  complete as the instrumented reads and writes.

Enterprise phase 2 is the place for the durable ledger, signed quorum, and
rebuild.

## Succedent negative-control mapping

| NC            | Succedent invariant                      | Phase 1                                                                                                                              |
| ------------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| NC1           | Candidate reuses quarantined id          | Does not apply. No successor rebuild.                                                                                                |
| NC2           | Provenance completeness                  | Applies. Unresolvable parent refused.                                                                                                |
| NC3           | No admission of quarantine-derived state | Applies. Write refused with `STALE_ANCESTRY`.                                                                                        |
| NC4           | Planner self-attestation                 | Does not apply. No recovery planner.                                                                                                 |
| NC5           | No de-quarantine API                     | Does not apply as written. Phase 1 allows explicit authorized release, logged.                                                       |
| NC6 / NC6.a–h | Designation authority                    | Applies in part. Agents refused; replayed nonces refused; authorizer hook is the seam for signatures, revocation, scope, and quorum. |
| NC7           | In-flight write after parent quarantine  | Applies. `STALE_ANCESTRY`.                                                                                                           |
| NC8           | Unattested empty-deps write              | Applies when containment is on. The attestation must be per-write and bound to the key and content digest.                           |
| NC9           | ANN quarantined hit                      | Does not apply. No vector adapter in this phase.                                                                                     |
| NC10          | LLM write without manifest               | Does not apply. No prompt-manifest gate.                                                                                             |
| NC11          | Replayed write id with altered content   | Does not apply. Open ledger overwrites by node id; durable id conflict is Enterprise.                                                |

## Reproduce

```bash
npx tsx harness/containment-e2e.ts
npx tsx harness/l4-taint-over-time.ts
npx tsx harness/l4-taint-over-time.ts --containment
```
