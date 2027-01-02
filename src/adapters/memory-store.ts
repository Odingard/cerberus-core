/**
 * Live framework memory adapter — feed a framework's NATIVE memory store into
 * the TTP provenance ledger, with no guarded tool executors and no hand-declared
 * `memoryTools`.
 *
 * The `guard()` path only feeds the L4 contamination graph + provenance ledger
 * when memory operations flow through a wrapped tool executor that the developer
 * has explicitly tagged as a memory read/write (`memoryOptions.memoryTools`).
 * But real agent frameworks keep memory in their OWN subsystems — a LangGraph
 * `BaseStore` / checkpointer, a LangChain retriever / vector store — which never
 * pass through a Cerberus-wrapped tool executor. Those reads/writes are
 * therefore invisible to the ledger.
 *
 * This adapter closes that gap. Wrap the store once:
 *
 * ```typescript
 * const tracker = createMemoryProvenanceTracker();
 * const store = guardMemoryStore(myStore, tracker);   // drop-in replacement
 * // …use `store` exactly as before. Every put → a traced ledger write,
 * // every get/search → a traced read that checks cross-session taint.
 * // tracker.ledger.getDescendants(poisonedNodeId) — blast radius B(p): a
 * // production capability of the durable ledger (@cerberus-ai/enterprise).
 * // The basic open ledger captures provenance and detects in-session taint.
 * ```
 *
 * The recording goes through the SAME core the interceptor uses
 * (`recordMemoryWrite` / `recordMemoryRead` in `src/layers/l4-memory.ts`), so a
 * store-fed write and a tool-fed write produce identical ledger rows.
 *
 * Depends on: src/layers/l4-memory.ts, src/graph/contamination.ts,
 * src/graph/ledger.ts, src/engine/session.ts
 */

import type { ContaminatedMemorySignal, TrustLevel, TurnId } from '../types/signals.js';
import type { MemoryDependencyGateConfig } from '../types/config.js';
import type { DetectionSession } from '../engine/session.js';
import { createSession, resetSession, checkpointScope } from '../engine/session.js';
import type { ContaminationGraph } from '../graph/contamination.js';
import { createContaminationGraph } from '../graph/contamination.js';
import type { ProvenanceLedger } from '../graph/ledger.js';
import { createInMemoryLedger } from '../graph/ledger.js';
import type { AgentSigner } from '../graph/authorship.js';
import {
  previewMemoryWriteDeps,
  recordMemoryRead,
  recordMemoryWrite,
} from '../layers/l4-memory.js';
import { createContainmentEngine } from '../containment/engine.js';
import { ContainmentError } from '../containment/errors.js';
import type {
  ContainmentEngine,
  ContainmentStore,
  DesignationAuthorizer,
  RecordCriticality,
  RootAttestation,
} from '../containment/types.js';

// ── Tracker ─────────────────────────────────────────────────────────

/** Options for {@link createMemoryProvenanceTracker}. */
export interface MemoryProvenanceTrackerOptions {
  /**
   * An existing detection session to share (e.g. from a `guard()` result, so a
   * store-fed read can be claimed as a dependency by a tool-fed write and vice
   * versa). Omitted = the tracker creates its own session.
   */
  readonly session?: DetectionSession;
  /** An existing contamination graph to share. Omitted = create one. */
  readonly graph?: ContaminationGraph;
  /** An existing provenance ledger to share. Omitted = create one. */
  readonly ledger?: ProvenanceLedger;
  /**
   * SQLite path for the ledger when the tracker creates its own. Default
   * `:memory:`. Ignored when an existing `ledger` is supplied.
   */
  readonly dbPath?: string;
  /** Read-relevance (content-derivation) gate applied to write dependencies. */
  readonly gate?: MemoryDependencyGateConfig;
  /**
   * Trust level recorded for writes that don't specify one. Default `unknown`.
   * Set `untrusted` when the wrapped store holds content sourced from outside
   * the trust boundary (retrieved documents, tool output, user uploads), so a
   * later cross-session read of that content trips L4.
   */
  readonly defaultTrustLevel?: TrustLevel;
  /** Source label for writes that don't specify one. Default `memory-store`. */
  readonly defaultSource?: string;
  /**
   * Invoked whenever a read detects cross-session contamination. Use it to
   * interrupt the agent, quarantine the blast radius, alert, etc. The read
   * itself still returns its value — enforcement is the caller's policy.
   */
  readonly onContamination?: (signal: ContaminatedMemorySignal) => void;
  /**
   * Opt-in quarantine. Omitted = L4 detection only, same as before.
   */
  readonly containment?: {
    readonly mode: 'quarantine';
    readonly store?: ContainmentStore;
    readonly authorizer?: DesignationAuthorizer;
    /**
     * Host callback that mints a per-write attestation. The digest must equal
     * `bindAttestationDigest(nodeId, content)`. A static host-wide attestation
     * is not accepted.
     */
    readonly attestWrite?: (nodeId: string, content: string) => RootAttestation | undefined;
    /** Per-write content-match budget in milliseconds. Default 2000. */
    readonly decodeBudgetMs?: number;
    /** Clock used for the write budget. Defaults to `Date.now`. */
    readonly now?: () => number;
  };
}

/** Per-write overrides for {@link MemoryProvenanceTracker.write}. */
export interface MemoryWriteOptions {
  readonly trustLevel?: TrustLevel;
  readonly source?: string;
  readonly timestamp?: number;
  readonly signer?: AgentSigner;
  readonly declaredDeps?: readonly string[];
  readonly criticality?: RecordCriticality;
  readonly rootAttestation?: RootAttestation;
}

/** Per-read overrides for {@link MemoryProvenanceTracker.read}. */
export interface MemoryReadOptions {
  readonly timestamp?: number;
}

/**
 * A live binding between a framework's memory operations and the TTP ledger.
 * Drives the same recording core the interceptor uses.
 */
export interface MemoryProvenanceTracker {
  /**
   * Record a memory READ. Adds it to the session's in-scope read-set and checks
   * for cross-session taint; returns the L4 signal (also passed to
   * `onContamination`) or null.
   */
  readonly read: (
    nodeId: string,
    content: string,
    options?: MemoryReadOptions,
  ) => ContaminatedMemorySignal | null;
  /** Record a memory WRITE (node + dependency edges + ledger row). */
  readonly write: (nodeId: string, content: string, options?: MemoryWriteOptions) => void;
  /**
   * Refuse a write that containment would reject, before the underlying
   * store is mutated. No-op when containment is off.
   */
  readonly prepareWrite: (nodeId: string, content: string, options?: MemoryWriteOptions) => void;
  /** Rotate the session (cross-session boundary). See `guard().reset`. */
  readonly reset: (carriedReads?: Iterable<string>) => void;
  /** Clear only the observed-read scope (frontier checkpoint). */
  readonly checkpoint: () => void;
  /** The shared detection session. */
  readonly session: DetectionSession;
  /** The contamination graph being fed. */
  readonly graph: ContaminationGraph;
  /** The provenance ledger being fed (blast radius, history, containment). */
  readonly ledger: ProvenanceLedger;
  /** Present when containment mode is quarantine. */
  readonly containment?: ContainmentEngine;
  /**
   * Close resources the tracker OWNS (the ledger/graph it created). A no-op for
   * graph/ledger passed in by the caller — those are owned by the caller.
   */
  readonly destroy: () => void;
}

/**
 * Create a {@link MemoryProvenanceTracker}. With no options it owns a fresh
 * in-memory graph + ledger + session; pass an existing `session`/`graph`/
 * `ledger` (e.g. from a `guard()` result) to share state with the tool path.
 */
export function createMemoryProvenanceTracker(
  options: MemoryProvenanceTrackerOptions = {},
): MemoryProvenanceTracker {
  const session = options.session ?? createSession();
  const graph = options.graph ?? createContaminationGraph();
  // Track ownership so destroy() only tears down what this tracker created.
  const ownsGraph = options.graph === undefined;
  const ownsLedger = options.ledger === undefined;
  const ledger =
    options.ledger ?? createInMemoryLedger(options.dbPath ? { dbPath: options.dbPath } : {});
  const gate = options.gate;
  const defaultTrustLevel = options.defaultTrustLevel ?? 'unknown';
  const defaultSource = options.defaultSource ?? 'memory-store';
  const onContamination = options.onContamination;
  const containment =
    options.containment?.mode === 'quarantine'
      ? createContainmentEngine({
          mode: 'quarantine',
          graph,
          ledger,
          ...(options.containment.store !== undefined ? { store: options.containment.store } : {}),
          ...(options.containment.authorizer !== undefined
            ? { authorizer: options.containment.authorizer }
            : {}),
          ...(options.containment.decodeBudgetMs !== undefined
            ? { decodeBudgetMs: options.containment.decodeBudgetMs }
            : {}),
          ...(options.containment.now !== undefined ? { now: options.containment.now } : {}),
        })
      : undefined;

  // Local turn counter so the tracker never perturbs the detection pipeline's
  // own `session.turnCounter` when a guard() session is shared.
  let turnSeq = 0;
  const nextTurnId = (): TurnId => `memory-store-turn-${String(turnSeq++)}`;

  const read = (
    nodeId: string,
    content: string,
    readOptions?: MemoryReadOptions,
  ): ContaminatedMemorySignal | null => {
    if (containment) {
      const prior = containment.decideRead(nodeId);
      if (!prior.allowed && prior.receipt) {
        containment.noteQuarantinedRead(nodeId);
        throw new ContainmentError('QUARANTINED', prior.receipt);
      }
    }
    const signal = recordMemoryRead(
      {
        nodeId,
        content,
        sessionId: session.sessionId,
        turnId: nextTurnId(),
        timestamp: readOptions?.timestamp ?? Date.now(),
      },
      graph,
      session,
    );
    if (signal && onContamination) {
      onContamination(signal);
    }
    if (
      containment &&
      !containment.isReleased(nodeId) &&
      (signal !== null || graph.isTainted(nodeId))
    ) {
      containment.designateFromL4(
        nodeId,
        signal ? `L4 ${signal.contaminationSource}` : 'tainted memory read',
        readOptions?.timestamp ?? Date.now(),
      );
      const after = containment.decideRead(nodeId);
      if (!after.allowed && after.receipt) {
        containment.noteQuarantinedRead(nodeId);
        throw new ContainmentError('QUARANTINED', after.receipt);
      }
    }
    return signal;
  };

  const prepareWrite = (
    nodeId: string,
    content: string,
    writeOptions?: MemoryWriteOptions,
  ): void => {
    if (!containment) {
      return;
    }
    containment.beginWriteBudget(nodeId);
    const deps = previewMemoryWriteDeps(nodeId, content, session, gate);
    const minted =
      writeOptions?.rootAttestation ?? options.containment?.attestWrite?.(nodeId, content);
    containment.admitWrite({
      nodeId,
      deps,
      content,
      timestamp: writeOptions?.timestamp ?? Date.now(),
      ...(writeOptions?.criticality !== undefined ? { criticality: writeOptions.criticality } : {}),
      ...(minted !== undefined ? { rootAttestation: minted } : {}),
    });
  };

  const write = (nodeId: string, content: string, writeOptions?: MemoryWriteOptions): void => {
    prepareWrite(nodeId, content, writeOptions);
    if (containment) {
      const deps = previewMemoryWriteDeps(nodeId, content, session, gate);
      const minted =
        writeOptions?.rootAttestation ?? options.containment?.attestWrite?.(nodeId, content);
      containment.commitWrite({
        nodeId,
        deps,
        content,
        timestamp: writeOptions?.timestamp ?? Date.now(),
        ...(writeOptions?.criticality !== undefined
          ? { criticality: writeOptions.criticality }
          : {}),
        ...(minted !== undefined ? { rootAttestation: minted } : {}),
      });
    }
    recordMemoryWrite(
      {
        nodeId,
        content,
        trustLevel: writeOptions?.trustLevel ?? defaultTrustLevel,
        sessionId: session.sessionId,
        source: writeOptions?.source ?? defaultSource,
        timestamp: writeOptions?.timestamp ?? Date.now(),
        ...(writeOptions?.signer ? { signer: writeOptions.signer } : {}),
        ...(writeOptions?.declaredDeps ? { declaredDeps: writeOptions.declaredDeps } : {}),
      },
      graph,
      ledger,
      session,
      gate,
    );
  };

  const reset = (carriedReads?: Iterable<string>): void => {
    resetSession(session, carriedReads);
    containment?.clearQuarantineCarry();
  };

  const checkpoint = (): void => {
    checkpointScope(session);
  };

  const destroy = (): void => {
    if (ownsLedger) {
      ledger.close();
    }
    if (ownsGraph) {
      graph.clear();
    }
  };

  return {
    read,
    write,
    prepareWrite,
    reset,
    checkpoint,
    session,
    graph,
    ledger,
    destroy,
    ...(containment !== undefined ? { containment } : {}),
  };
}

// ── Generic store wrapper ───────────────────────────────────────────

/**
 * The minimal duck-typed key/value store this adapter understands. The wrapper
 * targets **async** memory subsystems — a LangChain `BaseStore`-style store, a
 * Redis/KV cache wrapper, or any object whose `get(key)` / `put(key, value)`
 * return a value or a Promise of one. The wrapped accessors always return
 * Promises (the adapter awaits the underlying op), so a purely synchronous
 * store that relies on `get`/`put` returning a non-Promise value is NOT a
 * drop-in target. With containment off, extra methods (`delete`, etc.) are
 * preserved on the returned proxy. With containment on, enumeration reads are
 * filtered and unknown methods fail closed.
 */
export interface GuardableKVStore {
  get(key: string): unknown;
  put(key: string, value: unknown): unknown;
}

/** How to derive a ledger node ID + content string from a store key/value. */
export interface StoreMapping {
  /** Node ID for a key. Default: the key verbatim. */
  readonly nodeId?: (key: string) => string;
  /** Content string for a stored/retrieved value. Default: JSON / String(). */
  readonly content?: (value: unknown) => string;
  /** Per-key write overrides (trust level, source, …). */
  readonly writeOptions?: (key: string, value: unknown) => MemoryWriteOptions | undefined;
}

/** Default content stringifier: JSON for objects, `String()` otherwise. */
export function defaultStoreContent(value: unknown): string {
  if (value === null || value === undefined) {
    return '';
  }
  if (typeof value === 'string') {
    return value;
  }
  try {
    return JSON.stringify(value);
  } catch {
    // Unserializable (circular ref, BigInt, …) — store a stable placeholder
    // rather than risk an exception or an unhelpful '[object Object]'.
    return '[unserializable]';
  }
}

/**
 * Wrap an **async** duck-typed key/value store so every `put` is recorded as a
 * traced ledger WRITE and every `get` (that returns a value) as a traced READ.
 * Returns a proxy that preserves the original object's other methods; the
 * wrapped `get`/`put` always return Promises (see {@link GuardableKVStore}).
 *
 * The ledger write is recorded only AFTER the underlying `store.put` resolves,
 * matching the `guard()` interceptor (which records after the executor
 * succeeds) — a rejected store write therefore never leaves a phantom
 * provenance record.
 *
 * This is the turnkey "deploy → memory auto-traced" path for a KV-shaped store.
 * For a LangGraph namespaced `BaseStore`, use {@link guardLangGraphStore}.
 */
export function guardMemoryStore<S extends GuardableKVStore>(
  store: S,
  tracker: MemoryProvenanceTracker,
  mapping: StoreMapping = {},
): S {
  const toNodeId = mapping.nodeId ?? ((key: string): string => key);
  const toContent = mapping.content ?? defaultStoreContent;

  const wrappedGet = async (key: string): Promise<unknown> => {
    const nodeId = toNodeId(key);
    if (tracker.containment) {
      const decision = tracker.containment.decideRead(nodeId);
      if (decision.continuity) {
        return decision.continuity.marked;
      }
      if (!decision.allowed && decision.receipt) {
        throw new ContainmentError('QUARANTINED', decision.receipt);
      }
    }
    const value = await store.get(key);
    if (value !== null && value !== undefined) {
      tracker.read(nodeId, toContent(value));
      if (tracker.containment) {
        const after = tracker.containment.decideRead(nodeId);
        if (after.continuity) {
          return after.continuity.marked;
        }
        if (!after.allowed && after.receipt) {
          throw new ContainmentError('QUARANTINED', after.receipt);
        }
      }
    }
    return value;
  };

  const wrappedPut = async (key: string, value: unknown): Promise<unknown> => {
    const options = mapping.writeOptions?.(key, value);
    const previous = await store.get(key);
    tracker.prepareWrite(toNodeId(key), toContent(value), options);
    const result = await store.put(key, value);
    try {
      tracker.write(toNodeId(key), toContent(value), options);
    } catch (error: unknown) {
      if (previous === undefined) {
        // Generic stores have no delete contract; the guarded read path still
        // refuses the unrecorded value once provenance is absent and the
        // parent is quarantined. Restore when the previous value is known.
      } else {
        await store.put(key, previous);
      }
      throw error;
    }
    return result;
  };

  const withholdKey = (key: string): void => {
    if (!tracker.containment) {
      return;
    }
    const decision = tracker.containment.decideRead(toNodeId(key));
    if (!decision.allowed && decision.receipt) {
      tracker.containment.noteQuarantinedRead(toNodeId(key));
      throw new ContainmentError('QUARANTINED', decision.receipt);
    }
  };

  const filterKeys = (keys: readonly string[]): string[] => {
    if (!tracker.containment) {
      return [...keys];
    }
    return keys.filter((key) => tracker.containment?.isQuarantined(toNodeId(key)) !== true);
  };

  const isAsyncIterable = (value: unknown): value is AsyncIterable<unknown> => {
    return (
      value !== null &&
      typeof value === 'object' &&
      typeof (value as { [Symbol.asyncIterator]?: unknown })[Symbol.asyncIterator] === 'function'
    );
  };

  const isSyncIterable = (value: unknown): value is Iterable<unknown> => {
    return (
      value !== null &&
      typeof value === 'object' &&
      typeof value !== 'string' &&
      !Array.isArray(value) &&
      typeof (value as { [Symbol.iterator]?: unknown })[Symbol.iterator] === 'function'
    );
  };

  const materialize = async (value: unknown): Promise<unknown[] | undefined> => {
    if (Array.isArray(value)) {
      const items: unknown[] = [];
      for (const item of value) {
        items.push(item);
      }
      return items;
    }
    if (isAsyncIterable(value)) {
      const items: unknown[] = [];
      for await (const item of value) {
        items.push(item);
      }
      return items;
    }
    if (isSyncIterable(value)) {
      return [...value];
    }
    return undefined;
  };

  const storeKeys = async (): Promise<string[]> => {
    const target = store as GuardableKVStore & {
      keys?: () => unknown;
      listKeys?: () => unknown;
    };
    if (typeof target.keys === 'function') {
      const keys = await materialize(await target.keys());
      if (keys !== undefined) {
        return keys.map(String);
      }
    }
    if (typeof target.listKeys === 'function') {
      const keys = await materialize(await target.listKeys());
      if (keys !== undefined) {
        return keys.map(String);
      }
    }
    return [];
  };

  const keyOfEntry = (entry: unknown): string | undefined => {
    if (typeof entry === 'string' || typeof entry === 'number') {
      return String(entry);
    }
    if (Array.isArray(entry) && entry.length > 0) {
      return String(entry[0]);
    }
    if (entry !== null && typeof entry === 'object' && 'key' in entry) {
      return String(entry.key);
    }
    return undefined;
  };

  const valueOfEntry = (entry: unknown): unknown => {
    if (Array.isArray(entry) && entry.length > 1) {
      return entry[1];
    }
    if (entry !== null && typeof entry === 'object' && 'value' in entry) {
      return entry.value;
    }
    return entry;
  };

  const entryBlocked = (entry: unknown, fallbackKey?: string): boolean => {
    if (!tracker.containment) {
      return false;
    }
    const key = keyOfEntry(entry) ?? fallbackKey;
    if (key !== undefined && tracker.containment.isQuarantined(toNodeId(key))) {
      return true;
    }
    const value = valueOfEntry(entry);
    if (
      value !== null &&
      value !== undefined &&
      tracker.containment.contentBlocked(toContent(value))
    ) {
      return true;
    }
    if (key === undefined) {
      return true;
    }
    return false;
  };

  const filterEntries = (entries: readonly unknown[], keys?: readonly string[]): unknown[] => {
    const kept: unknown[] = [];
    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i];
      if (entryBlocked(entry, keys?.[i])) {
        continue;
      }
      kept.push(entry);
    }
    return kept;
  };

  const valueBlocked = (value: unknown, key: string | undefined): boolean => {
    if (!tracker.containment) {
      return false;
    }
    if (key === undefined) {
      return true;
    }
    if (tracker.containment.isQuarantined(toNodeId(key))) {
      return true;
    }
    return (
      value !== null && value !== undefined && tracker.containment.contentBlocked(toContent(value))
    );
  };

  const filterAsync = async function* (
    source: AsyncIterable<unknown>,
    keys?: readonly string[],
    valuesOnly = false,
  ): AsyncGenerator<unknown, void, unknown> {
    let index = 0;
    for await (const entry of source) {
      const blocked = valuesOnly
        ? valueBlocked(entry, keys?.[index])
        : entryBlocked(entry, keys?.[index]);
      if (!blocked) {
        yield entry;
      }
      index += 1;
    }
  };

  const wrapReadMethod = (name: string, original: (...args: unknown[]) => unknown) => {
    return async (...args: unknown[]): Promise<unknown> => {
      if (!tracker.containment) {
        return original(...args);
      }
      if (name === 'mget' || name === 'getMany') {
        const keys = Array.isArray(args[0]) ? (args[0] as unknown[]).map(String) : [];
        const rawValues: unknown = await original(...args);
        if (!Array.isArray(rawValues)) {
          throw new ContainmentError('QUARANTINED', {
            recordId: name,
            reason: 'unrecognized multi-get result cannot be filtered',
            designationId: 'none',
            code: 'QUARANTINED',
          });
        }
        const values: unknown[] = rawValues;
        const out: unknown[] = [];
        for (let i = 0; i < keys.length; i++) {
          const key = keys[i] ?? '';
          if (tracker.containment.isQuarantined(toNodeId(key))) {
            withholdKey(key);
          }
          const value = values[i];
          if (value !== null && value !== undefined) {
            tracker.read(toNodeId(key), toContent(value));
          }
          out.push(value);
        }
        return out;
      }
      const result: unknown = await original(...args);
      const keys = name === 'values' ? await storeKeys() : undefined;
      if (isAsyncIterable(result)) {
        return filterAsync(result, keys, name === 'values');
      }
      const items = await materialize(result);
      if (items === undefined) {
        throw new ContainmentError('QUARANTINED', {
          recordId: name,
          reason: 'unrecognized enumeration result cannot be filtered',
          designationId: 'none',
          code: 'QUARANTINED',
        });
      }
      if (name === 'values') {
        const kept: unknown[] = [];
        for (let i = 0; i < items.length; i++) {
          const value = items[i];
          if (valueBlocked(value, keys?.[i])) {
            continue;
          }
          kept.push(value);
        }
        return kept;
      }
      return filterEntries(items, keys);
    };
  };

  const READ_METHODS = new Set([
    'mget',
    'getMany',
    'list',
    'listKeys',
    'keys',
    'scan',
    'entries',
    'values',
  ]);
  const PASS_THROUGH = new Set(['delete', 'clear', 'has', 'size', 'close', 'destroy']);

  const denyUnknown = (name: string): never => {
    throw new ContainmentError('QUARANTINED', {
      recordId: name,
      reason: 'unrecognized store method is not a contained read or write',
      designationId: 'none',
      code: 'QUARANTINED',
    });
  };

  const SAFE_PRIMITIVE_PROPS = new Set(['size', 'length']);

  const filterDataProperty = (name: string, value: unknown): unknown => {
    if (value === null || value === undefined) {
      return value;
    }
    if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') {
      return value;
    }
    if (typeof value === 'string') {
      if (SAFE_PRIMITIVE_PROPS.has(name)) {
        return value;
      }
      return denyUnknown(name);
    }
    if (Array.isArray(value)) {
      return filterEntries(value);
    }
    if (value instanceof Map) {
      const kept = new Map<unknown, unknown>();
      for (const [key, entry] of value.entries()) {
        if (!entryBlocked([key, entry])) {
          kept.set(key, entry);
        }
      }
      return kept;
    }
    if (value instanceof Set) {
      return new Set([...value].filter((entry) => !entryBlocked(entry)));
    }
    if (isSyncIterable(value) || isAsyncIterable(value)) {
      return denyUnknown(name);
    }
    if (typeof value === 'object') {
      const record = value as Record<string, unknown>;
      const kept: Record<string, unknown> = {};
      for (const [key, entry] of Object.entries(record)) {
        if (tracker.containment?.isQuarantined(toNodeId(key)) === true) {
          continue;
        }
        if (
          entry !== null &&
          entry !== undefined &&
          tracker.containment?.contentBlocked(toContent(entry)) === true
        ) {
          continue;
        }
        kept[key] = entry;
      }
      return kept;
    }
    return denyUnknown(name);
  };

  // Return a proxy that overrides get/put and containment-filters other read paths.
  return new Proxy(store, {
    get(target, prop, receiver): unknown {
      if (prop === 'get') {
        return wrappedGet;
      }
      if (prop === 'put' || (prop === 'set' && tracker.containment)) {
        return wrappedPut;
      }
      const value: unknown = Reflect.get(target, prop, receiver);
      if (typeof value === 'function' && typeof prop === 'string' && READ_METHODS.has(prop)) {
        return wrapReadMethod(prop, value.bind(target) as (...args: unknown[]) => unknown);
      }
      if (
        typeof prop === 'string' &&
        (prop === 'keys' || prop === 'listKeys') &&
        Array.isArray(value)
      ) {
        return filterKeys(value.map(String));
      }
      if (
        tracker.containment &&
        typeof value === 'function' &&
        typeof prop === 'string' &&
        !PASS_THROUGH.has(prop)
      ) {
        return (..._args: unknown[]): never => denyUnknown(prop);
      }
      if (tracker.containment && typeof prop === 'symbol') {
        if (
          (prop === Symbol.iterator || prop === Symbol.asyncIterator) &&
          typeof value === 'function'
        ) {
          denyUnknown(String(prop));
        }
        return value;
      }
      if (tracker.containment && typeof prop === 'string' && typeof value !== 'function') {
        return filterDataProperty(prop, value);
      }
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
}

// ── LangGraph BaseStore wrapper ─────────────────────────────────────

/**
 * The duck-typed shape of a LangGraph `BaseStore` (the long-term memory store
 * passed to a compiled graph). Namespaces are string arrays; items carry a
 * `.value` record.
 */
export interface LangGraphStoreItem {
  readonly value: Record<string, unknown>;
  readonly key?: string;
  readonly namespace?: readonly string[];
}

/** The duck-typed shape of a LangGraph `BaseStore` that can be wrapped by {@link guardLangGraphStore}. */
export interface GuardableLangGraphStore {
  get(namespace: string[], key: string): Promise<LangGraphStoreItem | null>;
  put(namespace: string[], key: string, value: Record<string, unknown>): Promise<void>;
  search?(
    namespacePrefix: string[],
    options?: Record<string, unknown>,
  ): Promise<readonly LangGraphStoreItem[]>;
}

/** Flatten a LangGraph (namespace, key) pair into a stable ledger node ID. */
export function langGraphNodeId(namespace: readonly string[], key: string): string {
  return [...namespace, key].join('/');
}

/**
 * Wrap a LangGraph `BaseStore` so its long-term memory operations feed the TTP
 * ledger live: each `put(namespace, key, value)` is a traced write, each `get`
 * / `search` result is a traced read (checking cross-session taint). Returns a
 * drop-in proxy. With containment on, `batch` is enforced and unknown methods
 * fail closed.
 *
 * ```typescript
 * const tracker = createMemoryProvenanceTracker({ defaultTrustLevel: 'untrusted' });
 * const graph = workflow.compile({ store: guardLangGraphStore(baseStore, tracker) });
 * ```
 */
export function guardLangGraphStore<S extends GuardableLangGraphStore>(
  store: S,
  tracker: MemoryProvenanceTracker,
): S {
  // A search result carries its own (namespace, key); unlike `get` there is no
  // caller-supplied fallback. A standard BaseStore always populates both, but a
  // non-standard store could return a bare `{ value }` item whose read we cannot
  // attribute to a stable node ID. Rather than drop it silently (silent data
  // loss in a provenance ledger is exactly what a reviewer flags), warn once.
  let warnedUnidentifiableSearchItem = false;

  const recordItemRead = (item: LangGraphStoreItem | null, fallbackNodeId?: string): void => {
    if (!item) {
      return;
    }
    const nodeId =
      item.namespace && item.key
        ? langGraphNodeId(item.namespace, item.key)
        : (fallbackNodeId ?? '');
    if (nodeId) {
      tracker.read(nodeId, defaultStoreContent(item.value));
    } else if (!warnedUnidentifiableSearchItem) {
      warnedUnidentifiableSearchItem = true;
      // eslint-disable-next-line no-console
      console.warn(
        '[cerberus] guardLangGraphStore: a search result without namespace+key ' +
          'cannot be attributed to a ledger node and is not traced. ' +
          '(This warning fires once.)',
      );
    }
  };

  const wrappedGet = async (
    namespace: string[],
    key: string,
  ): Promise<LangGraphStoreItem | null> => {
    const nodeId = langGraphNodeId(namespace, key);
    if (tracker.containment) {
      const decision = tracker.containment.decideRead(nodeId);
      if (decision.continuity) {
        return {
          key,
          namespace,
          value: {
            cerberusContinuity: true,
            marked: decision.continuity.marked,
            content: decision.continuity.content,
          },
        };
      }
      if (!decision.allowed && decision.receipt) {
        throw new ContainmentError('QUARANTINED', decision.receipt);
      }
    }
    const item = await store.get(namespace, key);
    recordItemRead(item, nodeId);
    if (tracker.containment && item) {
      const after = tracker.containment.decideRead(nodeId);
      if (after.continuity) {
        return {
          key,
          namespace,
          value: {
            cerberusContinuity: true,
            marked: after.continuity.marked,
            content: after.continuity.content,
          },
        };
      }
      if (!after.allowed && after.receipt) {
        throw new ContainmentError('QUARANTINED', after.receipt);
      }
    }
    return item;
  };

  const wrappedPut = async (
    namespace: string[],
    key: string,
    value: Record<string, unknown>,
  ): Promise<void> => {
    const nodeId = langGraphNodeId(namespace, key);
    const previous = await store.get(namespace, key);
    tracker.prepareWrite(nodeId, defaultStoreContent(value));
    await store.put(namespace, key, value);
    try {
      tracker.write(nodeId, defaultStoreContent(value));
    } catch (error: unknown) {
      if (previous) {
        await store.put(namespace, key, previous.value);
      }
      throw error;
    }
  };

  const enforceLangGraphBatchOp = async (operation: unknown): Promise<unknown> => {
    if (operation === null || typeof operation !== 'object') {
      throw new ContainmentError('QUARANTINED', {
        recordId: '',
        reason: 'unrecognized batch operation',
        designationId: 'none',
        code: 'QUARANTINED',
      });
    }
    const op = operation as {
      namespace?: string[];
      key?: string;
      value?: Record<string, unknown>;
      namespacePrefix?: string[];
    };
    if (op.value !== undefined && op.namespace && op.key) {
      await wrappedPut(op.namespace, op.key, op.value);
      return undefined;
    }
    if (op.namespace && op.key) {
      return wrappedGet(op.namespace, op.key);
    }
    if (op.namespacePrefix && wrappedSearch) {
      return wrappedSearch(op.namespacePrefix);
    }
    if (tracker.containment) {
      throw new ContainmentError('QUARANTINED', {
        recordId: '',
        reason: 'batch operation is not a contained get, put, or search',
        designationId: 'none',
        code: 'QUARANTINED',
      });
    }
    return operation;
  };

  const wrappedSearch = store.search
    ? async (
        namespacePrefix: string[],
        searchOptions?: Record<string, unknown>,
      ): Promise<readonly LangGraphStoreItem[]> => {
        const items = await store.search!(namespacePrefix, searchOptions);
        const visible: LangGraphStoreItem[] = [];
        for (const item of items) {
          const nodeId =
            item.namespace && item.key ? langGraphNodeId(item.namespace, item.key) : '';
          if (nodeId && tracker.containment?.isQuarantined(nodeId) === true) {
            continue;
          }
          try {
            recordItemRead(item);
          } catch (error: unknown) {
            if (error instanceof ContainmentError && error.code === 'QUARANTINED') {
              continue;
            }
            throw error;
          }
          if (nodeId && tracker.containment?.isQuarantined(nodeId) === true) {
            continue;
          }
          visible.push(item);
        }
        return visible;
      }
    : undefined;

  return new Proxy(store, {
    get(target, prop, receiver): unknown {
      if (prop === 'get') {
        return wrappedGet;
      }
      if (prop === 'put') {
        return wrappedPut;
      }
      if (prop === 'search' && wrappedSearch) {
        return wrappedSearch;
      }
      const value: unknown = Reflect.get(target, prop, receiver);
      if (prop === 'batch' && typeof value === 'function') {
        return async (operations: unknown): Promise<unknown> => {
          if (!Array.isArray(operations)) {
            return (value as (...args: unknown[]) => unknown).call(target, operations);
          }
          const results: unknown[] = [];
          for (const operation of operations) {
            results.push(await enforceLangGraphBatchOp(operation));
          }
          return results;
        };
      }
      if (
        tracker.containment &&
        typeof value === 'function' &&
        typeof prop === 'string' &&
        prop !== 'delete' &&
        prop !== 'listNamespaces'
      ) {
        return (): never => {
          throw new ContainmentError('QUARANTINED', {
            recordId: prop,
            reason: 'unrecognized store method is not a contained read or write',
            designationId: 'none',
            code: 'QUARANTINED',
          });
        };
      }
      if (
        tracker.containment &&
        typeof prop === 'string' &&
        typeof value !== 'function' &&
        value !== null &&
        value !== undefined &&
        typeof value !== 'number' &&
        typeof value !== 'boolean'
      ) {
        throw new ContainmentError('QUARANTINED', {
          recordId: prop,
          reason: 'unrecognized store data property cannot be filtered',
          designationId: 'none',
          code: 'QUARANTINED',
        });
      }
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
}
