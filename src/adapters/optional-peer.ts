/**
 * Lazy optional-peer loader. Framework packages stay off the default install;
 * adapters duck-type the host objects and only import a peer when asked.
 */

export class OptionalPeerMissingError extends Error {
  readonly specifier: string;

  constructor(specifier: string, cause?: unknown) {
    super(
      `Optional peer "${specifier}" is not installed. Install it to use the matching framework helpers, or pass duck-typed tools/nodes.`,
    );
    this.name = 'OptionalPeerMissingError';
    this.specifier = specifier;
    if (cause !== undefined) {
      this.cause = cause;
    }
  }
}

/** Dynamically import an optional peer. Throws {@link OptionalPeerMissingError} when absent. */
export async function loadOptionalPeer(specifier: string): Promise<unknown> {
  try {
    return await import(specifier);
  } catch (cause) {
    throw new OptionalPeerMissingError(specifier, cause);
  }
}

/** Try each specifier in order; return the first that loads. */
export async function loadFirstOptionalPeer(specifiers: readonly string[]): Promise<{
  readonly specifier: string;
  readonly module: unknown;
}> {
  const errors: unknown[] = [];
  for (const specifier of specifiers) {
    try {
      const loaded: unknown = await import(specifier);
      return { specifier, module: loaded };
    } catch (cause) {
      errors.push(cause);
    }
  }
  throw new OptionalPeerMissingError(specifiers.join(' | '), errors[0]);
}

export const LANGGRAPH_PEER = '@langchain/langgraph';
export const CREWAI_PEERS = ['crewai', 'crewai-ts', '@crewai-ts/core'] as const;

export async function loadLangGraphPeer(): Promise<unknown> {
  return loadOptionalPeer(LANGGRAPH_PEER);
}

export async function loadCrewAIPeer(): Promise<{
  readonly specifier: string;
  readonly module: unknown;
}> {
  return loadFirstOptionalPeer(CREWAI_PEERS);
}
