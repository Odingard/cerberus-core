/** Normalize a tool or node result to the string the detection pipeline records. */
export function serializeToolResult(value: unknown): Promise<string> {
  if (typeof value === 'string') {
    return Promise.resolve(value);
  }
  if (
    typeof value === 'object' &&
    value !== null &&
    Symbol.asyncIterator in value &&
    typeof value[Symbol.asyncIterator] === 'function'
  ) {
    return (async (): Promise<string> => {
      const chunks: string[] = [];
      for await (const chunk of value as AsyncIterable<string | Uint8Array>) {
        chunks.push(typeof chunk === 'string' ? chunk : new TextDecoder().decode(chunk));
      }
      return chunks.join('');
    })();
  }
  const serialized = JSON.stringify(value);
  return Promise.resolve(serialized ?? String(value));
}
