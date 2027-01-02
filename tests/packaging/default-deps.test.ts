import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');

describe('default install stays dependency-free beyond zod', () => {
  it('adds no runtime dependencies and marks ONNX peers optional', () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as {
      dependencies?: Record<string, string>;
      peerDependencies?: Record<string, string>;
      peerDependenciesMeta?: Record<string, { optional?: boolean }>;
    };
    expect(Object.keys(pkg.dependencies ?? {})).toEqual(['zod']);
    expect(pkg.peerDependencies?.['onnxruntime-node']).toBeDefined();
    expect(pkg.peerDependencies?.['@huggingface/tokenizers']).toBeDefined();
    expect(pkg.peerDependenciesMeta?.['onnxruntime-node']?.optional).toBe(true);
    expect(pkg.peerDependenciesMeta?.['@huggingface/tokenizers']?.optional).toBe(true);
  });
});
