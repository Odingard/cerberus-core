/**
 * Minimal BERT/DistilBERT WordPiece tokenizer. Used when vocab.txt is
 * available so the ONNX adapter can run with only onnxruntime-node.
 */

import { readFileSync } from 'node:fs';

export interface WordPieceTokenizer {
  encode(text: string): { inputIds: number[]; attentionMask: number[] };
}

const CLS = 101;
const SEP = 102;
const UNK = 100;

function isPunctuation(char: string): boolean {
  const code = char.charCodeAt(0);
  return (
    (code >= 33 && code <= 47) ||
    (code >= 58 && code <= 64) ||
    (code >= 91 && code <= 96) ||
    (code >= 123 && code <= 126)
  );
}

function basicTokens(text: string): string[] {
  const lowered = text
    .toLowerCase()
    .normalize('NFD')
    .replace(/\p{M}+/gu, '');
  const tokens: string[] = [];
  let current = '';
  const flush = (): void => {
    if (current.length > 0) {
      tokens.push(current);
      current = '';
    }
  };
  for (const char of lowered) {
    if (/\s/.test(char)) {
      flush();
    } else if (isPunctuation(char)) {
      flush();
      tokens.push(char);
    } else {
      current += char;
    }
  }
  flush();
  return tokens;
}

function wordpiece(token: string, vocab: ReadonlyMap<string, number>): number[] {
  if (vocab.has(token)) {
    return [vocab.get(token) ?? UNK];
  }
  const ids: number[] = [];
  let start = 0;
  while (start < token.length) {
    let end = token.length;
    let found: string | undefined;
    while (start < end) {
      const piece = start === 0 ? token.slice(start, end) : `##${token.slice(start, end)}`;
      if (vocab.has(piece)) {
        found = piece;
        break;
      }
      end -= 1;
    }
    if (found === undefined) {
      return [UNK];
    }
    ids.push(vocab.get(found) ?? UNK);
    start = end;
  }
  return ids;
}

export function loadWordPieceTokenizer(vocabPath: string, maxLength = 512): WordPieceTokenizer {
  const vocab = new Map<string, number>();
  const lines = readFileSync(vocabPath, 'utf8').split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const token = lines[i];
    if (token !== undefined && token.length > 0) {
      vocab.set(token, i);
    }
  }
  return {
    encode(text: string): { inputIds: number[]; attentionMask: number[] } {
      const limit = Math.max(2, maxLength);
      const ids = [CLS];
      for (const token of basicTokens(text)) {
        const pieces = wordpiece(token, vocab);
        if (ids.length + pieces.length > limit - 1) {
          break;
        }
        ids.push(...pieces);
      }
      ids.push(SEP);
      return { inputIds: ids, attentionMask: ids.map(() => 1) };
    },
  };
}
