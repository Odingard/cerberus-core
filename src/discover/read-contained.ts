/**
 * Read a file only when it is a regular file inside the scan root.
 *
 * POSIX opens with O_NOFOLLOW so a symlink swapped in after the walk cannot
 * be followed. Windows has no O_NOFOLLOW; it compares lstat and fstat
 * identity (dev, ino). A swap between those two checks remains a residual
 * Windows race.
 */

import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  realpathSync,
} from 'node:fs';
import { sep } from 'node:path';

function insideRoot(root: string, candidate: string): boolean {
  try {
    const realRoot = realpathSync(root);
    const realCandidate = realpathSync(candidate);
    return realCandidate === realRoot || realCandidate.startsWith(realRoot + sep);
  } catch {
    return false;
  }
}

function readFd(fd: number, size: number): string {
  const buf = Buffer.alloc(size);
  let offset = 0;
  while (offset < size) {
    const n = readSync(fd, buf, offset, size - offset, offset);
    if (n === 0) {
      break;
    }
    offset += n;
  }
  return buf.subarray(0, offset).toString('utf8');
}

/** Read `path` if it is a regular in-root file. Throws on escape or swap. */
export function readContainedFile(root: string, path: string): string {
  const noFollow = process.platform === 'win32' ? 0 : (constants.O_NOFOLLOW ?? 0);
  const before = process.platform === 'win32' ? lstatSync(path) : undefined;
  if (before?.isSymbolicLink() === true) {
    throw new Error(`symlink ${path}: refused`);
  }
  const fd = openSync(path, constants.O_RDONLY | noFollow);
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new Error(`read ${path}: not a regular file`);
    }
    if (
      before !== undefined &&
      (before.dev !== st.dev || before.ino !== st.ino || !before.isFile())
    ) {
      throw new Error(`read ${path}: file identity changed during open`);
    }
    if (!insideRoot(root, path)) {
      throw new Error(`read ${path}: resolved path is outside the scan root`);
    }
    return readFd(fd, st.size);
  } finally {
    closeSync(fd);
  }
}
