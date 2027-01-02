#!/usr/bin/env node
/**
 * npm bin entry. Always runs the CLI. The importable implementation lives
 * in cli.ts so tests can call runCli() without executing the process.
 */

import { runCli } from './cli.js';

const result = runCli(process.argv.slice(2));
if (result.stdout.length > 0) {
  process.stdout.write(result.stdout);
}
if (result.stderr.length > 0) {
  process.stderr.write(result.stderr);
}
process.exitCode = result.exitCode;
