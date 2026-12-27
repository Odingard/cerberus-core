import { beforeEach } from 'vitest';
import { resetDefaultLimitStore } from '../src/policy/limits.js';

beforeEach(() => {
  resetDefaultLimitStore();
});
