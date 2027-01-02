import { copyFileSync, mkdirSync } from 'node:fs';

mkdirSync('dist/execution', { recursive: true });
copyFileSync('src/execution/sandbox_launch.py', 'dist/execution/sandbox_launch.py');
