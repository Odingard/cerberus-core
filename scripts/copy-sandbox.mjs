import { copyFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const destDir = join(root, 'dist', 'execution');
mkdirSync(destDir, { recursive: true });
copyFileSync(join(root, 'src', 'execution', 'sandbox_launch.py'), join(destDir, 'sandbox_launch.py'));
