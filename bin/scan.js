#!/usr/bin/env node
// Usage: npm run scan -- example.com
import { scan } from '../lib/scan.js';

const icon = { pass: '✔', warn: '!', fail: '✘', info: 'i' };
const input = process.argv[2];
if (!input) { console.error('Usage: npm run scan -- example.com'); process.exit(1); }

try {
  const r = await scan(input);
  console.log(`\n${r.target}  →  ${r.finalUrl}\nGrade ${r.grade}  (${r.score}/100)${r.capped ? '  [capped: certificate problem]' : ''}\n`);
  for (const f of r.findings) console.log(`  ${icon[f.status]} ${f.title.padEnd(38)} ${f.detail}`);
  console.log();
} catch (e) {
  console.error(`✘ ${e.message}`);
  process.exit(2);
}
