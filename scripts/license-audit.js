import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const lockPath = path.join(root, 'package-lock.json');
const noticesPath = path.join(root, 'THIRD_PARTY_NOTICES.md');
const allowedLicenses = new Set([
  'MIT',
  'MIT-0',
  'ISC',
  'Apache-2.0',
  'BlueOak-1.0.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  '0BSD',
  '(MIT OR EUPL-1.1+)',
]);

const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
const entries = Object.entries(lock.packages)
  .filter(([key]) => key.startsWith('node_modules/'))
  .sort(([a], [b]) => a.localeCompare(b));

function readLicense(packagePath, expression) {
  const names = fs.readdirSync(packagePath);
  let selectedExpression = expression;
  let licenseFile;

  if (expression === '(MIT OR EUPL-1.1+)') {
    selectedExpression = 'MIT';
    licenseFile = names.find((name) => /^license[._-]?mit(?:\.|$)/i.test(name));
    if (!licenseFile) {
      throw new Error(`${packagePath}: MIT alternative has no corresponding license file`);
    }
  } else {
    licenseFile = names.find((name) => /^license$/i.test(name))
      ?? names.find((name) => /^(license|licence|copying)([._-]|$)/i.test(name));
  }

  if (licenseFile) {
    return { selectedExpression, text: fs.readFileSync(path.join(packagePath, licenseFile), 'utf8').trim() };
  }

  const readmePath = path.join(packagePath, 'README.md');
  if (fs.existsSync(readmePath)) {
    const readme = fs.readFileSync(readmePath, 'utf8');
    const section = readme.match(/^(?:#{1,6}\s*)?(?:license|licence)(?:\s*\([^\n]*\))?\s*\n([\s\S]*)$/im)?.[1]?.trim();
    if (section && section.length >= 40) return { selectedExpression, text: section };
    if (section && expression === 'Apache-2.0' && /^apache\s*2\.0$/i.test(section)) {
      for (const [otherKey] of entries) {
        const otherPath = path.join(root, otherKey);
        for (const name of fs.readdirSync(otherPath)) {
          if (!/^(license|licence)([._-]|$)/i.test(name)) continue;
          const candidate = fs.readFileSync(path.join(otherPath, name), 'utf8').trim();
          if (/^Apache License\s*\n\s*Version 2\.0/m.test(candidate)) {
            return { selectedExpression, text: candidate };
          }
        }
      }
    }
  }

  const metadataPath = path.join(packagePath, 'package.json');
  if (fs.existsSync(metadataPath)) {
    const metadata = JSON.parse(fs.readFileSync(metadataPath, 'utf8'));
    if (metadata.license === expression) {
      return { selectedExpression, text: `The package declares ${expression} in package.json and does not include a separate license text file.` };
    }
  }

  throw new Error(`${packagePath}: no license file, README license section, or matching package metadata`);
}

function makeNotices() {
  const sections = [
    '# Third-party notices',
    '',
    'Generated from `package-lock.json` and the installed package license texts. The inventory includes production and development dependencies. Postry itself remains `UNLICENSED`; these notices do not grant rights to Postry code.',
    '',
    'When a package declares a license expression with alternatives, this file records the alternative selected for Postry integration. Each third-party component remains governed by its own license.',
    '',
  ];

  for (const [key, metadata] of entries) {
    const packagePath = path.join(root, key);
    if (!metadata.license) throw new Error(`${key}: package-lock.json has no license expression`);
    if (!allowedLicenses.has(metadata.license)) {
      throw new Error(`${key}: unreviewed license expression ${metadata.license}`);
    }
    const { selectedExpression, text } = readLicense(packagePath, metadata.license);
    if (!text || text.length < 40) throw new Error(`${key}: license text is empty or incomplete`);
    sections.push(
      `## ${key.slice('node_modules/'.length)}@${metadata.version}`,
      '',
      `Declared license: \`${metadata.license}\`${selectedExpression !== metadata.license ? `; selected alternative: \`${selectedExpression}\`` : ''}.`,
      '',
      '```text',
      text,
      '```',
      '',
    );
  }
  // License files may use CRLF, which git rewrites on commit; emit LF so a fresh clone matches.
  return `${sections.join('\n')}\n`.replace(/\r\n?/g, '\n');
}

const output = makeNotices();
if (process.argv.includes('--write')) {
  fs.writeFileSync(noticesPath, output);
  console.log(`Generated THIRD_PARTY_NOTICES.md for ${entries.length} locked packages.`);
} else if (process.argv.includes('--check')) {
  if (!fs.existsSync(noticesPath) || fs.readFileSync(noticesPath, 'utf8') !== output) {
    console.error('THIRD_PARTY_NOTICES.md is missing or out of date; run npm run licenses:generate.');
    process.exitCode = 1;
  } else {
    console.log(`License audit passed for ${entries.length} locked packages; notices match package-lock.json.`);
  }
} else {
  console.log(`License audit passed for ${entries.length} locked packages.`);
}
