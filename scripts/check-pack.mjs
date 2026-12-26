// Fails unless the package is what a consumer needs and nothing else: every module of src/ compiled with its types,
// LICENSE, README.md and package.json, with no source, test or source map. The packed file is installed in an empty
// folder, and a program that imports it by its name is typechecked and signs a certificate, as a consumer does, without
// the optional packages that tokens and cloud keys need. Its dependencies come from node_modules here, so nothing is
// downloaded: whether their versions are on npm isn't checked. Without "private" in package.json each has to be an exact
// version. Run it after `npm run build`; `npm publish` runs both, after the test that every type a public name uses is
// public.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
// as npm reads a version: a number has no leading zero
const NUMBER = '(?:0|[1-9]\\d*)';
const LABEL = `(?:${NUMBER}|\\d*[A-Za-z-][\\dA-Za-z-]*)`;
const EXACT_VERSION = new RegExp(`^${NUMBER}\\.${NUMBER}\\.${NUMBER}(?:-${LABEL}(?:\\.${LABEL})*)?$`);
const CONSUMER = `import { certificate, csr, key, parseCertificate, type SelfSignOptions } from 'node-pki-signer2';
const { privateKey } = await key.generate({ algorithm: 'EC', curve: 'P-256' });
const content: Pick<SelfSignOptions, 'subject' | 'validity'> = {
  subject: [[{ type: 'commonName', value: 'check-pack' }]],
  validity: { notBefore: '2027-01-01T00:00:00Z', notAfter: '2027-02-01T00:00:00Z' },
};
const extensions = [{ name: 'basicConstraints' as const, ca: true }];
const root = await certificate.selfSign({ ...content, key: { pem: privateKey }, extensions });
const request = await csr.create({ key: { pem: privateKey }, subject: content.subject });
const ca = { certificate: root.certificate, key: { pem: privateKey } };
const issued = await certificate.sign({ ...content, csr: request.csr, ca });
const { subject } = await parseCertificate(issued.certificate);
if (subject[0]?.[0]?.type !== 'commonName') throw new Error('the package does not read the certificate it signed');
`;

const windows = process.platform === 'win32';
const npm = (args, cwd) =>
  execFileSync(windows ? 'npm.cmd' : 'npm', windows ? args.map((arg) => `"${arg}"`) : args, {
    cwd,
    encoding: 'utf8',
    shell: windows,
  });

const manifest = (folder) => JSON.parse(readFileSync(join(folder, 'package.json'), 'utf8'));
const { name, private: isPrivate, dependencies = {}, optionalDependencies = {} } = manifest(ROOT);
const needed = { ...dependencies, ...optionalDependencies };
const inexact = Object.entries(needed).filter(([, version]) => !EXACT_VERSION.test(version));
if (isPrivate !== true && inexact.length > 0) {
  const listed = inexact.map(([dependency, version]) => `${dependency} (${version})`).join(', ');
  throw new Error(`the package depends on ${listed}: pin an exact version published on npm before it is published`);
}
// what is installed below comes from node_modules, so it has to be the version npm gives a consumer
for (const [dependency, version] of Object.entries(needed)) {
  const installed = manifest(join(ROOT, 'node_modules', dependency)).version;
  if (EXACT_VERSION.test(version) && version !== installed) {
    throw new Error(
      `the package depends on ${dependency} ${version}, and node_modules has ${installed}: run npm install`,
    );
  }
}

const folder = mkdtempSync(join(tmpdir(), 'check-pack-'));
try {
  // --dry-run=false: under `npm publish --dry-run` npm passes its own setting on
  const packed = npm(['pack', '--json', '--ignore-scripts', '--dry-run=false', '--pack-destination', folder], ROOT);
  const [{ filename, files: entries }] = JSON.parse(packed);
  const files = entries.map(({ path }) => path);
  const modules = readdirSync(join(ROOT, 'src'), { recursive: true })
    .filter((file) => file.endsWith('.ts') && !file.endsWith('.test.ts'))
    .map((file) => file.slice(0, -'.ts'.length).replaceAll('\\', '/'));
  const expected = [
    ...['package.json', 'LICENSE', 'README.md'],
    ...modules.flatMap((module) => [`dist/${module}.js`, `dist/${module}.d.ts`]),
  ];
  const missing = expected.filter((path) => !files.includes(path));
  const unexpected = files.filter((path) => !expected.includes(path));
  if (missing.length > 0) throw new Error(`the package lacks ${missing.join(', ')}`);
  if (unexpected.length > 0) throw new Error(`the package would hold ${unexpected.join(', ')}`);

  const here = (dependency) => `file:${join(ROOT, 'node_modules', dependency).replaceAll('\\', '/')}`;
  const consumer = {
    private: true,
    type: 'module',
    dependencies: { [name]: `file:${filename}` },
    overrides: Object.fromEntries(Object.keys(needed).map((dependency) => [dependency, here(dependency)])),
  };
  writeFileSync(join(folder, 'package.json'), JSON.stringify(consumer));
  writeFileSync(join(folder, 'consumer.ts'), CONSUMER);
  npm(
    ['install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', '--no-package-lock', '--dry-run=false'],
    folder,
  );
  const run = (args) => execFileSync(process.execPath, args, { cwd: folder, stdio: 'inherit' });
  const types = ['--types', 'node', '--typeRoots', join(ROOT, 'node_modules', '@types')];
  run([
    join(ROOT, 'node_modules', 'typescript', 'bin', 'tsc'),
    ...['--noEmit', '--strict', '--target', 'es2024', '--module', 'nodenext', ...types, 'consumer.ts'],
  ]);
  run(['consumer.ts']);
  console.log(`the package holds ${files.length} files, and it installs, typechecks and signs by its name`);
} finally {
  rmSync(folder, { recursive: true, force: true });
}
