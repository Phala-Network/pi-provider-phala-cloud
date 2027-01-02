// Smoke-test the actual npm tarball, outside the checkout and its devDependencies.
// No credentials or live provider are needed. This does not replace host integration tests.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { build } from 'esbuild';

const dir = mkdtempSync(join(tmpdir(), 'phala-package-'));
try {
  const [pack] = JSON.parse(execFileSync('npm', ['pack', '--ignore-scripts', '--json', '--pack-destination', dir], { encoding: 'utf8' }));
  execFileSync('tar', ['-xzf', join(dir, pack.filename), '-C', dir]);
  const cwd = join(dir, 'package');
  const read = file => JSON.parse(readFileSync(join(cwd, file), 'utf8'));
  const pkg = read('package.json');
  const plugin = read('plugin.json');
  assert.equal(plugin.name, 'phala.aci');
  assert.equal(plugin.version, pkg.version);
  assert.deepEqual(pkg.pi.extensions, ['./index.ts']);
  assert.equal(pkg.exports['./contract'], './contract.ts');
  assert.ok(pkg.peerDependencies['@earendil-works/pi-roam']);
  execFileSync('npm', ['install', '--omit=dev', '--legacy-peer-deps', '--ignore-scripts', '--no-audit', '--no-fund'], { cwd, stdio: 'inherit' });
  for (const peer of Object.keys(pkg.peerDependencies)) {
    assert.ok(!existsSync(join(cwd, 'node_modules', peer)), `unexpected host dependency: ${peer}`);
  }
  // Resolve each entry using only that host's external modules. Bundling is
  // in memory and omits the host packages. Roam then evaluates the Node facets separately.
  const checks = [
    ['index.ts', 'node', ['@earendil-works/pi-ai', '@earendil-works/pi-tui', '@earendil-works/pi-coding-agent', '@earendil-works/pi-agent-core', 'typebox']],
    ...['plugin.ts', 'contract.ts', 'server.ts', 'worker.ts'].map(file => [file, 'node', ['@earendil-works/pi-roam/v1']]),
  ];
  if (existsSync('web.tsx')) checks.push(['web.tsx', 'browser', ['@earendil-works/pi-roam/v1', 'react', 'react-dom', '@earendil-works/elanor-react']]);
  for (const [entry, platform, external] of checks) {
    await build({ absWorkingDir: cwd, entryPoints: [`./${entry}`], platform, external, bundle: true,
      format: 'esm', write: false, jsx: 'automatic', logLevel: 'error' });
    console.log(`packed entry resolved: ${entry}`);
  }
  const { pluginFacet, testServer } = await import('@earendil-works/pi-roam/v1/testing');
  const { BACKGROUND_CONTEXT } = await import('@earendil-works/pi-roam/v1');
  for (const kind of ['server', 'worker']) {
    await pluginFacet(cwd, kind, BACKGROUND_CONTEXT);
    console.log(`Roam host built and loaded packed ${kind} facet`);
  }
  // Start an isolated server: besides import resolution this checks actual
  // registration and restart. No provider is created and no live login is used.
  let server = await testServer({ plugins: [cwd] }, BACKGROUND_CONTEXT);
  try {
    assert.deepEqual(server.errors, []);
    server = await server.restart(BACKGROUND_CONTEXT);
    assert.deepEqual(server.errors, []);
    console.log('Isolated Roam server started and restarted with the packaged plugin');
  } finally {
    await server.close(BACKGROUND_CONTEXT);
  }
  console.log(`package ${pack.filename}: ${pack.files.length} files, ${pack.integrity}`);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
