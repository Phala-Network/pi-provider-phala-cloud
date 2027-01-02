// Local-only consistency gate. Never creates a commit, tag, or release.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
const read = file => readFileSync(file, 'utf8');
const [mode, tag] = process.argv.slice(2);
assert.ok(['sync', 'check'].includes(mode), 'Expected sync or check followed by vX.Y.Z');
assert.match(tag ?? '', /^v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/, 'Only stable tags may target latest');
const version = tag.slice(1);
const pkg = JSON.parse(read('package.json'));
const lock = JSON.parse(read('package-lock.json'));
const manifest = JSON.parse(read('plugin.json'));
const changelog = read('CHANGELOG.md');
for (const entry of [pkg, lock, lock.packages['']]) {
  assert.equal(entry.name, 'pi-provider-phala-cloud');
  assert.equal(entry.version, version, 'Package/lock version does not match stable tag');
}
assert.equal(manifest.name, 'phala.aci');
const heading = `## [${version}]`;
if (mode === 'sync') {
  assert.ok(!changelog.split('\n').includes(heading), 'Release notes already exist');
  assert.match(changelog, /^## Unreleased\n\n(?!## |\s|$)/m, 'Add release notes under Unreleased first');
  const updated = read('plugin.json').replace(/"version": "[^"]+"/, `"version": "${version}"`);
  assert.equal(JSON.parse(updated).version, version);
  writeFileSync('plugin.json', updated);
  writeFileSync('CHANGELOG.md', changelog.replace(/^## Unreleased$/m, `## Unreleased\n\n${heading}`));
} else {
  assert.equal(manifest.version, version, 'Roam manifest is out of sync');
  assert.equal(changelog.split('\n').find(line => line.startsWith('## [')), heading, 'Release notes missing or stale');
}
console.log(`${mode}: ${tag} (CLI + Roam)`);
