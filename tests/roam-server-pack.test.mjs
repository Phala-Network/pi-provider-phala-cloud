import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { after, before, it } from "node:test";
import { BACKGROUND_CONTEXT } from "@earendil-works/pi-roam/v1";
import { pluginFacet } from "@earendil-works/pi-roam/v1/testing";

let base;
let unpacked;

before(() => {
  // A temporary folder inside this checkout lets esbuild find devDependencies
  // without npm install; packing avoids the checkout's own nested node_modules.
  base = mkdtempSync(join(process.cwd(), ".roam-pack-test-"));
  const [pack] = JSON.parse(execFileSync("npm", [
    "pack",
    "--ignore-scripts",
    "--json",
    "--pack-destination",
    base,
  ], { encoding: "utf8" }));
  mkdirSync(join(base, "phala.aci"), { recursive: true });
  execFileSync("tar", [
    "-xzf",
    join(base, pack.filename),
    "-C",
    join(base, "phala.aci"),
    "--strip-components=1",
  ]);
  unpacked = join(base, "phala.aci");
});

after(() => {
  if (base) rmSync(base, { recursive: true, force: true });
});

it("builds packed server and worker facets through Pi Roam's real plugin loader", async () => {
  const server = await pluginFacet(unpacked, "server", BACKGROUND_CONTEXT);
  assert.equal(server.name, "phala.aci");
  const worker = await pluginFacet(unpacked, "worker", BACKGROUND_CONTEXT);
  assert.equal(worker.name, "phala.aci");
});

it("builds the packed web facet with browser host packages and copied API contracts", async () => {
  const fromRoot = (relative) => import(pathToFileURL(join(process.cwd(), relative)).href);
  const [{ buildFacet }, { discoverOneRepository }, { KINDS }, { PLUGIN_API }] = await Promise.all([
    fromRoot("node_modules/@earendil-works/chord/dist/node/plugins/build.js"),
    fromRoot("node_modules/@earendil-works/pi-roam/dist/src/repository-discovery.js"),
    fromRoot("node_modules/@earendil-works/pi-roam/dist/src/app.js"),
    fromRoot("node_modules/@earendil-works/pi-roam/dist/src/install.js"),
  ]);
  const discovery = await discoverOneRepository(unpacked, ["web"], BACKGROUND_CONTEXT, "phala.aci");
  assert.deepEqual(discovery.problems, []);
  const plugin = discovery.plugins[0];
  assert.ok(plugin);
  const result = await buildFacet(plugin, "web", {
    platform: "browser",
    hostPackages: KINDS.web.hostPackages,
    api: PLUGIN_API,
    plugins: discovery.plugins,
  }, BACKGROUND_CONTEXT);
  assert.equal(result.kind, "script", result.kind === "failed" ? result.errors.join("\n") : undefined);
});
