// Phala stable channel only. Update manually against the published measurements
// AND sha256(app_compose.json), never from the inference endpoint alone.
// https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-stable-2026-12-24
// app.repo_commit: 6f5a0d9360b605ad134c4a002e575f80e4d23a67
export const PHALA_DEFAULT_COMPOSE_HASHES: readonly string[] = Object.freeze([
  "9eb88e1681f6e177beb1fb61835f5d1bc4511970f5450798902df42082e057c6",
]);
