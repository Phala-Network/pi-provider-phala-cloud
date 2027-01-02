# Changelog

## Unreleased

- Use the same stable gateway compose pin for CLI and Roam E2EE (gateway-stable-2026-12-24).
- Add a Pi Roam model provider alongside the Pi CLI extension. The hosts share the Phala device flow, model mapping and attested inference transport, but use separate credentials.
- Exercise both host entry points from the unpacked npm tarball before release.

## [0.9.6]

- CLI only: distinguish timeouts, pre-send aborts and transient channel failures. This release predates the Pi Roam plugin.
