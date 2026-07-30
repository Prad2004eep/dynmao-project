# Resolve Release Lock

This repository contains a single Dynamo Harbor task under `task/`.

The task asks an agent to repair a stale synthetic workspace lockfile for the `2026.07` release. The agent must resolve a single-version dependency graph from the visible package catalog while honoring semver ranges, transitive dependencies, peer dependencies, Node engine constraints, prerelease exclusion, and security advisories.

The environment image is based on the approved pinned Python 3.13 slim image and bakes in `pytest` plus `pytest-json-ctrf` for verification. The visible task inputs are copied to `/app` from `task/environment/data/`.

Verification checks the three requested artifacts, `/app/aurora.lock.json`, `/app/release-plan.json`, and `/app/constraint-audit.json`. The pytest suite recomputes the valid dependency resolution from the package metadata, validates the lockfile schema and exact dependency entries, checks that selected versions are globally maximal under the constraints, and confirms the release plan's changes, blocked candidates, resolved advisories, and constraint audit.
