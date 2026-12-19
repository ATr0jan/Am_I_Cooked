# am-i-cooked-rules

This directory contains the local community pack. A scan identifies this source as `community-local`. Independent approval and signing are release steps.

Rules in this directory are candidates for signed release after schema validation, semantic validation, fixture tests, safety review and independent approval. Keep local experiments and organization-specific rules in the user rules directory.

## Directory layout

- `rules/`: immutable rule revisions
- `fixtures/`: labeled evidence and expected results

Each rule carries its limitations. Signed release manifests, revocations and contributor governance files are planned.

Every released rule MUST identify its exact STDS version, revision, evidence requirements, limitations, remediation and validation fixtures.
