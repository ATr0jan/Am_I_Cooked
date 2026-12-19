# Rule Workbench

## Decision

The engine will provide a guided command-line rule workbench for:

- security beginners;
- developers who understand code but not security testing;
- security professionals who want faster authoring.

Beginner is the current guided mode. Developer and Expert are planned.

## Available commands

Run these examples from the repository root with the engine installed.

~~~bash
aic rule new --template ssh --output example-ssh.yaml
aic rule explain assertions.required_checks
aic rule validate example-ssh.yaml
aic rule test example-ssh.yaml --fixtures am-i-cooked-rules/fixtures/ssh
aic rule report example-ssh.yaml
aic rule check-pack
~~~

The wizard writes a rule that references existing fixtures. Automatic fixture generation and `rule fix` are planned.

## Design targets for Beginner mode

The tool MUST:

1. Ask one decision at a time.
2. Explain each field in one short paragraph before requesting input.
3. Show allowed choices and reject values outside those choices.
4. Explain why a required field exists.
5. Prevent combinations that violate STDS semantics.
6. Generate a complete rule rather than a partial example.
7. Generate fixture templates for positive, negative and inconclusive cases.
8. Run structural and semantic validation before declaring success.
9. Show unresolved decisions explicitly.
10. Never silently invent evidence, severity, confidence or exploitability.

## Audience modes

### Beginner

Uses plain-language prompts, safe defaults, examples and guided explanations. It hides implementation details until they are needed.

### Developer

Shows fact paths, collectors, operators, fixture structure and generated files while retaining validation guidance.

### Expert

Allows direct field editing, schema paths, semantic diagnostics and batch workflows. It MUST retain the same validation and safety rules.

## Planned diagnostic format

Every diagnostic MUST include:

- severity: `error`, `warning` or `info`;
- exact file and field path;
- the violated rule;
- why the rule exists;
- the smallest valid correction;
- an example when the correction is not self-evident.

Example:

```text
ERROR: assertions.required_checks[0]
The check ID `root_login` does not exist in assertions.checks.
Every required check must name a defined check so the engine can evaluate it.
Fix: add a check with id `root_login`, or change this value to an existing check ID.
```

## Interaction rule

The workbench MUST pause at irreversible or security-sensitive decisions and ask for explicit confirmation. It MUST NOT enable unsafe execution or create a verified-exploitable classification through a shortcut.

## Planned delivery scope

1. `rule new`: guided metadata, applicability, collector, assertion and remediation prompts.
2. `rule validate`: schema and semantic diagnostics.
3. `rule test`: fixture generation and execution.
4. `rule explain`: field and diagnostic explanations.
5. `rule fix`: safe, reviewable repair suggestions.
6. Developer and expert modes.
