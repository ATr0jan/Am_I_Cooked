# Am I Cooked?

This repository contains the AIC engine, Security Test Definition Standard (STDS), and community rules. Clone it once to develop and test all three together.

- `am-i-cooked-standard`: normative STDS specification, schema, terminology and authoring guide.
- `am-i-cooked-rules`: community rule definitions and their validation fixtures.
- `am-i-cooked-engine`: reference CLI, collectors, evaluator and JSON reporting.
- `am-i-cooked-user-rules/rules/`: local user-authored and user-installed rules, ignored by Git. Create this directory when adding your first local rule.

The initial implementation targets Linux with Debian-based fixtures. Interfaces and rule contracts must remain distribution-neutral unless a rule explicitly declares a distribution-specific applicability constraint.

## Trust boundary

The default scan loads the local community collection and labels it `community-local`. User rules require explicit source selection and carry the label `user-unreviewed`. Independent approval and signed bundles are release milestones. User rules are not treated as reviewed, signed or safe merely because they use the STDS format.

For installation and local testing, see the [engine README](am-i-cooked-engine/README.md). Run `aic rule check-pack` to validate the community pack without a live target.

## Implementation sequence

1. Define STDS v0.1 and its conformance fixtures.
2. Publish exact rule-authoring requirements and examples.
3. Build the SDK and fixture runner.
4. Build the Linux reference engine and Debian-backed collectors.
5. Add signed approved-rule distribution and separate user-rule installation.
