# STDS v0.1 normative terminology

## 1. Conformance language

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT and MAY are normative.

- MUST / REQUIRED: the requirement is mandatory for conformance.
- MUST NOT / SHALL NOT: the prohibited behavior is forbidden for conformance.
- SHOULD: the behavior is recommended. An implementation that does not follow it MUST document the reason.
- SHOULD NOT: the behavior is discouraged. An implementation that follows it MUST document the reason.
- MAY: the behavior is optional.

Text outside these terms is descriptive and does not create a requirement.

## 2. Defined terms

### Rule

A versioned, declarative STDS document that defines one testable security condition.

### Rule ID

The permanent, namespaced identifier of a rule. A Rule ID MUST NOT be reused for a different security condition.

### Rule revision

An immutable integer version of a Rule ID. A correction or behavior change MUST create a new revision. An existing revision MUST NOT be modified in place.

### Engine

A program that validates, evaluates or executes STDS rules.

### Collector

An engine component that obtains typed facts from an authorized target. A collector is identified by a stable ID and version. A rule MUST name the collectors it requires.

### Fact

A typed value obtained by a collector. A fact includes its name, value, source, collection time and freshness metadata.

### Evidence

One or more facts and their provenance used to support an evaluation result. Evidence MUST be sufficient to reproduce the result within the rule's declared limitations.

### Applicability

The conditions that determine whether a rule can apply to a target. Applicability is evaluated before assertions.

### Prerequisite

A condition required before a rule can execute or produce a conclusive result, such as access, privilege or service availability.

### Assertion

A typed predicate over collected facts. An assertion evaluates to true, false or unknown.

### Unknown

The result when the available evidence cannot establish true or false. Unknown MUST NOT be converted to false or pass.

### Result state

The outcome of evaluating a rule: PASS, FAIL, INCONCLUSIVE, NOT_APPLICABLE, ERROR or SKIPPED.

### Finding

A recorded interpretation of a rule result for an asset. A finding has a lifecycle independent of the result state.

### Safety policy

The authorization and execution restrictions applied by the engine. A rule MUST NOT expand the policy granted by the engine.

### Verified exploitable finding

A FAIL result with target-specific behavioral evidence meeting the rule's declared validation requirements. Version detection, configuration detection, threat intelligence or public proof of concept alone MUST NOT produce this classification.

### Conforming engine

An engine that passes the applicable STDS conformance fixtures and implements all REQUIRED semantics for the declared STDS version.

## 3. Required distinctions

Implementations MUST keep these concepts separate:

1. Applicability and result state.
2. Severity and confidence.
3. External threat status and target validation.
4. Rule revision and finding lifecycle.
5. Unknown evidence and false evidence.
6. Approved community rules and user rules.
