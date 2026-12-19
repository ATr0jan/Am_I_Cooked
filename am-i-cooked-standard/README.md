# am-i-cooked-standard

Normative Security Test Definition Standard (STDS).

This directory defines the contract that rule authors and conforming engines MUST implement.

## Current reference

- [Terminology](spec/terminology.md) and [minimum rule contract](spec/minimum-rule-schema.md)
- [STDS v0.1 JSON Schema](schema/stds-rule.schema.json)
- [Rule authoring and operator reference](docs/rule-authoring.md)
- [Community rule fixtures](../am-i-cooked-rules/fixtures) and [engine conformance tests](../am-i-cooked-engine/tests/test_conformance.py)

A standalone STDS conformance fixture suite is planned.

Rule-authoring documentation MUST specify required fields, allowed values, evaluation behavior, failure behavior and examples for every supported feature. Words such as “should”, “as appropriate” and “where possible” are prohibited in normative instructions unless the permitted alternatives are enumerated.
