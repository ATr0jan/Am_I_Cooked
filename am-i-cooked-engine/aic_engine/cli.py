"""Command-line interface for the reference engine."""

import argparse
import json
import sys
import yaml
from pathlib import Path

from .explanations import explain
from .scan import compare_reports, rule_source
from .fixture_runner import run_fixtures
from .pack_check import check_pack
from .reporting import build_rule_report
from .rule_validator import load_rule, validate_file
from .wizard import write_ssh_rule
from .scan import PROFILES, discover_rules, filter_rules, parse_selection, render_scan, run_scan, save_scan_json, scan_json
from .terminal_ui import animate_header, print_header


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aic", description="Am I Cooked? reference tools")
    commands = parser.add_subparsers(dest="command", required=True)
    rule = commands.add_parser("rule", help="work with STDS rules")
    rule_commands = rule.add_subparsers(dest="rule_command", required=True)
    pack = rule_commands.add_parser("check-pack", help="validate community rules and run their fixtures")
    pack.add_argument("--json", action="store_true", help="emit JSON output")
    validate = rule_commands.add_parser("validate", help="validate an STDS rule")
    validate.add_argument("rule", type=Path)
    validate.add_argument("--json", action="store_true", help="emit JSON output")
    test = rule_commands.add_parser("test", help="run rule fixtures")
    test.add_argument("rule", type=Path)
    test.add_argument("--fixtures", type=Path, required=True)
    test.add_argument("--json", action="store_true", help="emit JSON output")
    new = rule_commands.add_parser("new", help="create a rule in Beginner mode")
    new.add_argument("--output", type=Path, required=True)
    new.add_argument("--template", choices=["ssh", "cryptography"], default="ssh")
    new.add_argument("--json", action="store_true", help="emit JSON output")
    report = rule_commands.add_parser("report", help="report rule metadata")
    report.add_argument("rule", type=Path)
    report.add_argument("--json", action="store_true", help="emit full JSON output")
    explain_command = rule_commands.add_parser("explain", help="explain a rule field")
    explain_command.add_argument("field")
    explain_command.add_argument("--json", action="store_true", help="emit JSON output")
    assess = commands.add_parser("assess", help="run a local authorized assessment")
    assess.add_argument("rule", type=Path)
    assess.add_argument("--json", action="store_true", help="emit JSON output")
    scan = commands.add_parser("scan", help="select and run an authorized scan")
    scan.add_argument("--profile", choices=list(PROFILES), help="scan profile")
    scan.add_argument("--source", choices=["community", "user", "all"],
                      help="rule directory to scan (default: community)")
    scan.add_argument("--rule", action="append", dest="rules", help="rule ID or filename; repeatable")
    scan.add_argument("--all-rules", action="store_true", help="run every discovered rule")
    scan.add_argument("--output-dir", type=Path, default=Path("output"), help="directory for JSON reports")
    scan.add_argument("--json", action="store_true", help="emit JSON output")
    compare = commands.add_parser("compare", help="compare two saved scans of the same asset")
    compare.add_argument("previous", type=Path)
    compare.add_argument("current", type=Path)
    compare.add_argument("--json", action="store_true")
    return parser


def _emit_error(args: argparse.Namespace, error: str) -> None:
    if args.json:
        print(json.dumps({"status": "error", "error": error}))
    else:
        print(f"ERROR: {error}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return execute(args)
    except (ValueError, KeyError, TypeError, OSError, EOFError, yaml.YAMLError) as error:
        _emit_error(args, str(error))
        return 1


def execute(args):
    if args.command == "compare":
        changes = compare_reports(json.loads(args.previous.read_text(encoding="utf-8")),
                                  json.loads(args.current.read_text(encoding="utf-8")))
        if args.json:
            print(json.dumps({"changes": changes}, indent=2))
        else:
            print(f"{len(changes)} changed rule(s)")
            for change in changes:
                labels = []
                for side in ("before", "after"):
                    row = change[side]
                    labels.append(f"{row['state']} ({row['priority'] or 'unranked'}, rev {row['revision']})"
                                  if row else "outside scan")
                print(f"  {change['rule_id']}  {' -> '.join(labels)}")
        return 0
    if args.command == "assess":
        try:
            result, = run_scan([args.rule])
        except Exception as error:
            _emit_error(args, str(error))
            return 1
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print(f"State: {result['state']}")
            print(f"Trust: {result['rule']['trust']}")
            print(f"Rule: {result['rule']['id']} revision {result['rule']['revision']}")
            if result.get("confidence"):
                print(f"Confidence: {result['confidence']}")
            if result.get("priority"):
                print(f"Priority: {result['priority']}")
            if result.get("reason"):
                print(f"Reason: {result['reason']}")
        return 0 if result["state"] in {"PASS", "FAIL", "INCONCLUSIVE", "NOT_APPLICABLE", "SKIPPED"} else 1
    if args.command == "scan":
        source = args.source
        if source is None and sys.stdin.isatty() and not any((args.json, args.rules, args.all_rules, args.profile)):
            source = input("Rule source (community, user, all) [community]: ").strip().lower()
        paths = discover_rules(source or "community")
        if not paths:
            _emit_error(args, "no rules were discovered")
            return 1
        if not args.json:
            animate_header()
        profile = args.profile
        if not profile:
            if args.json or args.rules or args.all_rules:
                profile = "local"
            else:
                print("Choose a scan profile:")
                for name, description in PROFILES.items():
                    print(f"  {name:<14} {description}")
                profile = input("Profile [local]: ").strip().lower() or "local"
        candidates = filter_rules(paths, profile)
        if args.all_rules:
            selected = candidates
        elif args.rules:
            selected = parse_selection(" ".join(args.rules), candidates)
        elif args.json:
            selected = candidates
        else:
            print("Select rules by number, ID, or 'all':")
            for index, path in enumerate(candidates, 1):
                print(f"  {index:>2}. {path.stem} [{rule_source(path)}]")
            selection = input("Rules [all]: ").strip() or "all"
            selected = parse_selection(selection, candidates)
        results = run_scan(selected)
        report_path = save_scan_json(results, args.output_dir)
        if args.json:
            payload = json.loads(scan_json(results))
            payload["output_file"] = str(report_path)
            print(json.dumps(payload, indent=2))
        else:
            print(render_scan(results))
            print(f"JSON report: {report_path}")
        return 0
    if args.command != "rule":
        return 2
    if args.rule_command == "check-pack":
        report = check_pack()
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            for row in report["rules"]:
                state = "FAIL" if row["errors"] else "PASS"
                print(f"{state}  {row['rule']} ({row['file']}, {row['fixtures_run']} fixtures run)")
                for error in row["errors"]:
                    print(f"  {error}")
            for error in report["errors"]:
                print(error)
            print(f"{report['status'].upper()}  {len(report['rules'])} rules, {report['fixtures_run']} fixtures run")
        return int(report["status"] != "pass")
    if args.rule_command == "validate":
        try:
            diagnostics = validate_file(args.rule)
        except Exception as error:
            _emit_error(args, str(error))
            return 1
        failed = bool(diagnostics)
        if args.json:
            print(json.dumps({"status": "fail" if failed else "pass", "diagnostics": [item.__dict__ for item in diagnostics]}))
        else:
            for item in diagnostics:
                print(f"ERROR: {item.path}: {item.message}")
            if not failed:
                print(f"PASS: {args.rule} is a valid STDS rule")
        return 1 if failed else 0
    if args.rule_command == "test":
        try:
            failures = run_fixtures(args.rule, args.fixtures)
        except Exception as error:
            _emit_error(args, str(error))
            return 1
        if args.json:
            print(json.dumps({"status": "fail" if failures else "pass", "failures": failures}))
        else:
            for failure in failures:
                print(f"ERROR: {failure}")
            if not failures:
                print(f"PASS: all fixtures passed for {args.rule}")
        return 1 if failures else 0
    if args.rule_command == "new":
        try:
            if args.template == "cryptography":
                from .wizard import write_cryptography_rule
                write_cryptography_rule(args.output)
            else:
                write_ssh_rule(args.output)
        except (OSError, ValueError) as error:
            _emit_error(args, str(error))
            return 1
        if args.json:
            print(json.dumps({"status": "pass", "output": str(args.output), "mode": "beginner", "template": args.template}))
        return 0
    if args.rule_command == "report":
        try:
            report_data = build_rule_report(load_rule(args.rule))
        except (OSError, ValueError) as error:
            _emit_error(args, str(error))
            return 1
        if args.json:
            print(json.dumps(report_data, indent=2))
        else:
            print(f"Rule: {report_data['rule']['id']} revision {report_data['rule']['revision']}")
            print(f"Type: {report_data['classification'].get('type')}")
            print(f"Severity: {report_data['classification'].get('severity')}")
            print(f"Identifiers: {', '.join(report_data['identifiers']) or 'none'}")
        return 0
    if args.rule_command == "explain":
        try:
            explanation = explain(args.field)
        except KeyError:
            _emit_error(args, f"no explanation is registered for {args.field}")
            return 1
        if args.json:
            print(json.dumps({"field": args.field, **explanation}, indent=2))
        else:
            print(f"FIELD: {args.field}")
            print(f"MEANING: {explanation['meaning']}")
            print(f"REQUIREMENT: {explanation['required']}")
            print(f"EXAMPLE: {explanation['example']}")
        return 0
    return 2
