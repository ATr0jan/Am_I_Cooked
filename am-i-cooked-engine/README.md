# am-i-cooked-engine

## Local testing

Run these commands from the engine directory with the virtual environment active.

~~~bash
aic rule check-pack
aic scan --rule SSH
aic scan --rule ORACLE
aic scan --source user --all-rules
aic scan --source all --all-rules --json
aic compare output/previous.json output/current.json
~~~

`aic rule check-pack` validates every community rule and runs every JSON fixture in its declared fixture directories, including regression cases. A failing rule reports its file and diagnostics. An unsupported operator also reports the check ID and field path. The command continues with the remaining rules and exits with status 1 if any check fails or the pack is empty. Use `--json` for machine-readable results.

Scans default to the community rules directory. Local checkouts carry the trust
label community-local. User rules use USER- or an organization prefix and carry
the label user-unreviewed. Set AIC_COMMUNITY_RULES and AIC_USER_RULES to
absolute rules directories for a standalone installation. Set AIC_RULE_SCHEMA
to the STDS schema file when using a standalone installation.
Compare reports from the same host.

On Debian 13, run `aic scan --rule SSH` as your normal user. The collector uses
`sshd -G -T -C` to read effective settings. OpenSSH 10.0 requires `-T`
when connection parameters are supplied. With `-G`, it prints the configuration
before loading private host keys. The account needs read access to
the server configuration and included configuration files, and directory access
to reach them. Keep private host keys root-only. Older servers that reject
`-G` use the existing `-T` check. [Debian sshd manual](https://manpages.debian.org/trixie/openssh-server/sshd.8.en.html)

On a Debian host with systemd, OpenSSH server and permission to read the
effective configuration, run the live integration check with

~~~bash
AIC_TEST_LIVE_SSH=1 python -m unittest discover -s tests -p test_assessment.py
~~~

## Install

From the engine directory on Debian or another Linux host:

~~~bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
aic rule check-pack
~~~

On Windows PowerShell, use the same directory:

~~~powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
aic rule check-pack
~~~

Editable installation lets the CLI find the sibling rules and schema in this checkout.

The installed command is `aic`. Beginner mode is the default. Use `--json` on rule commands for machine-readable output.

The initial collectors are read-only and Linux-first. Debian package collection is normalized into portable package facts; rules do not depend on raw `dpkg-query` output.

Reference implementation of the STDS engine.

The engine evaluates approved community rules and user rules through separate, visible sources. It MUST preserve provenance and MUST NOT grant user rules the trust status of approved rules.

## Initial scope

- Linux-first local assessment
- Debian-backed collectors with distribution-neutral fact names
- Saved JSON scan reports and comparison (SQLite history is planned)
- Deterministic rule evaluation
- JSON reports
- Explicit PASS, FAIL, INCONCLUSIVE, NOT_APPLICABLE, ERROR and SKIPPED results

Distribution-specific collectors MUST normalize their output into documented portable facts. A rule that requires Debian-specific behavior MUST declare that requirement in applicability and MUST NOT silently run on another distribution.
