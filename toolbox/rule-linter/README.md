# rule-linter

Read-only linter for detection rule files in your kits.

## What it checks
- **Sigma (.yml/.yaml)**: parses as a YAML mapping with title/name and a detection section.
- **YARA (.yar/.yara)**: compiles (via `yara`), rules may be matched against files.
- **Suricata/Snort rules (.rules/.rule)**: contain action keyword, `msg:`, parentheses.

## Install
Python 3 stdlib + `pyyaml` (or any venv with yaml) and a `yara` binary on PATH.

## Usage
```
python3 rule_linter.py <folder>        # lint all rules under folder
python3 rule_linter.py .               # from a kit folder
```
Exit 0 if no errors, 1 otherwise.

## Tests
```
bash tests/test_rule_linter.sh
```

## Known limitations
Multi-document Sigma files are checked for the first document. Some existing kits intentionally contain example/synthetic rules with invalid YAML or YARA syntax; linter flags them honestly.
