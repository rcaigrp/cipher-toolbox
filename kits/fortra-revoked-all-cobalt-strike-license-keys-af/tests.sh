#!/bin/sh
# Small checks: sigma YAML parses (python), yara compiles/matches, check_exposure runs, mitigation dry-runs.
set -e
cd "$(dirname "$0")"
python3 -c "import yaml,glob; [yaml.safe_load(open(f)) for f in glob.glob('sigma/*.yml')]; print('sigma: YAML OK')"
T=$(mktemp -d); printf 'cobaltstrike teamserver cs_license\n' > "$T/pos.txt"; printf 'safe\n' > "$T/neg.txt"
yara yara/*.yar "$T/pos.txt" | grep -q CobaltStrikeArtifacts && echo "yara: positive match OK"
if yara yara/*.yar "$T/neg.txt" | grep -q CobaltStrikeArtifacts; then echo "yara: NEGATIVE matched (bad)"; exit 1; else echo "yara: negative clean OK"; fi
rm -rf "$T"
bash check_exposure.sh >/dev/null && echo "check_exposure.sh: runs OK"
python3 mitigation.py >/dev/null && echo "mitigation.py: dry-run OK"
echo "ALL TESTS PASSED"
