import json, subprocess, sys, tempfile, os
from pathlib import Path
root = Path(__file__).resolve().parents[1]
files = ["detection/openapi-gen-codegen.yml","detection/openapi-gen-generated.yar","detection/openapi-gen-network.rules","hunt.md","check_exposure.sh","mitigate.sh","README.md"]
for f in files: assert (root/f).exists(), f
import yaml; yaml.safe_load(open(root/"detection/openapi-gen-codegen.yml"))
r = subprocess.run(["yara","detection/openapi-gen-generated.yar","tests"],capture_output=True,text=True,cwd=root)
assert r.returncode==0, r.stderr
# sample spec with suspicious pathPattern
spec = {"paths":{"/users/{name}":{"get":{"operationId":"x","pathPattern":'/users/${process.env.SECRET}'}}}}
bad = root/"tests"/"sample_spec.json"; bad.write_text(json.dumps(spec))
out = subprocess.run(["jq","-r",".paths | to_entries[] | .key as $p | .value | to_entries[] | .key as $m | .value.pathPattern // empty",str(bad)],capture_output=True,text=True)
assert "process.env" in out.stdout
# yara on a fake generated file
fake = root/"tests"/"fake_gen.js"; fake.write_text("const p = operation.pathPattern + 'x'; process.env.SECRET\n")
r = subprocess.run(["yara","detection/openapi-gen-generated.yar",str(fake)],capture_output=True,text=True,cwd=root)
assert r.returncode==0 and "OpenAPI_Gen_Unescaped" in r.stdout, r.stdout+r.stderr
# check_exposure dry run
r = subprocess.run(["bash","check_exposure.sh"],capture_output=True,text=True,cwd=root); assert r.returncode==0
print("ALL TESTS PASSED")
