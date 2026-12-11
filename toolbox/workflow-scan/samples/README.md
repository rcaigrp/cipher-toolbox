# workflow-scan sample fixtures

Inert test fixtures for `test_workflow_scan.py`. They contain only
*misconfiguration patterns* — placeholder `example.invalid` URLs, made-up
action names (`some-org/some-action`), and fake secret names. Nothing here
is executable, nothing here contacts a network, and no real credentials
appear anywhere.

```
samples/clean/safe.yml       SHA-pinned actions, least-privilege permissions,
                             no untrusted-context interpolation  -> 0 findings
samples/risky/ci.yml         write-all + curl|sh + issue-title injection
                             + GITHUB_TOKEN on pull_request     -> W1..W5
samples/risky/pr-target.yml  @main pin + head_ref in script +
                             secrets on pull_request_target     -> W1,W2,W5
```

Run the scanner over them:

```sh
.venv/bin/python workflow_scan.py samples           # whole corpus
.venv/bin/python workflow_scan.py samples/risky --json
```