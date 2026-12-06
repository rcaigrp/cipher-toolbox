import base64, subprocess
payload = "aGVsbG8gd29ybGQ="
cmd = base64.b64decode(payload).decode()
subprocess.run(["/bin/sh", "-c", cmd])
