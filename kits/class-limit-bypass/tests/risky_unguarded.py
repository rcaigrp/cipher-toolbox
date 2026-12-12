# Risky sample: unguarded decompression of user input (test fixture only, never executed)
import zlib
from flask import request

@app.route("/upload", methods=["POST"])
def upload():
    raw = request.get_data()
    # no size / depth / ratio budget anywhere in this function
    data = zlib.decompress(raw)
    with open("/var/app/store/" + request.headers.get("X-Name", "f"), "wb") as fh:
        fh.write(data)
    return "ok"
