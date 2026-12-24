# FAKE test sample: shows the anti-patterns the checker looks for. Not attack code.
import glob, os, pickle, subprocess, tempfile, threading, time

CACHE = {}

def download(url):
    # CWE-377 shape: predictable temp name derived from a counter
    path = "/tmp/app_download_%d.bin" % int(time.time())
    subprocess.run(["curl", "-o", path, url])   # fake, never run
    return path

def load_session(blob):
    return pickle.loads(blob)   # unsafe deserialisation (separate class, listed for triage)

def counter_example():
    # TOCTOU-ish: check then act across threads without a lock
    if "k" not in CACHE:
        CACHE["k"] = 1

def main():
    for p in glob.glob("/tmp/app_*"):
        os.remove(p)
    t = threading.Thread(target=counter_example)
    t.start(); t.join()

if __name__ == "__main__":
    main()
