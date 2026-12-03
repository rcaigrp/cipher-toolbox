# Fix: libcurl CA bundle/path hardcoding (#472)

**Issue**: https://github.com/shirudo-dev/shirudo/issues/472
**What**: Makefile.target-deps + lvh-target-deps.sh + msan-deps.sh hardcoded Debian's
/etc/ssl/certs/ca-certificates.crt (absent on RHEL 9 / RHEL/Fedora). Added overridable
CA_BUNDLE/CA_PATH (Make: `CA_BUNDLE ?=`, scripts: `${CURL_CA_BUNDLE:-...}`).
Defaults unchanged; RHEL/Fedora users pass CA_BUNDLE=/etc/pki/tls/certs/ca-bundle.crt CA_PATH=/etc/pki/tls/certs.

**Tested**: `sh -n` on both scripts (ok); `make -pn -f Makefile.target-deps` shows default and override values resolve correctly; defaults match prior behavior. Full curl build not attempted (needs build deps).

**Note**: not built/run beyond make variable resolution — full configure not exercised here.
