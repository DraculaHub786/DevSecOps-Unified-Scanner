# Verifying a release

Each tagged release attests `checksums.txt` (GitHub build provenance, Sigstore).

```bash
# 1. Download the archive for your platform and checksums.txt from the release page.
# 2. Check that checksums.txt was built by this repository's release workflow:
gh attestation verify checksums.txt --repo DraculaHub786/DevSecOps-Unified-Scanner
# 3. Check the archive against the attested checksums:
sha256sum --ignore-missing -c checksums.txt
```

Both steps must pass. Step 2 needs the GitHub CLI and network access; Sentinel itself never makes this call.

Status: the workflow step is in `.github/workflows/release.yml`. It has not been run against a real tag yet, so verify the first release by hand with the commands above.
