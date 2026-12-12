# Use DomainGuard in CI

The CLI exits with status 1 if a selected diagnostic fails, which makes it useful for a smoke test after deploying your own website. Missing optional security headers are informational, and redirects are not followed. Do not interpret a passing result as a full security audit.

Example GitHub Actions step (replace the domain with one you control):

```yaml
- name: Check deployed domain
  run: |
    python -m pip install .
    domainguard example.com --json > domain-report.json
```

To retain reports even when the diagnostic fails, add a subsequent step with `if: always()` and `actions/upload-artifact`. Avoid uploading sensitive internal hostnames to public workflows. Use `--email` only when you consent to the queried domain being sent to Google Public DNS.

For reproducible use in another repository, install a reviewed, pinned DomainGuard commit or version rather than an unpinned development branch.
