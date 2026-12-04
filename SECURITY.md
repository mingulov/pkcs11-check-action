# Security policy

## Reporting a vulnerability

Report privately through GitHub's private vulnerability reporting on the
[Security tab](https://github.com/mingulov/pkcs11-check-action/security).
Do not open a public issue for a suspected vulnerability.

What helps: the action ref you ran, the vulnerable behavior, and the smallest
workflow that shows it. The report stays private until a fix is released.

## Supported versions

The latest `v1.x` is supported. Older minor versions are not patched: upgrade
to the newest `v1.x.y` (or the moving `v1` tag) and check whether the issue is
still there.

## Scope

- This action: installation, inputs, outputs, summaries, artifacts, references
  and comparisons.
- [pkcs11-check](https://github.com/mingulov/pkcs11-check): test results,
  coverage, `compare-results`. Report tool bugs to the tool's own tracker,
  following its security policy.
- Your provider: a finding about your module or token is not a vulnerability
  in this action.
