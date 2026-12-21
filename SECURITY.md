# Security

## Reporting a vulnerability

Report it privately on GitHub: the tab **Security** of this repository, then **Report a
vulnerability**. Do not open a public issue. Say what you did, what happened, what you
expected, and which commit and operating system you used. Never paste credentials, state
or plan files; a made-up module that shows the same behaviour is enough.

There is no stable release. Only the newest commit on `main` and the released packages
are looked at. A released package is never deleted or moved: a fix is a new version, and
an advisory names the versions to leave.

## What the checks guard

`modcheck` treats the code of a module as untrusted data. Report, for example:

- module code that runs a command, reads a file of the host or reaches the network during
  `modcheck check`, before or despite the file, block and function checks;
- a file, link or block that reaches a tool without a finding;
- a test file that applies, or uses real credentials, and passes;
- a Rego function outside `policy-capabilities.json` that compiles;
- a released package that differs from the tree of its tag, or an attestation that
  passes the check in CONTRIBUTING.md (Releases) for another commit or tag.

The modules hold no credentials, and the checks run without credentials. The network is
closed by the proxy and endpoint settings each tool gets (`docs/conventions.md`, Isolation),
not by a sandbox.
`.gitleaks.toml` has the rules of berthkit; a committed secret must be revoked at its issuer.
