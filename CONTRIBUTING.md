# Contributing

**External pull requests are not accepted yet.** The project has no license, so there are no terms for a contribution. Issues are welcome; report vulnerabilities as described in [SECURITY.md](SECURITY.md).

The rest of this page is for maintainers. Code, comments, messages, commits and documentation are in English.

## Changes

- Every change goes through a branch and a pull request to `main`. Nobody pushes to `main` directly.
- Run the checks of [README.md](README.md#development) with `--locked`; CI runs the same on Linux and Windows (macOS on arm64 runs weekly and by hand in `macos-weekly.yml`, outside `ci-ok`; a red run is fixed before the next merge), and the tool tests with `--require-tools`, so a skipped tool test fails the run.
- Files have LF line endings. Never commit secrets, state or plan files.

## What may be public

- Examples and fixtures are synthetic, with labels in the place of identifiers. They are never an export of a real account.
- The scenarios in `evals/` are a public set.
- Descriptions of pull requests and messages of commits hold no name of a client and nothing of a contract.
- A weakness of code that is already public is not described in the repository, a pull request, a commit or a comment before its fix is released. The commit of the fix names the change of behaviour.

## Merging

1. **Only with a green `ci-ok` on the current commit of the PR.** It is the one required check of `main`, and it is red when `lint` or `test` is red, cancelled or skipped (`.github/scripts/ci_ok.py`).
2. **The branch is not behind `main`.** `ci.yml` does not start after a merge. The result of `gh api repos/<owner>/<repo>/compare/main...<sha> --jq .behind_by` must be `0`; otherwise merge `main` into the branch and wait for a new `ci-ok`.
3. **A merge commit** of exactly the commit that passed: `gh pr merge <number> --merge --match-head-commit <sha>`.
4. **An exception** is a decision of a maintainer, written down before the merge.

## What a person reviews

A pull request runs its own workflows and its own `modcheck`, so a change of the checks is checked by itself. Until a check runs the code of `main` against the pull request, a person reads every change of these files before a run is approved and before the merge:

- `.github/` (workflows and their scripts), `src/modcheck/`, `tests/data/`;
- `.tflint.hcl`, `providers.lock.hcl`, `policy-capabilities.json`, `pyproject.toml`, `uv.lock`;
- `.gitleaks.toml`, `.gitleaksignore`, `.gitattributes`.

A change of `providers.lock.hcl` is made again by the reviewer with the steps in its comment; the sums cannot be checked by eye. `.gitattributes` exists only at the root with `* text=auto eol=lf` (`MODULE-FILES-004`): `git archive` applies attributes, so they could change a released package.

No external pull request is merged before such a check exists, together with the contributor agreement.

## Releases

A release of a module is the tag `<aws|scaleway>/<name>/vX.Y.Z` on a commit of `main`. The ruleset of module tags lets only the admin role create one, and no one move or delete one. The tag starts `.github/workflows/release.yml`, which waits for a maintainer's approval of the environment `release` in the browser. Before approving, check that the commit of the run is the commit of `main` you tagged.

A failed run is run again when the package it built has the same digest: an OCI tag that exists with that digest passes. When the digest differs (e.g. another `git` on the runner) or the fault is in `release.yml`, which GitHub takes from the tagged commit, fix it on `main` and release a new version.

The job checks the tag, that its commit is on `main` and has the module, builds the zip of `git archive`, compares the unpacked zip file by file with the commit (`.github/scripts/package_check.py`), runs `modcheck check` on it, and pushes that zip to `ghcr.io/berthkit/infra-modules` as an OpenTofu module package. The OCI tag is the git tag with `/` as `_`. It attests the package (SLSA provenance) and checks the attestation as a module lock of berthkit does, with two checks that must fail. The summary of the run gives the tag, the commit and the digest.

```bash
gh attestation verify oci://ghcr.io/berthkit/infra-modules@<digest> --repo berthkit/infra-modules \
  --signer-workflow berthkit/infra-modules/.github/workflows/release.yml \
  --source-digest <commit> --source-ref refs/tags/<tag> \
  --predicate-type https://slsa.dev/provenance/v1 --deny-self-hosted-runners
```

A client takes the package only by digest (`oci://ghcr.io/berthkit/infra-modules//<platform>/<name>?digest=sha256:…`) and only when its commit is on `main`. The package holds the whole tree; the path after `//` must be the module of the tag. After the package is public, run `.github/workflows/verify.yml` with the tag: it checks the attestation and runs `tofu init` without registry credentials.

- GitHub runs `release.yml` from the tagged commit. Never rename it: its path is part of every attestation.
- A released version is never deleted or moved; a fix is a new version. A run that finds the OCI tag with another digest fails.
- Every action and condition key written in an `aws_iam_policy_document` of a module, and in the documents planned by its real test file, passes the check of `modcheck` against the AWS service reference; documents from `jsonencode` and from inputs are checked only by the plan of the test and the review of the module, and the checks of IAM Access Analyzer come later (Z1.4.1e).
