# infra-modules

OpenTofu modules for berthkit, and `modcheck`, the offline checks every module passes.

- `aws/` — modules for AWS; `aws/module-template` is the starting point of a new module.
- `scaleway/` — modules for Scaleway.
- `docs/conventions.md` — the rules every module follows.
- `evals/` — eval scenarios of the modules, as data; they move to berthkit with its harness.
- `src/modcheck/`, `tests/` — the checks and their tests.
- `.github/workflows/` — CI (`ci.yml`), the weekly macOS tests (`macos-weekly.yml`), the
  release of a module (`release.yml`) and the check of a published package (`verify.yml`);
  see [CONTRIBUTING.md](CONTRIBUTING.md).

## Status

infra-modules is in development. There is no release yet. A release will be an OpenTofu module
package in GHCR with an attestation, taken by digest ([CONTRIBUTING.md](CONTRIBUTING.md#releases));
until then, use a clone of this repository. The modules, `docs/conventions.md` and the
codes of `modcheck` can change in incompatible ways.

External pull requests are not accepted yet.

## Rights

Copyright © 2026 Jakub Napieraj. All rights reserved. The source is published for transparency. No license is granted yet; an open source license is planned for the first public release.

## Requirements

uv 0.13 and Python 3.14. The tools (OpenTofu, tflint with the AWS ruleset, Conftest,
Checkov) come from `infra tools install` of berthkit, which checks their hashes against its
tool lock.

## Usage

```sh
uv sync --locked
export TFLINT_PLUGIN_DIR=<cache>/tflint-plugins   # PowerShell: $env:TFLINT_PLUGIN_DIR = ...
uv run infra tools install --bin-dir <bin>        # network: the pinned tools, and Checkov
uv run modcheck prepare --bin-dir <bin> --cache <cache>   # network: mirror, service reference
uv run modcheck check --bin-dir <bin> --cache <cache>     # no network
```

`install` ends with code 1 (`TOOL-INSTALL-002`) when `<bin>` is not on `PATH`; the tools are
installed all the same, and modcheck finds them with `--bin-dir`. Checkov goes to
`%LOCALAPPDATA%\infra` (Windows) or `$XDG_DATA_HOME/infra` (`~/.local/share/infra`), so
run `check` with the same data directory. `<cache>` takes about 1 GB (the provider mirror and the plugin cache).
`prepare` also fetches the AWS service reference without credentials, one file per service
prefix and the global condition keys from `https://servicereference.us-east-1.amazonaws.com/`,
to `<cache>/service-reference/`; `check` reads it offline, prints its `SOURCE` lines first
and ends with code 1 without it. Both refuse a `<cache>` inside the repository. The
connection trusts the certificates of the system and of `SSL_CERT_FILE` and `SSL_CERT_DIR`.
Only the current user may write to `<cache>`: `check` trusts the reference in it.

`check` takes every module under `aws/` and `scaleway/`, or the modules given as
`<platform>/<name>`; `--repo <path>` checks another tree (for example `tests/fixtures`).
It needs no credentials and no network.

For each module, `check` copies the allowed files to a temporary directory, checks the files,
the blocks, data protection, the test files and the functions, then compares `types.yaml` with the types of
`tofu show`, and only then runs `fmt`, `init`, `validate`, `tofu test` (then the IAM check of
its plans), tflint, Checkov and `conftest verify` (skipped without `policy/`) on the copy.

Exit codes: `0` every step of every module ran and passed, `1` an error (a missing or
changed tool, an incomplete mirror, no service reference, a `--cache` inside the
repository, a timeout, a wrong argument, nothing to check), `2` findings. After a failed
`fmt`, `init` or `validate` the later steps are `SKIP` lines, and so is `iam` after a failed
`tofu test`.

The report starts with one line per file of the service reference
(`SOURCE service-reference <file> last-modified "…" etag "…" sha256 <hex> fetched <date>`),
then has one line per step (`STEP <module>: <step> exit <code>`), one per skipped step
(`SKIP`), and one per finding, sorted, in the form
`<code> <module>/<file>: <what is wrong>. <what to do>.` The IAM check has its own step line,
`STEP <module>: iam <n> documents checked, <k> policy documents in code`: `<n>` counts the
policy attributes of resource blocks (type, name and attribute, once over every run and every
instance) with a planned document that was checked, `<k>` the `data "aws_iam_policy_document"`
blocks in the code. Anything but printable ASCII in a line (a file name, the output of a
tool) is written as `\uXXXX`.

| Code | Finding |
| --- | --- |
| `MODULE-FILES-001` | a file or directory outside the module layout, a link |
| `MODULE-FILES-002` | OpenTofu code outside a module, a wrong module name |
| `MODULE-FILES-003` | a file of a module larger than 64 KiB |
| `MODULE-FILES-004` | a `.gitattributes` under `aws/` or `scaleway/`, or one at the root with other text than `* text=auto eol=lf` |
| `MODULE-BLOCK-001` | a block outside the allow list, `provisioner`, `connection`, a parse error |
| `MODULE-STATE-001` / `-002` | a resource with data without `prevent_destroy = true` (the literal); a `removed` block for one |
| `MODULE-TEST-001` … `-004` | no test, a disallowed block or command, an unmocked provider, a run that did not pass |
| `MODULE-TOOL-001` | a tool step failed (`fmt`, `init`, `validate`, tflint, `conftest verify`), a policy without a test |
| `MODULE-TYPES-001` … `-005` | a type outside `types.yaml`, a listed type not in the code, a forbidden type, an ephemeral type, a wrong `types.yaml` |
| `MODULE-FUNC-001` / `-002` | a function that reads files or paths of the host, `path.cwd` or `core::`; a `tflint-ignore` comment |
| `MODULE-CHECKOV-001` … `-003` | a failed check, a file not scanned, a skip without a reason |
| `MODULE-IAM-001` … `-004` | an action or condition key outside the AWS service reference, `Allow` with `NotAction`; a policy that cannot be checked; a type `aws_*` without its entry in `POLICY_ATTRIBUTES`; `aws_iam_policy_document` with dynamic blocks or expressions in actions, effect or condition keys |

## Development

```sh
uv run ruff check && uv run ruff format --check && uv run mypy
uv run zizmor --offline .github/workflows                  # the workflows; CI also runs gitleaks
uv run pytest -q                                           # unit tests, no tools
uv run pytest -q --bin-dir=<bin> --cache=<cache>           # also the tool tests
uv run pytest -q -m tools --require-tools --bin-dir=<bin> --cache=<cache>  # as CI: a skip fails
```

Write both options with `=` and absolute paths: with a space, pytest takes the value for a
test path (code 4), and the shell does not expand `~` after `=`.

The tool tests build hostile modules in a temporary directory; none of them reaches a tool.
