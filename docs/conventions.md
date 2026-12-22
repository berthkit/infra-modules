# Module conventions

Every module in this repository follows these rules, and `modcheck check` enforces them.

Code of a module is data to the checks. Several tools can run it (an `encryption` key
provider, a tflint plugin, a Checkov check, a Rego function), so modcheck first copies the
module and checks its files and blocks, and only then starts the first OpenTofu process.

## Files

- A module is `<platform>/<name>/`, with `<platform>` `aws` or `scaleway` and `<name>`
  matching `[a-z0-9][a-z0-9-]{1,62}` (`MODULE-FILES-002` otherwise).
- In the module directory: `*.tf`, `types.yaml`, `README.md`. In `tests/`: `*.tftest.hcl`.
  In `policy/`: `*.rego`. File names are lower case, `[a-z0-9][a-z0-9_-]*` before the
  extension. No other directory, no nesting.
- Not allowed (`MODULE-FILES-001`): `override.tf` and `*_override.tf`, `.tofu`, `.tf.json`,
  `.tofutest.hcl`, `.tftest.json`, test files outside `tests/`, `*.tfvars`, hidden files and
  directories (`.terraform`, `.tflint.d`, `.checkov.yaml`), `conftest.toml`, and any link,
  junction or reparse point. modcheck never follows a link.
- A file of a module is 64 KiB (65536 bytes) at most (`MODULE-FILES-003`): the scan of
  Functions can take time quadratic in the size of a file of comments (2026-12-18, Windows
  11: 4 s at 64 KiB, 14 s at 128 KiB, 57 s at 256 KiB; the largest file then was 1.4 KB).
- `.gitattributes` only at the root, with exactly `* text=auto eol=lf` (`MODULE-FILES-004`):
  `git archive` applies attributes (`export-ignore`, `export-subst`, line endings), so a
  release package could differ from the reviewed tree. The release also compares the
  unpacked package with its commit, file by file.
- OpenTofu code outside a module directory is a finding (`MODULE-FILES-002`), except in
  `tests/fixtures/`, which holds the fixtures of modcheck and is not checked by default.
- Usual files: `versions.tf`, `main.tf`, `variables.tf`, `outputs.tf`, `tests/plan.tftest.hcl`.

## Blocks

- Top level: only `terraform`, `variable`, `output`, `locals`, `resource`, `data`, `check`,
  `moved` and `removed`. Anything else, including `provider`, `module`, `import`,
  `ephemeral` and blocks not known today, is `MODULE-BLOCK-001`.
- In `terraform`: only `required_version` and `required_providers`. `encryption`, `backend`
  and `cloud` are findings: `encryption` can run a command when OpenTofu reads the module.
- `provisioner` and `connection` are findings in any block at any depth, `removed` and
  `dynamic` included.
- A file that `conftest parse` cannot read is a finding: no tool sees code the checks did
  not see.
- Modules have no provider configuration. The stage that calls a module configures the
  providers, and its `default_tags` set the `infra:*` tags, so modules have no `tags` input.

## Versions

- `required_version = ">= 1.13.0"`; `hashicorp/aws` as `">= 6.74.0, < 7.0.0"`.
- `providers.lock.hcl` at the root pins each provider to one version with the signed hashes
  of `linux_amd64`, `linux_arm64`, `windows_amd64` and `darwin_arm64` (`tofu providers lock`
  with `OPENTOFU_ENFORCE_GPG_VALIDATION=true`; the steps are in its comment). Each module gets the lock
  trimmed to its own providers and runs `tofu init -lockfile=readonly`. The Scaleway
  provider is not in the lock yet, so a module that needs it fails `init`.
- Tool versions come from the tool lock of berthkit at the commit pinned in
  `pyproject.toml`; `.tflint.hcl` names the AWS ruleset of that lock (a test checks it).
- Bump order: change the module, release the modules, bump the module lock and the catalog
  in berthkit, then bump the berthkit commit here.

## Inputs and outputs

- Every variable has `description` and `type`, and no default.
- The main resource takes its exact name from the tool: `bucket_name`, `role_name`.
- Derived names: `base_name` (up to 63 characters) plus a fixed suffix of up to 37
  characters. Never use the bare base as a name. All suffixes for one resource type have
  the same number of parts, so names of one type cannot collide (see Suffixes).
- Every module with alarms has `alarm_actions` as `list(string)`.
- Every output has `description`. No output carries a secret or another sensitive value.
- A module comes complete: resources, alarms, dashboard, policies and tests together.

## Suffixes

A name derived from `base_name` is `${var.base_name}` and a suffix from this table, in the
name attribute of the type; `var.base_name` appears nowhere else, also not in `locals` or a
data source. A type has one name attribute and one number of parts; a part is `[a-z0-9]+`.
In a module each suffix of a type names one resource. A new module adds its rows here;
`tests/test_modules.py` checks the table and every module against it, both ways.

| Type | Name attribute | Parts | Meaning | Module | Suffix |
| --- | --- | --- | --- | --- | --- |
| `aws_cloudwatch_metric_alarm` | `alarm_name` | 2 | `-<resource>-<measure>`: the resource in the module, then what the alarm measures | `aws/s3-bucket` | `-s3-size` |
| `aws_cloudwatch_dashboard` | `dashboard_name` | 1 | `-<service>`: one dashboard per component | `aws/s3-bucket` | `-s3` |

A changed suffix replaces the alarm or the dashboard in every deployment (no data is lost).

## Data protection

- Every resource of a type with data (`WITH_DATA` in `src/modcheck/state.py`, today
  `aws_s3_bucket`) has exactly one `lifecycle` block with `prevent_destroy = true`, the
  literal (`MODULE-STATE-001`). An expression such as `var.protect` can be false, and
  modcheck does not evaluate it; `"true"` is a string, not the literal.
- No `removed` block for a type with data (`MODULE-STATE-002`): taking such a resource out
  of the state is a decision of the plan check of the tool, never of a module.
- A bucket also has `force_destroy = false` in the code. A module with a new type with data
  adds the type to `WITH_DATA` in its review.
- The layers: `prevent_destroy` turns a replacement or `-destroy` into a plan error while
  the block is in the code; `force_destroy = false` stops `DeleteBucket` on a bucket with
  objects only at apply; when a component leaves the stage code, its block is gone, and only
  the plan check of the tool (`PLAN-DESTROY-001`) stops the deletion.

## IAM and resource policies

- Write the document with `aws_iam_policy_document` or `jsonencode`. In
  `aws_iam_policy_document`, `actions`, `not_actions`, `effect` and each condition
  `variable` are literals, without `dynamic "statement"` or `dynamic "condition"`
  (`MODULE-IAM-004`); an optional statement is its own document joined by
  `source_policy_documents`. `resources`, `principals` and `values` may use inputs.
- Build ARNs from inputs, `data.aws_partition` and `data.aws_region`, never from attributes
  of managed resources or `data.aws_caller_identity`. The document is then known at plan
  time without credentials or network.
- One test file plans the real document with the `aws` provider and fake keys, without
  `mock_provider`, `override_data` or `override_resource` (see Tests), and asserts the exact
  list of actions and condition keys. Under `mock_provider` the `json` attribute of a policy
  document is a random string, so assertions on it check nothing.
- `modcheck check` matches each action and condition key, in `Allow` and `Deny`, against
  the AWS service reference of `modcheck prepare` (`MODULE-IAM-001`): the literals of every
  `aws_iam_policy_document`, and every policy attribute the code sets, in the plans of the
  real test files after a passed `tofu test`. An action has a prefix of `SERVICES` and `*`
  or `?` only in its name; `Allow` with `NotAction` is a finding; a condition key outside
  the reference needs a reviewed entry in `EXTRA_CONDITION_KEYS`.
- A policy attribute the code sets is planned and known: unknown, `null` in every run, never
  planned or not a document is `MODULE-IAM-002`, and so is a module with
  `aws_iam_policy_document` and no checked document. An attribute the code does not set is
  the provider's value and is not checked.
- Every managed type `aws_*` has an entry in `POLICY_ATTRIBUTES` of `src/modcheck/iam.py`
  with its policy attributes, added in the review of the module (`MODULE-IAM-003`). A policy
  in a nested block (`aws_iam_role.inline_policy`) or in an `output` needs code first.
- Not checked: `Principal`, `Resource`, the operators of conditions, the breadth of an
  action, policies attached by ARN; a document from `jsonencode` or an input only with the
  values of the test. The review of the module covers them.

## Tests

- Test files plan only. Each `run` block says `command = plan` (the default is `apply`)
  and holds only `command`, `variables`, `assert`, `expect_failures`, `plan_options` and
  `providers`; no `module`. The top level holds only `run`, `variables`, `provider`,
  `mock_provider`, `override_resource` and `override_data`.
- `mock_provider` takes only `alias`, `mock_resource`, `mock_data`, `override_resource` and
  `override_data`; no `source`.
- Every provider the module uses, aliases and `terraform` included, has a `mock_provider`
  in each test file, or, for `hashicorp/aws` only, this block (`alias` allowed; `alias` and
  `region` are plain strings, without `${` or `%{`):

  ```hcl
  provider "aws" {
    region                      = "eu-west-1"
    access_key                  = "offline"
    secret_key                  = "offline"
    skip_credentials_validation = true
    skip_metadata_api_check     = true
    skip_region_validation      = true
    skip_requesting_account_id  = true
  }
  ```

- Every `run` block passes; a left `errored_test.tfstate` is a finding.
- `modcheck` runs `tofu test -verbose`, which prints every planned value, `sensitive` ones
  too: never give a test real values in `variables`.

## Rego

- Policies and their tests are in `policy/*.rego`; `conftest verify` runs them and must run
  at least one test (`MODULE-TOOL-001` otherwise).
- One package per module, named from its path with `-` as `_`: `modules.aws.s3_bucket` for
  `aws/s3-bucket`. `conftest test` evaluates it only with `--namespace <package>`; without
  it no rule runs and the result is still code 0.
- The functions a policy may call are the allow list in `policy-capabilities.json`. It is
  `capabilities/v1.21.1.json` of OPA (the OPA of the pinned Conftest; sha256
  `7ec50542587979b0cb52414b57b0b8e0cb448406c258cc08bb3e09d97e2292dd`) without
  `http.send`, `net.*`, `opa.runtime`, `rand.*`, `uuid.*`, `time.now_ns` and
  `json.match_schema`, with `allow_net: []`. The Conftest functions that read files
  (`parse_config*`, `parse_combined_config_files`) are not in it either. A call outside
  the list fails compilation before any test runs (`MODULE-TOOL-001`).
- `tests/data/rego-builtins-opa-1.21.1.txt` is the reviewed list of names. A new function
  or OPA version needs a new file and its own reviewed change.

## Exceptions

- Checkov: only in the resource block, always with a reason:
  `# checkov:skip=<ID>:<reason>` (`MODULE-CHECKOV-003` without one).
- tflint: every finding fails; the text of a module never has `tflint-ignore` or
  `tflint-ignore-file` (`MODULE-FUNC-002`).

## Resource types

`types.yaml` lists the types of the module, exactly (`MODULE-TYPES-001` to `-005`):

```yaml
managed: []
data: []
ephemeral: []
```

Each list is sorted, without repeats, and equal to the types in the code, both ways. No
type the tool forbids (for example `http`, `external`, `terraform_remote_state`,
`scaleway_iam_api_key`). `ephemeral` stays empty. The types in the code are those of
`tofu show -json -module=.`, data sources of `check` blocks included. The module is the
source: the catalog of berthkit follows in the change that bumps the module lock.

## Functions

No function that reads files or paths of the host (`MODULE-FUNC-001`): `file`,
`fileexists`, `fileset`, `filebase64`, `filebase64sha256`, `filebase64sha512`, `filemd5`,
`filesha1`, `filesha256`, `filesha512`, `templatefile`, `templatestring`, `pathexpand`,
`abspath`, no `path.cwd` (an absolute path of the host; `path.module` and `path.root` are
relative), and no `core::` call. The check reads the raw text of every `.tf` and test
file, comments and strings included, and allows spaces, new lines and comments before the
`(`, around `::` and `.`, so do not write these names followed by `(`, or `path.cwd`,
anywhere. The list is checked against the functions of the pinned OpenTofu
(`tests/data/opentofu-functions-<version>.txt`); a new version needs a reviewed new list.

## Isolation

Every tool runs on the copy, with this environment and nothing else from the caller: no
credentials, no `TF_*`, `CKV_*`, `TFLINT_*` or `SCW_*` settings.

- The isolated `tofu init` of berthkit: `HOME` and `USERPROFILE` (an empty directory),
  `TF_CLI_CONFIG_FILE`, `AWS_CONFIG_FILE`, `AWS_SHARED_CONFIG_FILE` and
  `AWS_SHARED_CREDENTIALS_FILE` (a missing file), `AWS_EC2_METADATA_DISABLED`,
  `AWS_EC2_METADATA_SERVICE_ENDPOINT`, `AWS_ENDPOINT_URL` and its `_STS`, `_KMS`, `_S3`,
  `_IAM` and `_DYNAMODB` forms, `HTTP_PROXY` and `HTTPS_PROXY` (all `http://127.0.0.1:1`),
  an empty `NO_PROXY`, and `SYSTEMROOT` on Windows.
- Added here: the CLI configuration holds only the provider mirror; `TF_PLUGIN_CACHE_DIR`,
  `TFLINT_PLUGIN_DIR`, `TFLINT_DISABLE_VERSION_CHECK`, `CHECKPOINT_DISABLE`,
  `TF_IN_AUTOMATION`; `APPDATA`, `LOCALAPPDATA` and `XDG_CONFIG_HOME` on the empty home;
  own `TEMP`, `TMP`, `TMPDIR`; a minimal `PATH`.
- `init` always runs with `-backend=false -get=false -lockfile=readonly`. tflint always
  gets `--config .tflint.hcl` of this repository. Checkov runs with `-d <copy>` and
  `--skip-download` from an empty directory outside the copy. Each process has a timeout.
- `modcheck prepare` builds the mirror from a configuration it writes from
  `providers.lock.hcl` in an empty directory, never from a module.
- The closed port is a second line, not a guarantee. The guarantee is that no module code
  runs before the file and block checks, and that no credentials are in the environment.
