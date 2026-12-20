# aws/s3-bucket

One S3 bucket with fixed protections, one alarm and one dashboard. berthkit renders the
call of this module for the `bucket` component; no input turns a protection off.

## Inputs

No input has a default.

| Input | Type | Null | Meaning |
| --- | --- | --- | --- |
| `bucket_name` | `string` | no | exact name: 3 to 63 characters `[a-z0-9.-]`, a letter or digit at both ends |
| `bucket_namespace` | `string` | no | `account-regional` or `global` |
| `base_name` | `string` | no | base of the alarm and dashboard names, up to 63 characters |
| `versioning` | `bool` | no | `true` enables versioning; `false` after `true` deletes the versioning resource, which leaves the bucket Suspended, never Disabled |
| `expire_after_days` | `number` | yes | current objects expire after 1 to 36500 days; `null`: never |
| `noncurrent_expire_after_days` | `number` | yes | previous versions expire after 1 to 36500 days; `null`: never |
| `alarm_actions` | `list(string)` | no | SNS topic ARNs of any `aws*` partition; `[]` until alarms have a recipient |

Changing `bucket_name` or `bucket_namespace` replaces the bucket, which `prevent_destroy`
turns into a plan error.

## Outputs

`bucket_name` and `bucket_arn`; neither is sensitive.

## Fixed behaviour

- Public access block with all four flags `true`; object ownership `BucketOwnerEnforced`.
- SSE-S3 (`AES256`) with SSE-C blocked.
- A bucket policy with one statement: deny `s3:*` to any principal on the bucket and its
  objects when `aws:SecureTransport` is `false`.
- A lifecycle rule that aborts incomplete multipart uploads after 7 days, always, plus the
  expiry rules of the inputs.

## Data protection

Three layers, and only three: `prevent_destroy = true` turns a replacement or
`tofu plan -destroy` into a plan error while the resource block is in the code;
`force_destroy = false` stops the deletion of a bucket with objects, but only at apply; when
the component leaves the stage code, its block is gone, and only the plan check of berthkit
(`PLAN-DESTROY-001`) stops the deletion.

## Monitoring

- Alarm `<base_name>-s3-size`: daily `BucketSizeBytes` (Standard storage) outside an anomaly
  band of 2 standard deviations, both ways; missing data is ignored. CloudWatch creates the
  anomaly model on the first evaluation, outside OpenTofu, and keeps it after the alarm is
  deleted (delete the alarm first, then the model). Its behaviour on a real account, on an
  empty bucket and after a bucket is emptied to zero is not verified yet, so the alarm does
  not promise to report a bucket emptied to zero.
- Dashboard `<base_name>-s3`: bucket size and number of objects. Two states in one account
  with the same `base_name` write the same dashboard; keep base names unique per account.

Suffixes follow `docs/conventions.md` ("Suffixes").

## Policies

`policy/bucket.rego` (`package modules.aws.s3_bucket`) checks a `plan.json`: the protections
above with known values, no protection deleted while its bucket stays, and each one present
for every bucket in the same module instance. The rules apply to the resource types in the
whole plan. Run them with `conftest test --namespace modules.aws.s3_bucket plan.json`;
without `--namespace` no rule runs and the result is still code 0.

## Checkov exceptions

`CKV_AWS_18` (access logs, deferred until before the first pilot), `CKV_AWS_144`
(cross-region replication), `CKV2_AWS_62` (event notifications), `CKV_AWS_145` (SSE-S3
instead of KMS for parity with SSE-ONE of Scaleway; a customer key is a separate decision).
