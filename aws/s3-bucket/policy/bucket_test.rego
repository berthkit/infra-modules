# Hits and non-hits of each rule. plan() builds a plan.json in the shape of a real plan of
# this module (module_address, after_unknown with nested leaves, the policy as a string).
package modules.aws.s3_bucket

name := "acme-shop-dev-files-123456789012-eu-west-1-an"

arn := concat("", ["arn:aws:s3:::", name])

rc(kind, actions, after, unknown) := {
	"address": sprintf("module.data.%s.this", [kind]),
	"module_address": "module.data",
	"mode": "managed",
	"type": kind,
	"change": {"actions": actions, "after": after, "after_unknown": unknown},
}

# The same change in the module instance module.other.
elsewhere(c) := object.union(c, {"address": replace(c.address, "module.data", "module.other"), "module_address": "module.other"})

tls := {
	"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
	"Resource": [concat("", [arn, "/*"]), arn],
	"Condition": {"Bool": {"aws:SecureTransport": "false"}},
}

doc(statements) := json.marshal({"Version": "2012-10-17", "Statement": statements})

# Written out, not taken from the rules: a test that iterates a set of the rules follows it.
protections := {"aws_s3_bucket_ownership_controls", "aws_s3_bucket_policy", "aws_s3_bucket_public_access_block", "aws_s3_bucket_server_side_encryption_configuration"}

pab := {"block_public_acls": true, "block_public_policy": true, "ignore_public_acls": true, "restrict_public_buckets": true}

sse_rule := {"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256"}], "blocked_encryption_types": ["SSE-C"]}

sse_unknown := {"bucket": true, "rule": [{"apply_server_side_encryption_by_default": [{"kms_master_key_id": true}], "blocked_encryption_types": [false]}]}

good := {
	"aws_s3_bucket": rc("aws_s3_bucket", ["create"], {"bucket": name, "force_destroy": false}, {"arn": true, "id": true}),
	"aws_s3_bucket_public_access_block": rc("aws_s3_bucket_public_access_block", ["create"], pab, {"bucket": true}),
	"aws_s3_bucket_ownership_controls": rc("aws_s3_bucket_ownership_controls", ["create"], {"rule": [{"object_ownership": "BucketOwnerEnforced"}]}, {"bucket": true, "rule": [{}]}),
	"aws_s3_bucket_server_side_encryption_configuration": rc("aws_s3_bucket_server_side_encryption_configuration", ["create"], {"rule": [sse_rule]}, sse_unknown),
	"aws_s3_bucket_policy": rc("aws_s3_bucket_policy", ["create"], {"policy": doc([tls])}, {"bucket": true}),
	"aws_s3_bucket_versioning": rc("aws_s3_bucket_versioning", ["create"], {"versioning_configuration": [{"status": "Enabled"}]}, {"bucket": true, "versioning_configuration": [{"mfa_delete": true}]}),
}

# Each change in changed replaces the one of its kind, whole (object.union would merge).
plan(changed) := {"resource_changes": array.concat([c | some k, c in good; not changed[k]], [c | some c in changed])}

without(kind) := {"resource_changes": [c | some k, c in good; k != kind]}

# One change of this kind with a new after (and after_unknown).
after(kind, value, unknown) := {kind: rc(kind, ["create"], value, unknown)}

hits(found, n, text) if {
	count(found) == n
	every m in found {
		contains(m, text)
	}
}

test_a_plan_of_the_module_passes if {
	count(deny) == 0 with input as plan({})
}

test_versioning_off_and_a_policy_with_lists_pass if {
	statement := object.union(tls, {"Principal": {"AWS": ["*"]}, "Action": ["s3:*"], "Condition": {"Bool": {"aws:SecureTransport": ["false"]}}})
	found := deny with input as without("aws_s3_bucket_versioning")
	count(found) == 0
	count(deny) == 0 with input as plan(after("aws_s3_bucket_policy", {"policy": doc([statement])}, {}))
}

test_replacing_a_protection_passes if {
	every kind in protections {
		count(deny) == 0 with input as plan({kind: object.union(good[kind], {"change": {"actions": ["delete", "create"]}})})
	}
}

test_deleting_the_whole_bucket_passes if {
	gone := {k: rc(k, ["delete"], null, {}) | some k, _ in good}
	count(deny) == 0 with input as plan(gone)
}

test_unmanaged_changes_are_ignored if {
	data_source := object.union(rc("aws_s3_bucket_public_access_block", ["read"], {"block_public_acls": false}, {}), {"mode": "data"})
	count(deny) == 0 with input as {"resource_changes": array.concat([c | some c in good], [data_source])}
}

# R1
test_each_flag_false_is_a_hit if {
	every flag in object.keys(pab) {
		found := deny with input as plan(after("aws_s3_bucket_public_access_block", object.union(pab, {flag: false}), {}))
		hits(found, 1, flag)
	}
}

test_a_flag_as_a_string_missing_or_unknown_is_a_hit if {
	kind := "aws_s3_bucket_public_access_block"
	hits(deny, 1, "block_public_acls") with input as plan(after(kind, object.union(pab, {"block_public_acls": "true"}), {}))
	hits(deny, 1, "ignore_public_acls") with input as plan(after(kind, object.remove(pab, ["ignore_public_acls"]), {"ignore_public_acls": true}))
	hits(deny, 1, "restrict_public_buckets") with input as plan(after(kind, pab, {"restrict_public_buckets": true}))
}

# R2
test_another_ownership_or_none_is_a_hit if {
	kind := "aws_s3_bucket_ownership_controls"
	hits(deny, 1, "BucketOwnerEnforced") with input as plan(after(kind, {"rule": [{"object_ownership": "ObjectWriter"}]}, {}))
	hits(deny, 1, "BucketOwnerEnforced") with input as plan(after(kind, {"rule": []}, {}))
	hits(deny, 1, "BucketOwnerEnforced") with input as plan(after(kind, {}, {"rule": true}))
}

# R3
test_kms_no_algorithm_or_sse_c_allowed_is_a_hit if {
	kind := "aws_s3_bucket_server_side_encryption_configuration"
	kms := {"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms", "kms_master_key_id": "k"}], "blocked_encryption_types": ["SSE-C"]}
	hits(deny, 1, "AES256") with input as plan(after(kind, {"rule": [kms]}, {}))
	hits(deny, 1, "AES256") with input as plan(after(kind, {"rule": [object.union(sse_rule, {"blocked_encryption_types": ["NONE"]})]}, {}))
	hits(deny, 1, "AES256") with input as plan(after(kind, {"rule": [object.remove(sse_rule, ["apply_server_side_encryption_by_default"])]}, {}))
	hits(deny, 1, "AES256") with input as plan(after(kind, {"rule": [sse_rule, kms]}, {}))
	hits(deny, 1, "AES256") with input as plan(after(kind, {"rule": []}, {}))
}

# R4
policy_hits(statements) := found if {
	found := deny with input as plan(after("aws_s3_bucket_policy", {"policy": doc(statements)}, {}))
}

test_a_weaker_policy_is_a_hit if {
	hits(policy_hits([]), 1, "cannot verify")
	hits(policy_hits([object.union(tls, {"Principal": {"AWS": "arn:aws:iam::123456789012:root"}})]), 1, "cannot verify")
	hits(policy_hits([object.union(tls, {"Action": ["s3:GetObject"]})]), 1, "cannot verify")
	hits(policy_hits([object.union(tls, {"Condition": {"Bool": {"aws:SecureTransport": "true"}}})]), 1, "cannot verify")
	extra := {"Bool": {"aws:SecureTransport": "false"}, "StringNotEquals": {"aws:SourceVpc": "vpc-1"}}
	hits(policy_hits([object.union(tls, {"Condition": extra})]), 1, "cannot verify")
	hits(policy_hits([object.union(tls, {"Resource": concat("", [arn, "/*"])})]), 1, "cannot verify")
	hits(policy_hits([object.union(tls, {"Resource": arn})]), 1, "cannot verify")
	hits(policy_hits([object.union(tls, {"Condition": {"Bool": {"aws:SecureTransport": "false", "aws:ViaAWSService": "false"}}})]), 1, "cannot verify")
	hits(policy_hits([object.union(tls, {"Resource": ["arn:aws:s3:::other", "arn:aws:s3:::other/*"]})]), 1, "cannot verify")
}

test_an_allow_or_a_not_key_is_a_hit if {
	allow := {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": arn}
	hits(policy_hits([tls, allow]), 1, "does not deny")
	not_action := {"Effect": "Deny", "Principal": "*", "NotAction": "s3:GetObject", "Resource": arn}
	hits(policy_hits([tls, not_action]), 1, "NotAction")
	hits(policy_hits([object.union(tls, {"NotPrincipal": {"AWS": "x"}})]), 1, "NotPrincipal")
	hits(policy_hits([object.union(tls, {"NotResource": "arn:aws:s3:::other"})]), 1, "NotResource")
	hits(deny, 1, "cannot verify") with input as plan(after("aws_s3_bucket_policy", {"policy": "not json"}, {}))
}

# R5
test_force_destroy_true_or_unknown_is_a_hit if {
	kind := "aws_s3_bucket"
	hits(deny, 1, "force_destroy") with input as plan(after(kind, {"bucket": name, "force_destroy": true}, {}))
	hits(deny, 1, "force_destroy") with input as plan(after(kind, {"bucket": name}, {"force_destroy": true}))
}

# R6
test_versioning_not_enabled_is_a_hit if {
	kind := "aws_s3_bucket_versioning"
	every status in ["Suspended", "Disabled"] {
		hits(deny, 1, "Enabled") with input as plan(after(kind, {"versioning_configuration": [{"status": status}]}, {}))
	}
	hits(deny, 1, "Enabled") with input as plan(after(kind, {"versioning_configuration": [{}]}, {"versioning_configuration": [{"status": true}]}))
}

test_a_policy_for_the_bucket_of_another_module_instance_is_a_hit if {
	other := elsewhere(rc("aws_s3_bucket", ["create"], {"bucket": "other", "force_destroy": false}, {}))
	statement := object.union(tls, {"Resource": ["arn:aws:s3:::other", "arn:aws:s3:::other/*"]})
	found := deny with input as plan({"other": other, "aws_s3_bucket_policy": rc("aws_s3_bucket_policy", ["create"], {"policy": doc([statement])}, {})})
	hits({m | some m in found; startswith(m, "module.data.")}, 1, "cannot verify")
}

# R8 and R9; the bucket deleted in another module instance does not count
test_a_protection_deleted_while_the_bucket_stays_is_a_hit if {
	every kind in protections {
		other := elsewhere(rc("aws_s3_bucket", ["delete"], null, {}))
		stays := {"aws_s3_bucket": rc("aws_s3_bucket", ["no-op"], good.aws_s3_bucket.change.after, {}), "other": other}
		found := deny with input as plan(object.union(stays, {kind: rc(kind, ["delete"], null, {})}))
		hits(found, 2, kind)
	}
}

test_a_missing_protection_is_a_hit if {
	every kind in protections {
		hits(deny, 1, kind) with input as without(kind)
	}
}

test_a_protection_of_another_module_instance_does_not_count if {
	moved := object.union(good.aws_s3_bucket_public_access_block, {"module_address": "module.other"})
	found := deny with input as plan({"aws_s3_bucket_public_access_block": moved})
	hits(found, 1, "no aws_s3_bucket_public_access_block")
}
