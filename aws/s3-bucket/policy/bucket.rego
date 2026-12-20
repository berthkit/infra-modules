# The fixed protections of aws/s3-bucket on a plan.json. Run with
# --namespace modules.aws.s3_bucket; without it conftest runs no rule of this package.
# Fail closed: a missing or unknown value, a removed protection or a missing one is a hit.
package modules.aws.s3_bucket

companions := {
	"aws_s3_bucket_ownership_controls",
	"aws_s3_bucket_policy",
	"aws_s3_bucket_public_access_block",
	"aws_s3_bucket_server_side_encryption_configuration",
}

flags := ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]

changes(kind) := {c |
	some c in input.resource_changes
	c.mode == "managed"
	c.type == kind
}

where(c) := object.get(c, "module_address", "")

unknown(c) := object.get(c.change, "after_unknown", {})

live(c) if c.change.after != null

gone(c) if {
	"delete" in c.change.actions
	not "create" in c.change.actions
}

# R1: the four flags of the public access block are true and known.
deny contains msg if {
	some c in changes("aws_s3_bucket_public_access_block")
	live(c)
	some flag in flags
	not known(c, flag, true)
	msg := sprintf("%s: cannot verify that %s is true", [c.address, flag])
}

known(c, key, want) if {
	c.change.after[key] == want
	not unknown(c)[key] == true
}

# R2: one ownership rule, BucketOwnerEnforced.
deny contains msg if {
	some c in changes("aws_s3_bucket_ownership_controls")
	live(c)
	not owner_enforced(c)
	msg := sprintf("%s: cannot verify one rule with BucketOwnerEnforced", [c.address])
}

owner_enforced(c) if {
	count(c.change.after.rule) == 1
	c.change.after.rule[0].object_ownership == "BucketOwnerEnforced"
	not unknown(c).rule[0].object_ownership == true
}

# R3: every rule is SSE-S3 (AES256) and blocks SSE-C; no KMS key in this module.
deny contains msg if {
	some c in changes("aws_s3_bucket_server_side_encryption_configuration")
	live(c)
	not sse_s3(c)
	msg := sprintf("%s: cannot verify AES256 with SSE-C blocked in every rule", [c.address])
}

sse_s3(c) if {
	count(c.change.after.rule) > 0
	every i, rule in c.change.after.rule {
		count(rule.apply_server_side_encryption_by_default) == 1
		rule.apply_server_side_encryption_by_default[0].sse_algorithm == "AES256"
		"SSE-C" in rule.blocked_encryption_types
		not unknown(c).rule[i].apply_server_side_encryption_by_default[0].sse_algorithm == true
		not unknown(c).rule[i].blocked_encryption_types == true
	}
}

# R4: one Deny of every request without TLS, to the bucket and its objects; nothing else.
deny contains msg if {
	some c in changes("aws_s3_bucket_policy")
	live(c)
	not tls_only(c)
	msg := sprintf("%s: cannot verify a Deny of s3:* without TLS for the bucket and its objects", [c.address])
}

deny contains msg if {
	some c in changes("aws_s3_bucket_policy")
	live(c)
	some s in statements(c)
	not s.Effect == "Deny"
	msg := sprintf("%s: a statement that does not deny", [c.address])
}

deny contains msg if {
	some c in changes("aws_s3_bucket_policy")
	live(c)
	some s in statements(c)
	some key in {"NotAction", "NotPrincipal", "NotResource"}
	key in object.keys(s)
	msg := sprintf("%s: a statement with %s", [c.address, key])
}

statements(c) := as_list(json.unmarshal(c.change.after.policy).Statement)

as_list(x) := x if is_array(x)

as_list(x) := [x] if not is_array(x)

as_set(x) := {x} if is_string(x)

as_set(x) := {y | some y in x} if is_array(x)

tls_only(c) if {
	some s in statements(c)
	s.Effect == "Deny"
	everyone(s.Principal)
	as_set(s.Action) == {"s3:*"}
	bucket_and_objects(c, as_set(s.Resource))
	object.keys(s.Condition) == {"Bool"}
	object.keys(s.Condition.Bool) == {"aws:SecureTransport"}
	as_set(s.Condition.Bool["aws:SecureTransport"]) == {"false"}
}

everyone("*")

everyone(p) if {
	object.keys(p) == {"AWS"}
	as_set(p.AWS) == {"*"}
}

# Exactly arn:<partition>:s3:::<name> and the same with /*, <name> from the bucket of the
# same module instance.
bucket_and_objects(c, arns) if {
	some b in changes("aws_s3_bucket")
	where(b) == where(c)
	live(b)
	suffix := concat("", [":s3:::", b.change.after.bucket])
	some arn in arns
	endswith(arn, suffix)
	regex.match(`^aws[a-z-]*$`, trim_suffix(trim_prefix(arn, "arn:"), suffix))
	arns == {arn, concat("", [arn, "/*"])}
}

# R5: force_destroy is false and known.
deny contains msg if {
	some c in changes("aws_s3_bucket")
	live(c)
	not known(c, "force_destroy", false)
	msg := sprintf("%s: cannot verify that force_destroy is false", [c.address])
}

# R6: versioning, when there is one, is Enabled; versioning = false has no such resource.
deny contains msg if {
	some c in changes("aws_s3_bucket_versioning")
	live(c)
	not enabled(c)
	msg := sprintf("%s: cannot verify that versioning is Enabled", [c.address])
}

enabled(c) if {
	count(c.change.after.versioning_configuration) == 1
	c.change.after.versioning_configuration[0].status == "Enabled"
	not unknown(c).versioning_configuration[0].status == true
}

# R8: a protection is deleted while the bucket of its module instance stays.
deny contains msg if {
	some kind in companions
	some c in changes(kind)
	gone(c)
	not bucket_gone(where(c))
	msg := sprintf("%s: deleted while the bucket of %q stays", [c.address, where(c)])
}

bucket_gone(m) if {
	some b in changes("aws_s3_bucket")
	where(b) == m
	gone(b)
}

# R9: every bucket that stays has each protection in its module instance.
deny contains msg if {
	some b in changes("aws_s3_bucket")
	live(b)
	some kind in companions
	not has(where(b), kind)
	msg := sprintf("%s: no %s in %q", [b.address, kind, where(b)])
}

has(m, kind) if {
	some c in changes(kind)
	where(c) == m
	live(c)
}
