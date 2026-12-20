package main

# Each bucket policy in the plan denies requests without TLS.
deny contains msg if {
	some change in input.resource_changes
	change.type == "aws_s3_bucket_policy"
	not denies_plain_http(json.unmarshal(change.change.after.policy))
	msg := sprintf("%s must deny requests without TLS", [change.address])
}

denies_plain_http(policy) if {
	some statement in policy.Statement
	statement.Condition.Bool["aws:SecureTransport"] == "false"
}
