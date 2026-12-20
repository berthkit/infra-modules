package main

plan(statements) := {"resource_changes": [{"address": "p", "type": "aws_s3_bucket_policy", "change": {"after": {"policy": json.marshal({"Statement": statements})}}}]}

test_a_policy_without_the_denial_fails if count(deny) == 1 with input as plan([])

test_a_policy_with_the_denial_passes if {
	count(deny) == 0 with input as plan([{"Condition": {"Bool": {"aws:SecureTransport": "false"}}}])
}
