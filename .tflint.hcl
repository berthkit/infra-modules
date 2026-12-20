# tflint for every module: all rules of the built-in terraform ruleset and of the AWS
# ruleset. modcheck always passes this file with --config and sets TFLINT_PLUGIN_DIR, so no
# configuration or plugin from a module directory or the home directory is ever loaded.
# The ruleset version equals tflint-ruleset-aws in tools.lock.yaml of berthkit
# (tests/test_repository.py).

plugin "terraform" {
  enabled = true
  preset  = "all"
}

plugin "aws" {
  enabled = true
  version = "0.50.0"
  source  = "github.com/terraform-linters/tflint-ruleset-aws"
}
