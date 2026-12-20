variables {
  base_name = "acme-shop-dev"
}

run "plan" {
  command = plan

  assert {
    condition     = output.base_name == "acme-shop-dev"
    error_message = "The output repeats the input."
  }
}
