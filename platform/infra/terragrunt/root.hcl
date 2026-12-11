remote_state {
  backend = "s3"

  generate = {
    path      = "backend.tf"
    if_exists = "overwrite"
  }

  config = {
    bucket       = "caylent-solutions-devcontainer-terraform-state"
    key          = "${path_relative_to_include()}/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true

    s3_bucket_tags = {
      Name       = "caylent-solutions-devcontainer-terraform-state"
      ManagedBy  = "terragrunt"
      Repository = "caylent-solutions/devcontainer"
    }
  }
}

generate "provider" {
  path      = "provider.tf"
  if_exists = "overwrite"
  contents  = <<EOF
provider "aws" {
  region = "us-east-1"
}
EOF
}

# Exact provider pin. Terraform allows one required_providers block per module, and each
# module under terraform-modules/ declares its own range, so the pin is generated as an
# override file: it replaces the version of the module's entry instead of duplicating it.
generate "provider_pin" {
  path      = "provider_pin_override.tf"
  if_exists = "overwrite"
  contents  = <<EOF
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 6.75.0"
    }
  }
}
EOF
}
