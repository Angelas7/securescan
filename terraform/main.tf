terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# Find the newest "Docker on Amazon Linux 2023" platform automatically,
# so we never hard-code a version number that AWS later removes.
data "aws_elastic_beanstalk_solution_stack" "docker" {
  most_recent = true
  name_regex  = "^64bit Amazon Linux 2023 (.*) running Docker$"
}

# The application
resource "aws_elastic_beanstalk_application" "securescan" {
  name        = var.app_name
  description = "SecureScan web security scanner"
}

# The environment: AWS creates and manages the EC2 server for us
resource "aws_elastic_beanstalk_environment" "securescan_env" {
  name                = "${var.app_name}-env"
  application         = aws_elastic_beanstalk_application.securescan.name
  solution_stack_name = data.aws_elastic_beanstalk_solution_stack.docker.name

  setting {
    namespace = "aws:autoscaling:launchconfiguration"
    name      = "IamInstanceProfile"
    value     = "aws-elasticbeanstalk-ec2-role" # created earlier with the AWS CLI
  }

  setting {
    namespace = "aws:elasticbeanstalk:environment"
    name      = "EnvironmentType"
    value     = "SingleInstance"
  }

  setting {
    namespace = "aws:ec2:instances"
    name      = "InstanceTypes"
    value     = "t3.micro"
  }
}
