output "website_url" {
  value       = aws_elastic_beanstalk_environment.securescan_env.cname
  description = "Public address of SecureScan"
}
