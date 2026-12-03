@echo off
REM Deploys the newest Docker Hub image to AWS Elastic Beanstalk.
REM Run this from the project folder after Jenkins has pushed the image.

set VERSION=v%RANDOM%%RANDOM%
set BUCKET=securescan-deploy-545788340812

powershell Compress-Archive -Path Dockerrun.aws.json -DestinationPath app.zip -Force
aws s3 mb s3://%BUCKET% 2>nul
aws s3 cp app.zip s3://%BUCKET%/app-%VERSION%.zip
aws elasticbeanstalk create-application-version --application-name securescan --version-label %VERSION% --source-bundle S3Bucket=%BUCKET%,S3Key=app-%VERSION%.zip
aws elasticbeanstalk update-environment --environment-name securescan-env --version-label %VERSION%

echo.
echo Deploy started. Wait 2-3 minutes, then open the website URL.
