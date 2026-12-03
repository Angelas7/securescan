pipeline {
    agent any

    environment {
        IMAGE = 'angela005/securescan'
    }

    stages {
        // Jenkins pulls the code from GitHub automatically before stage 1

        stage('Build Docker Image') {
            steps {
                bat 'docker build -t %IMAGE%:latest -t %IMAGE%:%BUILD_NUMBER% .'
            }
        }

        // DevSecOps: scan the image for known vulnerabilities (report only)
        stage('Security Scan (Trivy)') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    bat 'docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:latest image --severity HIGH,CRITICAL --exit-code 0 %IMAGE%:latest'
                }
            }
        }

        stage('Push to Docker Hub') {
            steps {
                bat 'docker push %IMAGE%:latest'
                bat 'docker push %IMAGE%:%BUILD_NUMBER%'
            }
        }

        stage('Deploy to Kubernetes') {
            steps {
                bat 'kubectl apply -f k8s/'
                // The image tag is always "latest", so force Kubernetes to pull the new one
                bat 'kubectl rollout restart deployment/securescan'
                bat 'kubectl rollout status deployment/securescan'
            }
        }
    }

    post {
        success { echo 'SUCCESS - SecureScan deployed' }
        failure { echo 'FAILED - check the logs above' }
    }
}
