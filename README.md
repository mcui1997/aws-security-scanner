# AWS Security Scanner

Automated Python scanner detecting AWS security misconfigurations across S3, EC2, IAM, VPC, and RDS.

## Features

- S3 security checks (public access, encryption, versioning, logging)
- CIS AWS Foundations Benchmark mapping
- Severity ratings and remediation guidance

## Installation

```bash
pip install -r requirements.txt
aws configure  # Set up AWS credentials
```

## Usage

```bash
python run_scanner.py
```

## Sample Output

```
AWS SECURITY SCANNER
============================================================

✓ Connected to AWS Account: 123456789012
Found 5 S3 buckets

⚠️  my-bucket: Public access detected! (CRITICAL)
⚠️  my-bucket: No encryption (HIGH)

SCAN COMPLETE - Found 2 issues
```

## Current Status

- ✅ S3 security checks
- 🚧 EC2, IAM, VPC, RDS checks (in progress)
- 🚧 Automated remediation scripts

## Author

Michael Cui - [LinkedIn](https://www.linkedin.com/in/michaelcui1997) | [Portfolio](https://mcui1997.github.io/portfolio/)