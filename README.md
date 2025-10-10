# AWS Security Scanner

Automated Python scanner detecting AWS security misconfigurations across S3, EC2, IAM, VPC, and RDS. Identifies exposed resources, overprivileged roles, missing encryption, and compliance violations mapped to CIS AWS Foundations Benchmark.

## Features

### Security Checks
- **S3**: Public access, encryption, versioning, logging
- **EC2**: Public instances, overly permissive security groups, IMDSv2 enforcement
- **IAM**: Password policy, root MFA, unused credentials and old access keys

### Compliance & Reporting
- CIS AWS Foundations Benchmark mapping
- Severity ratings (Critical, High, Medium, Low)
- JSON report generation with timestamps
- Detailed findings with remediation guidance

### Automated Remediation
- **Boto3 scripts**: Python-based fixes for immediate remediation
- **Terraform templates**: Infrastructure as Code for reproducible security configurations

## Installation

```bash
pip install -r requirements.txt
aws configure  # Set up AWS credentials
```

## Usage

```bash
python run_scanner.py
```

The scanner will:
1. Connect to your AWS account
2. Scan S3, EC2, and IAM for security issues
3. Display findings grouped by severity
4. Save detailed JSON report to `reports/` directory

## Sample Output

```
AWS SECURITY SCANNER
============================================================

✓ Connected to AWS Account: 123456789012

--- S3 Security Checks ---
Found 3 S3 buckets
⚠️  my-bucket: Public access detected!
⚠️  my-bucket: No encryption

--- EC2 Security Checks ---
⚠️  sg-abc123: Open to internet on port 22

--- IAM Security Checks ---
⚠️  Root account MFA not enabled

============================================================
SCAN COMPLETE - Found 4 issues
============================================================

CRITICAL: 2 | HIGH: 1 | MEDIUM: 1

[1] CRITICAL - Public Access Enabled
    Service: S3
    Resource: my-bucket
    Description: Bucket grants access to AllUsers
    CIS Control: 2.1.5

📄 Full report saved to: reports/aws_security_scan_20241010_143022.json
```

## Remediation

### Using boto3 (Python)
```bash
cd remediation
python s3_remediation.py
```

Edit the script to specify buckets and run automated fixes:
- Enable encryption
- Enable versioning  
- Block public access
- Enable access logging

### Using Terraform
```bash
cd remediation
terraform init
terraform plan
terraform apply
```

Modify `s3_remediation.tf` with your bucket names to apply security controls via Infrastructure as Code.

## Project Structure

```
aws-security-scanner/
├── scanner/
│   ├── aws_client.py       # AWS connection handler
│   ├── s3_checks.py        # S3 security checks
│   ├── ec2_checks.py       # EC2 security checks
│   ├── iam_checks.py       # IAM security checks
│   ├── reporter.py         # Report generation
│   └── main.py             # Main scanner logic
├── remediation/
│   ├── s3_remediation.py   # Boto3 fix scripts
│   └── s3_remediation.tf   # Terraform templates
├── reports/                # JSON output directory
├── run_scanner.py          # Entry point
└── README.md
```

## Roadmap

- [x] S3 security checks
- [x] EC2 security checks
- [x] IAM security checks
- [x] JSON report generation
- [x] Boto3 remediation scripts
- [x] Terraform remediation templates
- [ ] VPC checks (flow logs, NACLs)
- [ ] RDS checks (encryption, backups, public access)
- [ ] Multi-region scanning
- [ ] HTML report generation

## Author

Michael Cui - [LinkedIn](https://www.linkedin.com/in/michaelcui1997) | [Portfolio](https://mcui1997.github.io/portfolio/)