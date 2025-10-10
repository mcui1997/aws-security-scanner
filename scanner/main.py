"""
AWS Security Scanner - Main Entry Point
"""

import logging
from aws_client import AWSClient
from s3_checks import S3SecurityChecker
from ec2_checks import EC2SecurityChecker
from iam_checks import IAMSecurityChecker
from reporter import Reporter

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def main():
    """Main scanner function"""
    print("\n" + "="*60)
    print("AWS SECURITY SCANNER")
    print("="*60 + "\n")
    
    all_findings = []
    
    try:
        # Connect to AWS
        logger.info("Connecting to AWS...")
        aws_client = AWSClient()
        
        # Run S3 checks
        logger.info("\n--- S3 Security Checks ---")
        s3_checker = S3SecurityChecker(aws_client)
        s3_findings = s3_checker.check_all_buckets()
        all_findings.extend(s3_findings)
        
        # Run EC2 checks
        logger.info("\n--- EC2 Security Checks ---")
        ec2_checker = EC2SecurityChecker(aws_client)
        ec2_findings = ec2_checker.check_all()
        all_findings.extend(ec2_findings)
        
        # Run IAM checks
        logger.info("\n--- IAM Security Checks ---")
        iam_checker = IAMSecurityChecker(aws_client)
        iam_findings = iam_checker.check_all()
        all_findings.extend(iam_findings)
        
        # Generate report
        reporter = Reporter()
        
        print("\n" + "="*60)
        print(f"SCAN COMPLETE - Found {len(all_findings)} issues")
        print("="*60 + "\n")
        
        if all_findings:
            # Group by severity
            critical = [f for f in all_findings if f['severity'] == 'CRITICAL']
            high = [f for f in all_findings if f['severity'] == 'HIGH']
            medium = [f for f in all_findings if f['severity'] == 'MEDIUM']
            
            print(f"CRITICAL: {len(critical)} | HIGH: {len(high)} | MEDIUM: {len(medium)}\n")
            
            for i, finding in enumerate(all_findings, 1):
                print(f"\n[{i}] {finding['severity']} - {finding['issue']}")
                print(f"    Service: {finding['service']}")
                print(f"    Resource: {finding['resource']}")
                print(f"    Description: {finding['description']}")
                print(f"    CIS Control: {finding['cis_control']}")
        else:
            print("✓ No security issues found!")
        
        # Save report to file
        report_file = reporter.generate_report(all_findings, aws_client.account_id)
        if report_file:
            print(f"\n📄 Full report saved to: {report_file}")
        
    except Exception as e:
        logger.error(f"Scanner failed: {e}")
        return 1
    
    return 0


if __name__ == "__main__":
    exit(main())