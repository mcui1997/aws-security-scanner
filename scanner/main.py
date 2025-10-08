"""
AWS Security Scanner - Main Entry Point
"""

import logging
from aws_client import AWSClient
from s3_checks import S3SecurityChecker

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
    
    try:
        # Connect to AWS
        logger.info("Connecting to AWS...")
        aws_client = AWSClient()
        
        # Run S3 checks
        logger.info("\n--- S3 Security Checks ---")
        s3_checker = S3SecurityChecker(aws_client)
        findings = s3_checker.check_all_buckets()
        
        # Display results
        print("\n" + "="*60)
        print(f"SCAN COMPLETE - Found {len(findings)} issues")
        print("="*60 + "\n")
        
        if findings:
            for i, finding in enumerate(findings, 1):
                print(f"\n[{i}] {finding['severity']} - {finding['issue']}")
                print(f"    Resource: {finding['resource']}")
                print(f"    Description: {finding['description']}")
                print(f"    CIS Control: {finding['cis_control']}")
        else:
            print("✓ No security issues found!")
        
    except Exception as e:
        logger.error(f"Scanner failed: {e}")
        return 1
    
    return 0


if __name__ == "__main__":
    exit(main())