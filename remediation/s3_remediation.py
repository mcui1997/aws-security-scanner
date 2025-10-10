"""
S3 Remediation Scripts
Automated fixes for S3 security issues using boto3
"""

import boto3
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class S3Remediator:
    """Automated remediation for S3 security issues"""
    
    def __init__(self, profile='default', region='us-east-1'):
        self.session = boto3.Session(profile_name=profile, region_name=region)
        self.s3_client = self.session.client('s3')
    
    def enable_encryption(self, bucket_name, kms_key_id=None):
        """
        Enable default encryption on S3 bucket
        
        Args:
            bucket_name: Name of the S3 bucket
            kms_key_id: Optional KMS key ID (uses AES256 if not provided)
        """
        try:
            if kms_key_id:
                encryption_config = {
                    'Rules': [{
                        'ApplyServerSideEncryptionByDefault': {
                            'SSEAlgorithm': 'aws:kms',
                            'KMSMasterKeyID': kms_key_id
                        }
                    }]
                }
            else:
                encryption_config = {
                    'Rules': [{
                        'ApplyServerSideEncryptionByDefault': {
                            'SSEAlgorithm': 'AES256'
                        }
                    }]
                }
            
            self.s3_client.put_bucket_encryption(
                Bucket=bucket_name,
                ServerSideEncryptionConfiguration=encryption_config
            )
            
            logger.info(f"✓ Enabled encryption on bucket: {bucket_name}")
            return True
            
        except Exception as e:
            logger.error(f"✗ Failed to enable encryption on {bucket_name}: {e}")
            return False
    
    def enable_versioning(self, bucket_name):
        """
        Enable versioning on S3 bucket
        
        Args:
            bucket_name: Name of the S3 bucket
        """
        try:
            self.s3_client.put_bucket_versioning(
                Bucket=bucket_name,
                VersioningConfiguration={'Status': 'Enabled'}
            )
            
            logger.info(f"✓ Enabled versioning on bucket: {bucket_name}")
            return True
            
        except Exception as e:
            logger.error(f"✗ Failed to enable versioning on {bucket_name}: {e}")
            return False
    
    def enable_logging(self, bucket_name, target_bucket, target_prefix='logs/'):
        """
        Enable access logging on S3 bucket
        
        Args:
            bucket_name: Source bucket to enable logging on
            target_bucket: Destination bucket for logs
            target_prefix: Prefix for log files
        """
        try:
            logging_config = {
                'LoggingEnabled': {
                    'TargetBucket': target_bucket,
                    'TargetPrefix': target_prefix
                }
            }
            
            self.s3_client.put_bucket_logging(
                Bucket=bucket_name,
                BucketLoggingStatus=logging_config
            )
            
            logger.info(f"✓ Enabled logging on bucket: {bucket_name}")
            return True
            
        except Exception as e:
            logger.error(f"✗ Failed to enable logging on {bucket_name}: {e}")
            return False
    
    def block_public_access(self, bucket_name):
        """
        Enable S3 Block Public Access on bucket
        
        Args:
            bucket_name: Name of the S3 bucket
        """
        try:
            self.s3_client.put_public_access_block(
                Bucket=bucket_name,
                PublicAccessBlockConfiguration={
                    'BlockPublicAcls': True,
                    'IgnorePublicAcls': True,
                    'BlockPublicPolicy': True,
                    'RestrictPublicBuckets': True
                }
            )
            
            logger.info(f"✓ Enabled Block Public Access on bucket: {bucket_name}")
            return True
            
        except Exception as e:
            logger.error(f"✗ Failed to block public access on {bucket_name}: {e}")
            return False


def main():
    """Example usage"""
    remediator = S3Remediator()
    
    # Example: Enable encryption on a bucket
    # remediator.enable_encryption('my-bucket-name')
    
    # Example: Enable versioning
    # remediator.enable_versioning('my-bucket-name')
    
    # Example: Block public access
    # remediator.block_public_access('my-bucket-name')
    
    print("S3 Remediation script ready. Edit main() to add specific buckets.")


if __name__ == "__main__":
    main()