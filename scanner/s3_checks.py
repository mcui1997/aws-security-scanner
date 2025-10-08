"""
S3 Security Checks
"""

from botocore.exceptions import ClientError
import logging

logger = logging.getLogger(__name__)


class S3SecurityChecker:
    """Performs security checks on S3 buckets"""
    
    def __init__(self, aws_client):
        self.aws_client = aws_client
        self.s3_client = aws_client.get_client('s3')
        self.findings = []
    
    def check_all_buckets(self):
        """Run all security checks on all S3 buckets"""
        logger.info("Starting S3 security scan...")
        
        try:
            response = self.s3_client.list_buckets()
            buckets = response.get('Buckets', [])
            logger.info(f"Found {len(buckets)} S3 buckets")
            
            for bucket in buckets:
                bucket_name = bucket['Name']
                logger.info(f"Scanning bucket: {bucket_name}")
                
                self.check_public_access(bucket_name)
                self.check_encryption(bucket_name)
                self.check_versioning(bucket_name)
                self.check_logging(bucket_name)
            
            return self.findings
            
        except ClientError as e:
            logger.error(f"Error listing buckets: {e}")
            return self.findings
    
    def check_public_access(self, bucket_name):
        """Check if bucket allows public access"""
        try:
            acl = self.s3_client.get_bucket_acl(Bucket=bucket_name)
            
            for grant in acl.get('Grants', []):
                grantee = grant.get('Grantee', {})
                if grantee.get('Type') == 'Group':
                    uri = grantee.get('URI', '')
                    if 'AllUsers' in uri or 'AuthenticatedUsers' in uri:
                        self.findings.append({
                            'service': 'S3',
                            'resource': bucket_name,
                            'issue': 'Public Access Enabled',
                            'severity': 'CRITICAL',
                            'description': f'Bucket {bucket_name} grants access to {uri}',
                            'cis_control': '2.1.5'
                        })
                        logger.warning(f"⚠️  {bucket_name}: Public access detected!")
                        
        except ClientError as e:
            logger.error(f"Error checking ACL for {bucket_name}: {e}")
    
    def check_encryption(self, bucket_name):
        """Check if bucket has encryption enabled"""
        try:
            self.s3_client.get_bucket_encryption(Bucket=bucket_name)
            logger.info(f"✓ {bucket_name}: Encryption enabled")
            
        except ClientError as e:
            if e.response['Error']['Code'] == 'ServerSideEncryptionConfigurationNotFoundError':
                self.findings.append({
                    'service': 'S3',
                    'resource': bucket_name,
                    'issue': 'Encryption Not Enabled',
                    'severity': 'HIGH',
                    'description': f'Bucket {bucket_name} does not have default encryption',
                    'cis_control': '2.1.1'
                })
                logger.warning(f"⚠️  {bucket_name}: No encryption")
    
    def check_versioning(self, bucket_name):
        """Check if bucket has versioning enabled"""
        try:
            response = self.s3_client.get_bucket_versioning(Bucket=bucket_name)
            status = response.get('Status', 'Disabled')
            
            if status != 'Enabled':
                self.findings.append({
                    'service': 'S3',
                    'resource': bucket_name,
                    'issue': 'Versioning Not Enabled',
                    'severity': 'MEDIUM',
                    'description': f'Bucket {bucket_name} does not have versioning enabled',
                    'cis_control': '2.1.3'
                })
                logger.warning(f"⚠️  {bucket_name}: Versioning disabled")
                
        except ClientError as e:
            logger.error(f"Error checking versioning for {bucket_name}: {e}")
    
    def check_logging(self, bucket_name):
        """Check if bucket has access logging enabled"""
        try:
            self.s3_client.get_bucket_logging(Bucket=bucket_name)
            logging_config = self.s3_client.get_bucket_logging(Bucket=bucket_name)
            
            if 'LoggingEnabled' not in logging_config:
                self.findings.append({
                    'service': 'S3',
                    'resource': bucket_name,
                    'issue': 'Access Logging Not Enabled',
                    'severity': 'MEDIUM',
                    'description': f'Bucket {bucket_name} does not have access logging',
                    'cis_control': '2.1.4'
                })
                logger.warning(f"⚠️  {bucket_name}: No access logging")
                
        except ClientError as e:
            logger.error(f"Error checking logging for {bucket_name}: {e}")