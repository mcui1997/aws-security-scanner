"""
AWS Client Handler - Manages AWS connections
"""

import boto3
from botocore.exceptions import ClientError, NoCredentialsError
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class AWSClient:
    """Manages AWS service connections"""
    
    def __init__(self, profile='default', region='us-east-1'):
        self.profile = profile
        self.region = region
        self.session = None
        self.account_id = None
        
        self._connect()
    
    def _connect(self):
        """Connect to AWS and verify credentials"""
        try:
            self.session = boto3.Session(
                profile_name=self.profile,
                region_name=self.region
            )
            
            # Verify credentials work
            sts = self.session.client('sts')
            identity = sts.get_caller_identity()
            self.account_id = identity['Account']
            
            logger.info(f"✓ Connected to AWS Account: {self.account_id}")
            logger.info(f"✓ Region: {self.region}")
            
        except NoCredentialsError:
            logger.error("❌ AWS credentials not found. Run 'aws configure'")
            raise
        except ClientError as e:
            logger.error(f"❌ Failed to connect: {e}")
            raise
    
    def get_client(self, service):
        """Get AWS service client (s3, ec2, iam, etc.)"""
        return self.session.client(service, region_name=self.region)