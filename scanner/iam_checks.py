"""
IAM Security Checks
"""

from botocore.exceptions import ClientError
from datetime import datetime, timezone
import logging

logger = logging.getLogger(__name__)


class IAMSecurityChecker:
    """Performs security checks on IAM configurations"""
    
    def __init__(self, aws_client):
        self.aws_client = aws_client
        self.iam_client = aws_client.get_client('iam')
        self.findings = []
    
    def check_all(self):
        """Run all IAM security checks"""
        logger.info("Starting IAM security scan...")
        
        self.check_password_policy()
        self.check_root_mfa()
        self.check_unused_credentials()
        
        return self.findings
    
    def check_password_policy(self):
        """Check IAM password policy requirements"""
        try:
            policy = self.iam_client.get_account_password_policy()
            policy_settings = policy.get('PasswordPolicy', {})
            
            issues = []
            
            if policy_settings.get('MinimumPasswordLength', 0) < 14:
                issues.append("Password length < 14 characters")
            
            if not policy_settings.get('RequireUppercaseCharacters', False):
                issues.append("No uppercase requirement")
            
            if not policy_settings.get('RequireLowercaseCharacters', False):
                issues.append("No lowercase requirement")
            
            if not policy_settings.get('RequireNumbers', False):
                issues.append("No number requirement")
            
            if not policy_settings.get('RequireSymbols', False):
                issues.append("No symbol requirement")
            
            if issues:
                self.findings.append({
                    'service': 'IAM',
                    'resource': 'Account Password Policy',
                    'issue': 'Weak Password Policy',
                    'severity': 'HIGH',
                    'description': f"Password policy issues: {', '.join(issues)}",
                    'cis_control': '1.5-1.11'
                })
                logger.warning(f"⚠️  Weak password policy detected")
            else:
                logger.info("✓ Password policy meets requirements")
                
        except ClientError as e:
            if e.response['Error']['Code'] == 'NoSuchEntity':
                self.findings.append({
                    'service': 'IAM',
                    'resource': 'Account Password Policy',
                    'issue': 'No Password Policy',
                    'severity': 'CRITICAL',
                    'description': 'No password policy configured for the account',
                    'cis_control': '1.5'
                })
                logger.warning(f"⚠️  No password policy configured")
            else:
                logger.error(f"Error checking password policy: {e}")
    
    def check_root_mfa(self):
        """Check if root account has MFA enabled"""
        try:
            summary = self.iam_client.get_account_summary()
            account_summary = summary.get('SummaryMap', {})
            
            root_mfa_enabled = account_summary.get('AccountMFAEnabled', 0)
            
            if root_mfa_enabled == 0:
                self.findings.append({
                    'service': 'IAM',
                    'resource': 'Root Account',
                    'issue': 'Root MFA Not Enabled',
                    'severity': 'CRITICAL',
                    'description': 'Root account does not have MFA enabled',
                    'cis_control': '1.13'
                })
                logger.warning(f"⚠️  Root account MFA not enabled")
            else:
                logger.info("✓ Root account has MFA enabled")
                
        except ClientError as e:
            logger.error(f"Error checking root MFA: {e}")
    
    def check_unused_credentials(self):
        """Check for IAM users with old/unused credentials"""
        try:
            users_response = self.iam_client.list_users()
            users = users_response.get('Users', [])
            
            for user in users:
                username = user['UserName']
                
                # Check access keys
                try:
                    keys_response = self.iam_client.list_access_keys(UserName=username)
                    access_keys = keys_response.get('AccessKeyMetadata', [])
                    
                    for key in access_keys:
                        key_id = key['AccessKeyId']
                        create_date = key['CreateDate']
                        
                        # Calculate age in days
                        age_days = (datetime.now(timezone.utc) - create_date).days
                        
                        if age_days > 90:
                            self.findings.append({
                                'service': 'IAM',
                                'resource': f"{username} ({key_id})",
                                'issue': 'Old Access Key',
                                'severity': 'MEDIUM',
                                'description': f'Access key is {age_days} days old (should rotate every 90 days)',
                                'cis_control': '1.14'
                            })
                            logger.warning(f"⚠️  {username}: Access key {age_days} days old")
                
                except ClientError:
                    pass  # User might not have access keys
            
            logger.info(f"Scanned {len(users)} IAM users")
            
        except ClientError as e:
            logger.error(f"Error checking IAM users: {e}")