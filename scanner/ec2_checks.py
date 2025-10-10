"""
EC2 Security Checks
"""

from botocore.exceptions import ClientError
import logging

logger = logging.getLogger(__name__)


class EC2SecurityChecker:
    """Performs security checks on EC2 instances and security groups"""
    
    def __init__(self, aws_client):
        self.aws_client = aws_client
        self.ec2_client = aws_client.get_client('ec2')
        self.findings = []
    
    def check_all(self):
        """Run all EC2 security checks"""
        logger.info("Starting EC2 security scan...")
        
        self.check_public_instances()
        self.check_security_groups()
        self.check_imdsv2()
        
        return self.findings
    
    def check_public_instances(self):
        """Check for EC2 instances with public IP addresses"""
        try:
            response = self.ec2_client.describe_instances()
            
            instance_count = 0
            for reservation in response['Reservations']:
                for instance in reservation['Instances']:
                    instance_count += 1
                    instance_id = instance['InstanceId']
                    public_ip = instance.get('PublicIpAddress')
                    
                    if public_ip:
                        self.findings.append({
                            'service': 'EC2',
                            'resource': instance_id,
                            'issue': 'Public Instance',
                            'severity': 'HIGH',
                            'description': f'Instance {instance_id} has public IP: {public_ip}',
                            'cis_control': '5.1'
                        })
                        logger.warning(f"⚠️  {instance_id}: Public IP detected ({public_ip})")
            
            logger.info(f"Scanned {instance_count} EC2 instances")
            
        except ClientError as e:
            logger.error(f"Error checking EC2 instances: {e}")
    
    def check_security_groups(self):
        """Check for overly permissive security group rules"""
        try:
            response = self.ec2_client.describe_security_groups()
            security_groups = response.get('SecurityGroups', [])
            
            for sg in security_groups:
                sg_id = sg['GroupId']
                sg_name = sg['GroupName']
                
                # Check inbound rules
                for rule in sg.get('IpPermissions', []):
                    for ip_range in rule.get('IpRanges', []):
                        cidr = ip_range.get('CidrIp')
                        
                        if cidr == '0.0.0.0/0':
                            from_port = rule.get('FromPort', 'All')
                            to_port = rule.get('ToPort', 'All')
                            protocol = rule.get('IpProtocol', 'All')
                            
                            # Critical if SSH or RDP open to world
                            severity = 'CRITICAL' if from_port in [22, 3389] else 'HIGH'
                            
                            self.findings.append({
                                'service': 'EC2',
                                'resource': f"{sg_id} ({sg_name})",
                                'issue': 'Overly Permissive Security Group',
                                'severity': severity,
                                'description': f'Security group allows {protocol} port {from_port}-{to_port} from 0.0.0.0/0',
                                'cis_control': '5.2'
                            })
                            logger.warning(f"⚠️  {sg_id}: Open to internet on port {from_port}")
            
            logger.info(f"Scanned {len(security_groups)} security groups")
            
        except ClientError as e:
            logger.error(f"Error checking security groups: {e}")
    
    def check_imdsv2(self):
        """Check if instances enforce IMDSv2 (metadata service v2)"""
        try:
            response = self.ec2_client.describe_instances()
            
            for reservation in response['Reservations']:
                for instance in reservation['Instances']:
                    instance_id = instance['InstanceId']
                    metadata_options = instance.get('MetadataOptions', {})
                    http_tokens = metadata_options.get('HttpTokens', 'optional')
                    
                    if http_tokens != 'required':
                        self.findings.append({
                            'service': 'EC2',
                            'resource': instance_id,
                            'issue': 'IMDSv2 Not Required',
                            'severity': 'MEDIUM',
                            'description': f'Instance {instance_id} does not require IMDSv2',
                            'cis_control': '5.6'
                        })
                        logger.warning(f"⚠️  {instance_id}: IMDSv2 not enforced")
            
        except ClientError as e:
            logger.error(f"Error checking IMDSv2: {e}")