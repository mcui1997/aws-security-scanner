"""
Report Generator - Saves scan findings to files
"""

import json
import os
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


class Reporter:
    """Generates and saves security scan reports"""
    
    def __init__(self, output_dir='reports'):
        self.output_dir = output_dir
        self._ensure_output_dir()
    
    def _ensure_output_dir(self):
        """Create output directory if it doesn't exist"""
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)
            logger.info(f"Created output directory: {self.output_dir}")
    
    def generate_report(self, findings, account_id):
        """Generate and save JSON report"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"aws_security_scan_{timestamp}.json"
        filepath = os.path.join(self.output_dir, filename)
        
        # Build report structure
        report = {
            'scan_metadata': {
                'timestamp': datetime.now().isoformat(),
                'account_id': account_id,
                'total_findings': len(findings),
                'severity_breakdown': self._get_severity_counts(findings)
            },
            'findings': findings
        }
        
        # Save to JSON
        try:
            with open(filepath, 'w') as f:
                json.dump(report, f, indent=2, default=str)
            
            logger.info(f"✓ Report saved to: {filepath}")
            return filepath
            
        except Exception as e:
            logger.error(f"Failed to save report: {e}")
            return None
    
    def _get_severity_counts(self, findings):
        """Count findings by severity level"""
        counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        
        for finding in findings:
            severity = finding.get('severity', 'LOW')
            counts[severity] = counts.get(severity, 0) + 1
        
        return counts
    
    def print_summary(self, findings):
        """Print a summary of findings to console"""
        if not findings:
            print("\n✓ No security issues found!")
            return
        
        severity_counts = self._get_severity_counts(findings)
        
        print("\n" + "="*60)
        print("SUMMARY")
        print("="*60)
        print(f"Total Issues: {len(findings)}")
        print(f"  CRITICAL: {severity_counts['CRITICAL']}")
        print(f"  HIGH:     {severity_counts['HIGH']}")
        print(f"  MEDIUM:   {severity_counts['MEDIUM']}")
        print(f"  LOW:      {severity_counts['LOW']}")
        print("="*60 + "\n")