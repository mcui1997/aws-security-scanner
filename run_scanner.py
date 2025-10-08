#!/usr/bin/env python3
"""
AWS Security Scanner Runner
Usage: python run_scanner.py
"""

import sys
import os

# Add scanner directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'scanner'))

from scanner.main import main

if __name__ == "__main__":
    sys.exit(main())