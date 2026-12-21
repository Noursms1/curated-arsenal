# -*- coding: utf-8 -*-
"""A tool that could not run the check, and says so on stderr."""
import sys

print("the check could not reach the target", file=sys.stderr)
sys.exit(3)
