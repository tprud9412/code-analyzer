import json, sys
sys.argv = ["x", "cve2"]
import importlib.util
spec = importlib.util.spec_from_file_location("c", "cve2_collect.py")
