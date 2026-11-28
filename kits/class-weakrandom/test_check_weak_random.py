import os
import sys
import tempfile
import unittest
from unittest.mock import patch

# Add the current directory to Python path so we can import check_weak_random
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from check_weak_random import check_weak_random

class TestCheckWeakRandom(unittest.TestCase):
    
    def test_insecure_patterns_found(self):
        # Create a temporary file with insecure random usage
        test_content = """
import random

x = random.randint(1, 10)
y = random.random()
z = random.choice(['a', 'b', 'c'])
"""
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write(test_content)
            temp_file = f.name
        
        try:
            result = check_weak_random(temp_file)
            self.assertTrue(len(result) > 0)
            self.assertIn('random.randint(', result)
            self.assertIn('random.random(', result)
            self.assertIn('random.choice(', result)
        finally:
            os.unlink(temp_file)
    
    def test_no_insecure_patterns(self):
        # Create a temporary file with secure random usage
        test_content = """
import secrets

x = secrets.randbelow(10)
y = secrets.token_hex(16)
"""
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write(test_content)
            temp_file = f.name
        
        try:
            result = check_weak_random(temp_file)
            self.assertEqual(len(result), 0)
        finally:
            os.unlink(temp_file)

if __name__ == '__main__':
    unittest.main()