import random

# This line has multiple weak RNG calls that could potentially overlap
def test_function():
    return random.randint(1, 10) + random.random() + random.choice([1,2,3])