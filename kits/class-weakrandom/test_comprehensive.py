import random
import secrets

# Test various insecure random patterns
def test_insecure():
    # These should be detected
    x = random.randint(1, 10)
    y = random.random()
    z = random.uniform(1.0, 10.0)
    a = random.choice(['a', 'b', 'c'])
    b = random.shuffle([1, 2, 3])
    c = random.sample([1, 2, 3, 4, 5], 2)
    d = random.randrange(10)
    e = random.triangular(1.0, 2.0, 3.0)
    f = random.betavariate(1.0, 2.0)
    g = random.expovariate(1.0)
    h = random.gammavariate(1.0, 2.0)
    i = random.gauss(0.0, 1.0)
    j = random.lognormvariate(0.0, 1.0)
    k = random.normalvariate(0.0, 1.0)
    l = random.vonmisesvariate(0.0, 1.0)
    m = random.weibull(1.0, 2.0)
    
    # This should also be detected
    n = rand()  # This is a common pattern

# Test secure patterns (should NOT be detected)
def test_secure():
    x = secrets.randbelow(10)
    y = secrets.token_hex(16)
    z = secrets.token_urlsafe(16)