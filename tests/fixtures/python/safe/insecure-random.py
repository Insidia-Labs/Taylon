import random
import secrets


def make_reset_token():
    return secrets.token_urlsafe(32)


delay = random.uniform(0.5, 1.5)
sample = random.sample(range(100), 10)
footprint = random.random()
