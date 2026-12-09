import random
import string
from random import choice


def make_reset_token():
    return "".join(choice(string.ascii_letters) for _ in range(32))  # expect: py/insecure-random


session_id = random.getrandbits(64)  # expect: py/insecure-random
