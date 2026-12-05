import psycopg2

DB_PASSWORD = "s3cr3t-Pa55word"  # expect: py/hardcoded-secret
STRIPE_API_KEY = "sk_live_51HxQ2aLkd8"  # expect: py/hardcoded-secret


class Client:
    def __init__(self):
        self.auth_token = "ghp_9f8e7d6c5b4a3"  # expect: py/hardcoded-secret


def connect():
    return psycopg2.connect(host="db", user="app", password="hunter22!")  # expect: py/hardcoded-secret


SETTINGS = {"client_secret": "a8f5f167f44f4964e6c998dee827110c"}  # expect: py/hardcoded-secret
