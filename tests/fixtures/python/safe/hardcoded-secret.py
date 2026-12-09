import os

DB_PASSWORD = os.environ["DB_PASSWORD"]
PASSWORD_FIELD = "password"
API_KEY_HEADER = "X-Api-Key"
TOKEN_URL = "https://auth.example.com/oauth/token"
SECRET_KEY = "<set me in production>"
api_key = ""
password_env = "DB_PASSWORD"


def connect(password=None):
    return password or os.getenv("DB_PASSWORD")


LOCAL_API_KEY = "not-needed"
TOOL_NAMES = {"grant_expert_credential": "grant_credential"}
test_password = "fake-password-123"
tokenizer = "bert-base-uncased-v2"
token_count = 4096
