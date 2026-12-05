import requests

API = "https://api.example.com"


def user(user_id):
    return requests.get(f"https://api.example.com/users/{user_id}")


def health():
    return requests.get(API + "/health")
