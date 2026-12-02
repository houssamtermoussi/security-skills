"""Intentionally insecure sample for scanner smoke tests."""

import hashlib
import pickle
import subprocess

DEBUG = True
SECRET_KEY = "hardcoded-django-secret-key-do-not-use"
password = "SuperSecret123"
API_KEY = "sk_live_example_should_trigger"

CORS_ALLOW_ALL_ORIGINS = True


def run(cmd: str) -> None:
    subprocess.run(cmd, shell=True)


def load_user(data: bytes):
    return pickle.loads(data)


def weak_hash(value: str) -> str:
    return hashlib.md5(value.encode()).hexdigest()


def dynamic(code: str):
    return eval(code)
