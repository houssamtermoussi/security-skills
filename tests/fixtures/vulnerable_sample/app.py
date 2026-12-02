"""Intentionally insecure web-app sample for scanner smoke tests."""

import hashlib
import pickle
import subprocess

import requests
from flask import Flask, redirect, request

DEBUG = True
SECRET_KEY = "hardcoded-django-secret-key-do-not-use"
password = "SuperSecret123"
API_KEY = "sk_live_example_should_trigger"

CORS_ALLOW_ALL_ORIGINS = True
SESSION_COOKIE_SECURE = False
SESSION_COOKIE_HTTPONLY = False
SECURE_SSL_REDIRECT = False

app = Flask(__name__)
app.secret_key = "tiny"
app.debug = True


@app.route("/login")
def login():
    # Open redirect: next comes from the query string
    return redirect(request.args.get("next", "/"))


@app.route("/proxy")
def proxy():
    # SSRF smell: fetch user-controlled URL
    target = request.args.get("url")
    return requests.get(target).text


@app.route("/search")
def search():
    q = request.args.get("q", "")
    # SQL built with formatting
    cursor = None
    cursor.execute(f"SELECT * FROM users WHERE name = '{q}'")
    return q


@app.route("/upload", methods=["POST"])
def upload():
    f = request.FILES["file"]
    f.save(f.filename)
    return "ok"


def run(cmd: str) -> None:
    subprocess.run(cmd, shell=True)


def load_user(data: bytes):
    return pickle.loads(data)


def weak_hash(value: str) -> str:
    return hashlib.md5(value.encode()).hexdigest()


def dynamic(code: str):
    return eval(code)
