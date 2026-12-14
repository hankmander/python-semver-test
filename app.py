"""Deliberately vulnerable Flask app for testing Semgrep and other scanners.

DO NOT deploy this or expose it to a network. Every endpoint is insecure on purpose.
"""
import hashlib
import pickle
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, redirect, render_template_string, request

app = Flask(__name__)

# Hardcoded secrets
app.secret_key = "super-secret-key-123"
DB_PASSWORD = "admin123"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

DB_PATH = "test.db"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT, password TEXT)"
    )
    return conn


@app.route("/")
def index():
    return "Vulnerable test app"


# SQL injection
@app.route("/user")
def user():
    name = request.args.get("name", "")
    conn = get_db()
    rows = conn.execute("SELECT id, name FROM users WHERE name = '" + name + "'").fetchall()
    return str(rows)


# Command injection
@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    return subprocess.check_output("ping -c 1 " + host, shell=True)


# Server-side template injection / XSS
@app.route("/hello")
def hello():
    name = request.args.get("name", "world")
    return render_template_string("<h1>Hello " + name + "</h1>")


# Insecure deserialization (pickle)
@app.route("/load", methods=["POST"])
def load():
    return str(pickle.loads(request.data))


# Unsafe YAML load (reachable use of vulnerable PyYAML)
@app.route("/yaml", methods=["POST"])
def parse_yaml():
    return str(yaml.load(request.data))


# Path traversal
@app.route("/read")
def read_file():
    filename = request.args.get("file", "")
    with open("files/" + filename) as f:
        return f.read()


# SSRF + disabled TLS verification
@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    return requests.get(url, verify=False).text


# Open redirect
@app.route("/go")
def go():
    return redirect(request.args.get("next", "/"))


# Code injection
@app.route("/calc")
def calc():
    return str(eval(request.args.get("expr", "1+1")))


# Weak password hashing
@app.route("/register", methods=["POST"])
def register():
    name = request.form["name"]
    password = hashlib.md5(request.form["password"].encode()).hexdigest()
    conn = get_db()
    conn.execute("INSERT INTO users (name, password) VALUES ('%s', '%s')" % (name, password))
    conn.commit()
    return "ok"


if __name__ == "__main__":
    # Debug mode on, bound to all interfaces
    app.run(host="0.0.0.0", debug=True)
