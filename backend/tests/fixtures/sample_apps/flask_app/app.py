import hashlib
import os
import pickle
import subprocess
import requests
from flask import Flask, request, jsonify

app = Flask(__name__)
SECRET_KEY = "flask_hardcoded_secret_key_value"


def login_required(fn):
    return fn


def admin_required(fn):
    return fn


@app.get("/api/admin/users")
@login_required
@admin_required
def list_admin_users():
    return jsonify({"users": []})


# Missing auth decorator on privileged mutation endpoint
@app.post("/api/admin/delete")
def delete_admin_user():
    uid = request.json["user_id"]
    return jsonify({"deleted": uid})


@app.get("/api/users/<int:user_id>")
def get_user_profile(user_id: int):
    # Planted SQLi + IDOR/BOLA
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return jsonify({"query": query})


@app.post("/api/tools/diag")
def run_diag():
    host = request.json["host"]
    out = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True, text=True)
    return jsonify({"output": out.stdout})


@app.get("/api/fetch")
def proxy_fetch():
    url = request.args.get("url", "")
    resp = requests.get(url, timeout=5)
    return resp.text


@app.get("/api/download")
def download_report():
    fname = request.args.get("file", "")
    with open(os.path.join("/srv/reports", fname), "r", encoding="utf-8") as fh:
        return fh.read()


@app.post("/api/orders/checkout")
def checkout_order():
    price = request.json["price"]
    digest = hashlib.md5(str(price).encode()).hexdigest()
    return jsonify({"charged": price, "sig": digest})


@app.post("/api/import")
def import_blob():
    raw = request.data
    obj = pickle.loads(raw)
    return jsonify({"loaded": str(obj)})


if __name__ == "__main__":
    app.run(debug=True)
