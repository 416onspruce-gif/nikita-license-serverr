from flask import Flask, request, jsonify
import time, json, os

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "keys.json")
LOG_FILE = os.path.join(BASE_DIR, "logs.txt")

def load_keys():
    print("Loading keys from:", DB_FILE)
    if not os.path.isfile(DB_FILE):
        print("❌ keys.json not found as file")
        return {}
    with open(DB_FILE, "r") as f:
        data = json.load(f)
        print("✅ Loaded keys:", len(data))
        return data

def save_keys(data):
    with open(DB_FILE, "w") as f:
        json.dump(data, f, indent=2)

KEYS = load_keys()

def log(ip, key, status):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, "a") as f:
        f.write(f"[{ts}] IP={ip} KEY={key[:6]}... STATUS={status}\n")

@app.route("/verify", methods=["POST"])
def verify():
    data = request.get_json(force=True)
    key = data.get("key")
    hwid = data.get("hwid")
    ip = request.remote_addr

    if key not in KEYS:
        log(ip, key or "", "INVALID")
        return jsonify(status="invalid")

    entry = KEYS[key]
    exp = entry["exp"]

    if exp and time.time() > exp:
        log(ip, key, "EXPIRED")
        return jsonify(status="expired")

    if entry["hwid"] is None:
        entry["hwid"] = hwid
        save_keys(KEYS)
        log(ip, key, "BOUND")
        return jsonify(status="valid")

    if entry["hwid"] != hwid:
        log(ip, key, "HWID_MISMATCH")
        return jsonify(status="hwid_mismatch")

    log(ip, key, "VALID")
    return jsonify(status="valid")

if __name__ == "__main__":
    print("Server starting…")
    print("Working dir:", BASE_DIR)
    print(f"Keys loaded: {len(KEYS)}")
    app.run(host="0.0.0.0", port=5000)
