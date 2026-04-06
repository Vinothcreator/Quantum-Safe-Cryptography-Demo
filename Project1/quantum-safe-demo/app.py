from flask import Flask, render_template, jsonify
from crypto.kyber import run_kyber
from crypto.rsa_crypto import run_rsa
from crypto.ecdsa_crypto import run_ecdsa

app = Flask(__name__)

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/run/<algo>")
def run_algo(algo):
    try:
        if algo == "kyber":
            result = run_kyber()
        elif algo == "rsa":
            result = run_rsa()
        elif algo == "ecdsa":
            result = run_ecdsa()
        else:
            return jsonify({"error": "Unknown algorithm"}), 400
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/run/all")
def run_all():
    results = {}
    for algo, fn in [("kyber", run_kyber), ("rsa", run_rsa), ("ecdsa", run_ecdsa)]:
        try:
            results[algo] = fn()
        except Exception as e:
            results[algo] = {"error": str(e)}
    return jsonify(results)

if __name__ == "__main__":
    import os
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
