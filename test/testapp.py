from flask import Flask, request, Response

app = Flask(__name__)

API_KEY_LEAK = "AKIAABCDEFGHIJKLMNOP"  # fake AWS-style key for test detection

@app.route("/")
def home():
    return f"""
    <html><head><meta name="generator" content="TestCMS 1.0"></head>
    <body>
    <h1>Welcome</h1>
    <a href="/search">Search</a>
    <script src="/static/app.js"></script>
    </body></html>
    """

@app.route("/search", methods=["GET", "POST"])
def search():
    q = request.values.get("q", "")
    # intentionally vulnerable: reflects input unescaped (XSS)
    return f"<html><body><form method='GET' action='/search'><input name='q'></form>Results for: {q}</body></html>"

@app.route("/artist")
def artist():
    artist_id = request.args.get("id", "")
    if "'" in artist_id:
        return "Error: You have an error in your SQL syntax near '" + artist_id + "'", 500
    return f"Artist page for id {artist_id}"

@app.route("/static/app.js")
def app_js():
    js = f"var apiKey = '{API_KEY_LEAK}'; console.log('loaded');"
    return Response(js, mimetype="application/javascript")

@app.route("/.env")
def env_file():
    return "DB_PASSWORD=supersecret123", 200

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5055)
