"""
webapp - the web version of the digital signature simulation.

Run:  python -m webapp          then open http://localhost:5000
"""

import os

from flask import Flask, jsonify, send_from_directory

from . import api, auth
from .db import close_db, init_db

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(HERE, "static")          # the built frontend (npm run build)

CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'")


def create_app(config=None):
    app = Flask(__name__, static_folder=None)
    app.config.update(
        DATABASE=os.path.join(os.path.dirname(HERE), "instance", "webapp.db"),
        MAX_CONTENT_LENGTH=64 * 1024,            # no huge request bodies
    )
    if config:
        app.config.update(config)
    os.makedirs(os.path.dirname(app.config["DATABASE"]), exist_ok=True)
    init_db(app.config["DATABASE"])

    app.register_blueprint(auth.bp)
    app.register_blueprint(api.bp)
    app.teardown_appcontext(close_db)

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if resp.mimetype == "application/json":
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.errorhandler(404)
    def not_found(_e):
        return jsonify({"error": "not found"}), 404

    @app.errorhandler(405)
    def bad_method(_e):
        return jsonify({"error": "method not allowed"}), 405

    @app.errorhandler(413)
    def too_large(_e):
        return jsonify({"error": "request too large"}), 413

    # The React app. Any non-API path returns index.html (client-side routing).
    @app.get("/", defaults={"path": ""})
    @app.get("/<path:path>")
    def frontend(path):
        if path.startswith("api/"):
            return not_found(None)
        if path and os.path.isfile(os.path.join(STATIC, path)):
            return send_from_directory(STATIC, path)
        if not os.path.isfile(os.path.join(STATIC, "index.html")):
            return ("Frontend not built. Run:  cd frontend && npm install && npm run build", 503,
                    {"Content-Type": "text/plain"})
        return send_from_directory(STATIC, "index.html")

    return app
