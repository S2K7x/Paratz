"""Source of a small Flask shop. Parsed by the tests, never imported or run.

It sits in a folder that is no package, so that test discovery skips it.
``fixtures/whitebox_app.py`` is the live application it describes. Its home page
links to ``/item`` only, so a crawl learns nothing about the other routes.
"""

import os

from flask import Flask, request

from . import api
from .reports import bp as reports_bp

API_ROOT = "/api"


def create_app():
    app = Flask(__name__)

    @app.route("/")
    def home():
        return "shop"

    @app.route("/item")
    def item():
        return request.args["id"]

    @app.route("/admin/export")
    def export():
        return "all accounts"

    @app.route(os.environ["HOOK_PATH"], methods=["POST"])
    def hook():
        return ""

    app.register_blueprint(reports_bp, url_prefix="/internal/reports")
    app.register_blueprint(api.root, url_prefix=API_ROOT)
    return app


app = create_app()
