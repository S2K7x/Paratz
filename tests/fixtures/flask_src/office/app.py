"""Source of a small Flask back office. Parsed by the tests, never imported or run.

``fixtures/office_app.py`` is the live application it describes. Nothing links to
the pages under ``/admin``.
"""

from flask import Blueprint, Flask, abort, redirect, request, session

from .guard import admin_only, login_required
from .jobs import refresh_totals
from .store import db, query

app = Flask(__name__)
admin = Blueprint("admin", __name__, url_prefix="/admin")


@app.before_request
def load_user():
    # Not a check: it turns nobody away.
    request.user = session.get("user")


@app.route("/")
def home():
    return "office"


@app.route("/status")
def status():
    return "up"


@admin.route("/salaries")
@login_required
def salaries():
    # VULNERABLE (CWE-862): a login is checked, the role is not.
    return query("SELECT * FROM salaries")


@admin_only
@app.route("/admin/orders")
def orders():
    # VULNERABLE (CWE-306): the check is above the route, so Flask never applies it.
    return query("SELECT * FROM orders")


@admin.route("/audit")
@admin_only
def audit():
    # SAFE.
    return query("SELECT * FROM audit")


@admin.route("/settings", methods=["GET", "POST"])
@admin_only
def settings():
    # SAFE, and a GET changes nothing.
    if request.method == "POST":
        db.session.commit()
        return redirect("/admin/settings")
    return query("SELECT * FROM settings")


@admin.route("/totals")
@admin_only
def totals():
    # Changes data on GET, but only in a function it calls.
    refresh_totals()
    return query("SELECT * FROM totals")


@admin.route("/users/<int:user_id>")
def user(user_id):
    # SAFE: checked in the handler.
    if session.get("role") != "admin":
        abort(404)
    return query("SELECT * FROM users WHERE id = ?", user_id)


app.register_blueprint(admin)
