"""Report pages that nothing links to."""

from flask import Blueprint, request

from .db import query

bp = Blueprint("reports", __name__, url_prefix="/replaced-on-registration")


@bp.get("/search")
def search():
    # VULNERABLE (CWE-89): 'q' is concatenated into the statement.
    year = request.args["year"]
    return query(
        f"SELECT title FROM reports WHERE year = 2024 AND title = '{request.args.get('q', 'sales')}'",
        year,
    )


@bp.get("/find")
def find():
    # SAFE: the same search with a bound parameter.
    year = request.args["year"]
    return query("SELECT title FROM reports WHERE title = ?", year, request.args.get("q", "sales"))


@bp.route("/<int:report_id>/purge")
def purge(report_id):
    return query("DELETE FROM reports WHERE id = ?", report_id)


@bp.route("/archive", methods=["GET"])
def wipe_archive_and_reset():
    return query("DELETE FROM archive")
