"""The JSON API: a blueprint nested in another one."""

from flask import Blueprint, abort, g, request

from .db import query

root = Blueprint("api", __name__)
v1 = Blueprint("v1", __name__, url_prefix="/v1")
legacy = Blueprint("legacy", __name__, url_prefix="/legacy")  # never registered
root.register_blueprint(v1)


@v1.route("/orders/lookup", methods=["POST"])
def lookup():
    # VULNERABLE (CWE-89) through 'note'; 'quantity' must be there.
    data = request.get_json() or {}
    if int(data["quantity"]) < 1:
        abort(422)
    return query("SELECT note FROM orders WHERE note = '" + data.get("note", "gift") + "'")


@v1.route("/customers/<int:customer_id>", methods=["GET", "DELETE"])
def customer(customer_id):
    # VULNERABLE (CWE-639): any logged-in customer may read any record.
    return query("SELECT * FROM customers WHERE id = ?", customer_id)


@v1.route("/invoices/<int:customer_id>")
def invoice(customer_id):
    # SAFE: only one's own.
    if g.customer.id != customer_id:
        abort(403)
    return query("SELECT * FROM invoices WHERE customer = ?", customer_id)


@legacy.route("/export")
def export():
    return query("SELECT * FROM customers")
