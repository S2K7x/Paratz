from functools import wraps

from flask import abort, g, redirect


def login_required(view):
    @wraps(view)
    def inner(*args, **kwargs):
        return view(*args, **kwargs) if g.user else redirect("/login")

    return inner


def admin_only(view):
    @wraps(view)
    def inner(*args, **kwargs):
        if g.user is None or g.user.role != "admin":
            abort(403)
        return view(*args, **kwargs)

    return inner
