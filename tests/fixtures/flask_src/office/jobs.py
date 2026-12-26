from .store import query

REFRESH = "UPDATE totals SET amount = 0"


def refresh_totals():
    return query(REFRESH)
