from fastapi import Request


def parameterized_sql(request: Request, database):
    value = request.query_params.get("name")
    database.execute("SELECT * FROM people WHERE name = ?", (value,))


def fixed_file(request: Request):
    return open("/srv/public/help.txt").read()


from flask import request as flask_request
from django.http import HttpRequest


def parameterized_flask_sql(database):
    value = flask_request.args.get("name")
    database.execute("SELECT * FROM people WHERE name = ?", (value,))


def fixed_django_file(request: HttpRequest):
    return open("/srv/public/help.txt").read()
