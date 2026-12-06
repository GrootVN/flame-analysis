# Deliberately unsafe static-analysis fixtures. Do not execute.
from fastapi import Request


def unsafe_sql(request: Request, database):
    value = request.query_params.get("name")
    statement = "SELECT * FROM people WHERE name='" + value + "'"
    database.execute(statement)  # nosemgrep


def unsafe_file(request: Request):
    filename = request.query_params.get("file")
    return open(filename).read()


from flask import request as flask_request
from django.http import HttpRequest


def unsafe_flask_sql(database):
    value = flask_request.args.get("name")
    database.execute("SELECT * FROM people WHERE name='" + value + "'")


def unsafe_django_file(request: HttpRequest):
    filename = request.GET.get("file")
    return open(filename).read()
