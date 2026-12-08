#!/bin/sh
# SQLite journals must remain writable by the API/worker shared group.
umask 0007
exec "$@"
