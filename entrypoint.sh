#!/bin/sh
set -e
chown -R app:app /app/lures
exec su-exec app /app/xproxy "$@"
