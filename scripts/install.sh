#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    printf '%s\n' 'Usage: sh scripts/install.sh PACKAGE DESTINATION' >&2
    exit 2
fi

if [ ! -d "$1" ] && [ ! -f "$1" ]; then
    printf '%s\n' 'Gawblin package path does not exist.' >&2
    exit 1
fi

case "$1" in
    /*) package=$1 ;;
    *) package=$PWD/$1 ;;
esac
case "$2" in
    /*) destination=$2 ;;
    *) destination=$PWD/$2 ;;
esac

if ! python3 -m venv "$destination"; then
    printf '%s\n' 'Could not create the Gawblin virtual environment.' >&2
    exit 1
fi

interpreter=$destination/bin/python
if [ ! -x "$interpreter" ]; then
    printf '%s\n' 'The Gawblin virtual environment has no Python launcher.' >&2
    exit 1
fi

if ! "$interpreter" -m pip install -- "$package"; then
    printf '%s\n' 'Gawblin installation failed.' >&2
    exit 1
fi

exec "$interpreter" -m gawblin welcome
