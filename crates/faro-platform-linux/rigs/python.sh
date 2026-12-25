# Sourced: sets RIG_PYTHON to a Python with the modules the rigs need. The
# `python3` on the PATH may be one without the distribution's modules.
if [ -z "${RIG_PYTHON:-}" ]; then
    for p in python3 /usr/bin/python3 python3.12 python3.13 python3.14; do
        "$p" -c 'import gi, dbusmock' > /dev/null 2>&1 && RIG_PYTHON=$p && break
    done
fi
[ -n "${RIG_PYTHON:-}" ] || { echo "no Python with gi and dbusmock: set RIG_PYTHON" >&2; exit 1; }
export RIG_PYTHON
