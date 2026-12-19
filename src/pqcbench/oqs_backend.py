"""Access to the liboqs Python bindings."""

from functools import cache
import os

LIBOQS_VERSION = "0.16.0"


@cache
def load_oqs():
    # A patch release of the wrapper may have a different version than liboqs.
    os.environ.setdefault("PYOQS_VERSION", LIBOQS_VERSION)
    try:
        import oqs
    except (ImportError, OSError, RuntimeError, SystemExit) as error:
        raise RuntimeError(
            f"ML-KEM requires liboqs-python and liboqs {LIBOQS_VERSION}. See README.md."
        ) from error
    return oqs
