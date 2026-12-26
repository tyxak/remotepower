"""Keeps the garbage collector out of a section of code whose running time a test limits (8.0.5).

`unittest discover` is one process, and by the time it reaches the later modules it holds millions of objects, many of them in swap on a
busy machine. A full collection walks all of them, and whichever timed section it happens to fall in pays for it: the SBOM of 10,000
packages takes a fraction of a second on its own and went past its 3 s limit in a full gate. The collector is off for the section and left
as it was after it, so the limit measures the code under test.
"""
import contextlib
import gc


@contextlib.contextmanager
def no_collection():
    was = gc.isenabled()
    gc.disable()
    try:
        yield
    finally:
        if was:
            gc.enable()
