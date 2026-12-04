# Python 3.11 or later, standard library only: no install step.

# Run every test against real git repositories.
test:
    PYTHONPATH=src:tests python3 -m unittest discover -s tests -t tests -v

# Byte-compile everything, which catches syntax errors on the interpreter
# in use.
lint:
    python3 -m compileall -q src tests
