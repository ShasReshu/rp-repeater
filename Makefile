.PHONY: test demo install check

PYTHON ?= python3

test:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -m unittest tests.test_rp -v

demo:
	./examples/demo.sh

install:
	install -m 755 rp /usr/local/bin/rp

check:
	$(PYTHON) -m py_compile rp tests/test_rp.py
