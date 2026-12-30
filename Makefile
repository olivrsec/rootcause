PY ?= python3

.PHONY: test demo demo-box bundle install clean

test:
	$(PY) -m unittest discover -s tests

# Analyze the bundled example and show the report.
demo:
	$(PY) -m rootcause tests/fixtures/boot2root.txt

# End-to-end: build a throwaway vulnerable box in Docker, collect, analyze.
demo-box:
	sh demo/vulnbox.sh

# Build a single-file, zero-dependency executable you can drop on a target.
bundle: dist/rootcause.pyz
dist/rootcause.pyz: rootcause/*.py
	@mkdir -p build/app dist
	@rm -rf build/app/rootcause
	@cp -r rootcause build/app/rootcause
	@# a real __main__ so the process exit code is main()'s return, not always 0
	@printf 'from rootcause.cli import main\nraise SystemExit(main())\n' > build/app/__main__.py
	$(PY) -m zipapp build/app -p "/usr/bin/env python3" -o dist/rootcause.pyz
	@echo "built dist/rootcause.pyz  (run: ./dist/rootcause.pyz tests/fixtures/boot2root.txt)"

install:
	$(PY) -m pip install .
	@install -Dm644 docs/rootcause.1 "$(DESTDIR)$(PREFIX)/share/man/man1/rootcause.1" 2>/dev/null \
		&& echo "installed man page" || echo "man page: skipped (set PREFIX to install it)"

PREFIX ?= /usr/local

# Regenerate the README screenshot from the example bundle.
shot:
	@mkdir -p docs
	$(PY) -m rootcause tests/fixtures/boot2root.txt --color always --min high \
		| $(PY) scripts/termshot.py > docs/demo.svg
	@echo "wrote docs/demo.svg"

clean:
	rm -rf build dist *.egg-info rootcause/__pycache__ tests/__pycache__ .coverage
