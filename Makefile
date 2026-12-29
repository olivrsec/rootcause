PY ?= python3

.PHONY: test demo bundle install clean

test:
	$(PY) -m unittest discover -s tests

# Analyze the bundled example and show the report.
demo:
	$(PY) -m rootcause tests/fixtures/boot2root.txt

# Build a single-file, zero-dependency executable you can drop on a target.
bundle: dist/rootcause.pyz
dist/rootcause.pyz: rootcause/*.py
	@mkdir -p build/app dist
	@rm -rf build/app/rootcause
	@cp -r rootcause build/app/rootcause
	$(PY) -m zipapp build/app -m "rootcause.cli:main" -p "/usr/bin/env python3" -o dist/rootcause.pyz
	@echo "built dist/rootcause.pyz  (run: ./dist/rootcause.pyz tests/fixtures/boot2root.txt)"

install:
	$(PY) -m pip install .

# Regenerate the README screenshot from the example bundle.
shot:
	@mkdir -p docs
	$(PY) -m rootcause tests/fixtures/boot2root.txt --color always --min high \
		| $(PY) scripts/termshot.py > docs/demo.svg
	@echo "wrote docs/demo.svg"

clean:
	rm -rf build dist *.egg-info rootcause/__pycache__ tests/__pycache__ .coverage
