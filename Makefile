PY ?= python3
RESULTS ?= results/v2
MODEL ?= results/model
export PYTHONPATH := $(CURDIR)/src

.PHONY: all test test-oqs bench report model pdf legacy-pdf clean

all: test
	$(MAKE) bench
	$(MAKE) report

test:
	$(PY) -m pytest -q -rs

test-oqs:
	$(PY) -m pqcbench selftest
	$(PY) -m pytest -q -m oqs

bench:
	$(PY) -m pqcbench bench --output "$(RESULTS)"

report:
	$(PY) -m pqcbench report --results "$(RESULTS)"

model:
	$(PY) -m pqcbench model --output "$(MODEL)"

# The XeLaTeX files describe the original two-message experiment.
pdf: legacy-pdf

legacy-pdf:
	mkdir -p docs/.build
	cd docs && xelatex -interaction=nonstopmode -halt-on-error -output-directory=.build report.tex
	cd docs && xelatex -interaction=nonstopmode -halt-on-error -output-directory=.build report.tex
	cd docs && xelatex -interaction=nonstopmode -halt-on-error -output-directory=.build summary.tex
	cd docs && xelatex -interaction=nonstopmode -halt-on-error -output-directory=.build summary.tex
	cp docs/.build/report.pdf docs/report.pdf
	cp docs/.build/summary.pdf docs/summary.pdf

clean:
	rm -rf docs/.build
