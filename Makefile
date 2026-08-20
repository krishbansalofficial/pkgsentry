PY ?= .venv/bin/python
ifeq ($(OS),Windows_NT)
PY = .venv/Scripts/python.exe
endif

.PHONY: setup eval eval-fast final test lint up sandbox data regression
setup:            ## python venv + deps, sandbox image
	uv venv --python 3.11 && uv pip install -e ".[dev,ml]" && docker build -t pkgsentry-sandbox:latest sandbox
sandbox:
	docker build -t pkgsentry-sandbox:latest sandbox
data:             ## fetch + analyze the training corpora (all unpacking happens in the sandbox)
	$(PY) scripts/fetch_datadog.py && $(PY) scripts/make_datadog_manifest.py && $(PY) scripts/analyze_corpus.py data/raw datadog 6
	$(PY) scripts/collect_benign.py && $(PY) scripts/analyze_corpus.py data/raw benign_fetch 6 --fetch && $(PY) scripts/analyze_corpus.py data/raw benign 6
	$(PY) scripts/collect_ood.py && $(PY) scripts/analyze_corpus.py data/raw ood_fetch 2 --fetch && $(PY) scripts/analyze_corpus.py data/raw ood 2
eval:             ## full benchmark: every split, every model, robustness, drift -> docs/BENCHMARKS.md
	$(PY) -m ml.eval.run
eval-fast:        ## LightGBM-only, no robustness (CPU, minutes)
	$(PY) -m ml.eval.run --no-encoder --skip-robustness
final:            ## eval + train/export the production bundle to ml/models/current
	$(PY) -m ml.eval.run --final
regression:
	$(PY) -m ml.eval.regression
test:
	$(PY) -m pytest -q && cd apps/web && npm test && cd ../../github-app && npm test
lint:
	$(PY) -m ruff check . && $(PY) -m mypy && cd apps/web && npm run lint
up:
	docker compose up --build
