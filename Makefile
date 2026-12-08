.PHONY: test redteam leakcheck all
# One command to re-run every claim: make all   (no database, no API keys, no network, no PayPal)
test:
	python -m pytest -q
redteam:
	python -m redteam --quick
	python -m redteam.http_fuzz
leakcheck:
	python -m leakcheck
all: test redteam leakcheck
