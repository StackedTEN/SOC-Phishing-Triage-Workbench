.PHONY: install dev run seed test test-cov lint clean help

help:
	@echo "make install  - install dependencies"
	@echo "make dev      - install with dev extras"
	@echo "make run      - start dev server"
	@echo "make seed     - seed sample data"
	@echo "make test     - run all tests"
	@echo "make lint     - run ruff"
	@echo "make clean    - remove runtime artifacts"

install:
	pip install -e .

dev:
	pip install -e ".[dev]"

run:
	@mkdir -p data uploads
	@cp -n .env.example .env 2>/dev/null || true
	uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

seed:
	@mkdir -p data uploads
	python scripts/seed_db.py

test:
	pytest tests/ -v --tb=short

test-cov:
	pytest tests/ --cov=app --cov-report=term-missing --cov-report=html

lint:
	ruff check app/ tests/

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -name "*.pyc" -delete 2>/dev/null || true
	rm -rf .pytest_cache .coverage htmlcov .ruff_cache
	rm -f data/*.db uploads/*.eml 2>/dev/null || true
	@echo "Cleaned."
