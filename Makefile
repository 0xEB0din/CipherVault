.PHONY: install dev test lint typecheck benchmark clean

install:
	pip install -e .

dev:
	pip install -e ".[dev,benchmark]"

test:
	python -m pytest tests/ -v --tb=short

test-cov:
	python -m pytest tests/ --cov=ciphervault --cov-report=term-missing

lint:
	ruff check ciphervault/ tests/

typecheck:
	mypy ciphervault/

benchmark:
	python -m benchmarks.run_benchmarks

clean:
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type d -name "*.egg-info" -exec rm -rf {} +
	rm -rf dist/ build/ .pytest_cache/ .mypy_cache/ htmlcov/ .coverage
