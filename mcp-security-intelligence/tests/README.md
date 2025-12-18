# Test Suite README

## Running Tests

### Run all tests:
```bash
source ../.venv/bin/activate
pytest
```

### Run specific test file:
```bash
pytest tests/test_utils.py
```

### Run with coverage:
```bash
pytest --cov=src --cov-report=html
open htmlcov/index.html
```

### Run specific test class or function:
```bash
pytest tests/test_tools.py::TestCVESearchTools
pytest tests/test_utils.py::TestCalculateSeverity::test_critical_severity
```

### Run only unit tests:
```bash
pytest -m unit
```

### Run only integration tests:
```bash
pytest -m integration
```

### Run in verbose mode:
```bash
pytest -v
```

## Test Structure

```
tests/
├── conftest.py              # Shared fixtures
├── test_utils.py            # Utility function tests
├── test_circl_client.py     # CIRCL API client tests
├── test_tools.py            # MCP tools tests
├── test_resources.py        # MCP resources tests
└── test_integration.py      # Integration tests
```

## Coverage Goals

- **Utilities**: 100%
- **API Clients**: 80%+
- **Tools**: 80%+
- **Resources**: 90%+
- **Overall**: 75%+

## Test Categories

- **Unit Tests**: Test individual functions/methods in isolation
- **Integration Tests**: Test component interactions
- **Mocked Tests**: Use mocks for external APIs

## Adding New Tests

1. Create test file: `test_<component>.py`
2. Import component to test
3. Create test class: `class Test<Component>`
4. Add test methods: `def test_<scenario>(self)`
5. Use fixtures from `conftest.py`
6. Mock external dependencies

## CI/CD Integration

These tests are designed to run in CI/CD pipelines:
- Fast execution (< 30 seconds)
- No external API calls (mocked)
- Deterministic results
