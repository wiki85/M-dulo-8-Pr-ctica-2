import os
from dotenv import load_dotenv
import sys

# Load env
load_dotenv()
key = os.getenv('GEMINI_API_KEY')

if not key:
    print('Key not found in env')
    sys.exit(1)

print(f'Key loaded: Yes')
print(f'Length: {len(key)}')
print(f'Starts with AIza: {key.startswith("AIza")}')

# Check for whitespace
has_leading = (key != key.lstrip())
has_trailing = (key != key.rstrip())
print(f'Has leading whitespace: {has_leading}')
print(f'Has trailing whitespace: {has_trailing}')

# Check for quotes inside the value (common mistake in .env)
# e.g., KEY="value" -> python-dotenv usually handles this, but let's check
if '"' in key or "'" in key:
    print('WARNING: Key contains quotes, check .env format')
