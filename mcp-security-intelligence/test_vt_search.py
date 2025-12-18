
import asyncio
import os
import vt
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

async def test_search(cve_id):
    print(f"Testing public search for {cve_id}...")
    async with vt.Client(API_KEY) as client:
        try:
            # Try plain search, which maps to /api/v3/search
            # Limit is often not a param for iterator init but handled via loop
            query = f"{cve_id}" 
            print(f"Query: {query}")
            it = client.iterator('/search', params={'query': query})
            count = 0
            async for obj in it:
                print(f"Found: {obj.type} {obj.id}")
                count += 1
                if count >= 3: break
            if count == 0:
                print("No results found in public search.")
        except vt.error.APIError as e:
            print(f"Search API Error: {e}")
        except Exception as e:
            print(f"Unexpected Error: {e}")

if __name__ == "__main__":
    asyncio.run(test_search("CVE-2024-3094"))
