
import asyncio
import os
import vt
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

async def test_cve_lookup(cve_id):
    print(f"Testing lookup for {cve_id} with API Key: {API_KEY[:4]}...{API_KEY[-4:]}")
    
    async with vt.Client(API_KEY) as client:
        try:
            print(f"Attempting GET /vulnerabilities/{cve_id}...")
            obj = await client.get_object_async(f"/vulnerabilities/{cve_id}")
            print("Success! Object found.")
            print(obj.to_dict())
        except vt.error.APIError as e:
            print(f"API Error: {e}")
            print(f"Error Code: {e.code}")
            print(f"Error Message: {e.message}")
        except Exception as e:
            print(f"Unexpected Error: {e}")

    # Fallback attempt using search
    async with vt.Client(API_KEY) as client:
        try:
            query = f"tag:{cve_id}"
            print(f"\nAttempting search with query: {query}...")
            it = client.iterator(f"/intelligence/search", params={'query': query})
            count = 0
            async for obj in it:
                print(f"Found object: {obj.type} - {obj.id}")
                count += 1
                if count >= 3: break
            if count == 0:
                print("No objects found with tag search.")
        except vt.error.APIError as e:
            print(f"Search API Error: {e}")
        except Exception as e:
             # search iterator might just be empty or fail if endpoint not allowed
            print(f"Search Error: {e}")

if __name__ == "__main__":
    if not API_KEY:
        print("Error: VIRUSTOTAL_API_KEY not found in environment.")
    else:
        asyncio.run(test_cve_lookup("CVE-2024-3094"))
