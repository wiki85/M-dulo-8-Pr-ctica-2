
import asyncio
import aiohttp
from datetime import datetime, timedelta, timezone

async def test_nvd():
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    
    # Calculate date
    days_back = 7
    end_date = datetime.now(timezone.utc)
    start_date = end_date - timedelta(days=days_back)
    
    pub_start_date = start_date.strftime("%Y-%m-%dT%H:%M:%S.000")
    pub_end_date = end_date.strftime("%Y-%m-%dT%H:%M:%S.000")
    
    params = {
        "keywordSearch": "windows server",
        "resultsPerPage": 20,
        "pubStartDate": pub_start_date,
        "pubEndDate": pub_end_date
    }
    
    print(f"URL: {url}")
    print(f"Params: {params}")
    
    async with aiohttp.ClientSession() as session:
        async with session.get(url, params=params) as response:
            print(f"Status: {response.status}")
            try:
                text = await response.text()
                print(f"Body: {text[:500]}")
            except Exception as e:
                print(f"Error reading body: {e}")

if __name__ == "__main__":
    asyncio.run(test_nvd())
