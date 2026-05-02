import re
import requests
from urllib.parse import urljoin

def extract_parameter_urls(target):
    """
    Extracts full URLs containing query parameters from the target's HTML response.
    """
    try:
        response = requests.get(target, timeout=5)
        html = response.text

        links = re.findall(r'href="(.*?)"', html)

        parameter_urls = []

        for link in links:
            if "?" in link:
                full_url = urljoin(target, link)
                parameter_urls.append(full_url)

        return parameter_urls

    except Exception:
        return []
