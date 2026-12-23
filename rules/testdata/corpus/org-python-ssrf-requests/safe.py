import requests
def preview():
    return requests.get("https://api.internal.example/preview", timeout=5).text
