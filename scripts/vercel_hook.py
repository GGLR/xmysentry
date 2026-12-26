"""Optional post-commit deployment trigger; keep hook URL secret."""
import os
from urllib.parse import urlsplit
from urllib.request import Request, urlopen, HTTPRedirectHandler, build_opener

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def main():
    url = os.environ.get("VERCEL_DEPLOY_HOOK_URL", "").strip()
    if not url:
        print("Deploy hook not configured. Vercel Git integration may deploy the new commit.")
        return
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or parsed.netloc != "api.vercel.com"
            or not parsed.path.startswith("/v1/integrations/deploy/")
            or parsed.query or parsed.fragment):
        raise SystemExit("Invalid Vercel deploy hook URL. Check GitHub Actions secret.")
    try:
        with build_opener(NoRedirect()).open(Request(url, data=b"", method="POST"), timeout=30) as response:
            if not 200 <= response.status < 300:
                raise RuntimeError("Non-success status")
    except Exception:
        raise SystemExit("Vercel Deploy Hook failed. Check the project and Actions secret.") from None
    print("Vercel Deploy Hook accepted the request. Check Vercel deployment status.")

if __name__ == "__main__":
    main()
