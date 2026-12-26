# MYSENTRY — cyber intelligence for Malaysia

**Version 3.0 | Vercel edition**

MYSENTRY is a public-source cybersecurity monitoring dashboard for defensive review, with a Malaysia and financial-sector focus. It replaces the Streamlit frontend with static HTML/CSS/JavaScript deployed on Vercel while retaining the existing Python intelligence collector, source directory, evidence and original SVG branding.

## Architecture

- **Vercel:** static, responsive frontend with same-origin public JSON; no long-running Python server, no user credentials, no backend API required.
- **GitHub Actions:** Python 3.12 collector, scheduled every three hours (UTC, minute 17), with manual workflow dispatch. It validates the app and commits the updated public snapshot.
- **GitHub repository:** project code, source directory, seeds, and collected source metadata.
- **Vercel deployment:** rebuild the static app from the Git branch and optionally trigger a Deploy Hook when a new snapshot is committed.

The bundled snapshot is the existing 26 December 2026 collection: 1,063 retained references and 71 directory entries. 41 source checks were OK, 4 partial, 9 unavailable, 5 returned no items, 8 watchlist-only, and 4 reference-only. These are historic collection outcomes, not a guarantee of current availability. No new scraping was performed during the platform migration.

## Deploy to Vercel from GitHub

1. Extract the ZIP. Create a GitHub repository named `mysentry` and upload the extracted **contents** (including hidden files and `.github/workflows/refresh.yml`) to the root of the repo. Use a new repo or replace the previous Streamlit app only after making a backup.
2. From [Vercel](https://vercel.com/new), connect your GitHub account and import the `mysentry` repository.
3. Set the project name (e.g. `mysentry`). Choose the production branch (normally `main`). The included `vercel.json` supplies the build settings:
   - Framework Preset: **Other**
   - Root Directory: **repository root**
   - Build Command: **npm run build**
   - Output Directory: **dist**
   - Install Command: default (`npm install`); no third-party packages needed.
4. Click **Deploy**. After Vercel reports success, open the assigned deployment URL and check the Overview and CVE Tracker. The URL is determined by Vercel/account availability. The ZIP does not create a live deployment.
5. In GitHub → **Settings → Actions → General**, verify the workflow has read/write repository permissions and that branch protection permits the workflow bot to commit snapshots, or arrange your preferred protected-branch automation. In the repository's **Actions** tab, enable the workflow if needed and run **Refresh MYSENTRY public intelligence** once to verify collection, build, and commit.
6. Confirm Vercel's Git integration actually redeploys after an Actions-generated commit. If that commit does not trigger Vercel (e.g. Git author or project permission restrictions), create a **Deploy Hook** for your production branch in Vercel → Project Settings → Git → Deploy Hooks. In GitHub → Settings → Secrets and variables → Actions, add repository secret `VERCEL_DEPLOY_HOOK_URL` with the private URL. The workflow posts to it after a changed snapshot is committed. Keep the URL secret and do not put it in frontend variables or version control. The hook is optional and may create a duplicate deployment when Git auto-deployment also succeeds.

Optional custom domain: use Vercel Project Settings → Domains to connect a domain you own.

### On-demand collector trigger

The **Run collector** button asks for a passphrase, then calls a Vercel serverless function that dispatches the `refresh.yml` workflow (the same scheduled collection). It does not scrape from the browser. After the workflow commits a new snapshot, Vercel redeploys; use **Reload data** to refresh the view.

Required Vercel environment variables (server-side only, never in the static bundle):
- `GH_TRIGGER_TOKEN` — fine-grained GitHub token with **Actions: Read and write** (and Metadata read) on `GGLR/xmysentry`.
- `TRIGGER_PASSPHRASE` — a strong shared passphrase required before a run is dispatched.

Set them in Vercel → Project Settings → Environment Variables for Production/Preview, then redeploy. Without them the button returns a "not configured" error. The passphrase is a shared secret, so treat it like a credential; the workflow's concurrency setting limits overlapping runs.

Vercel documentation: [Build configuration](https://vercel.com/docs/project-configuration), [Deploy hooks](https://vercel.com/docs/deploy-hooks), [Git deployments](https://vercel.com/docs/git).

## Run locally

Requires Python 3.12 and Node.js 20+ (22 recommended). The collector uses the Python standard library and the frontend has no external dependencies.

```bash
npm run build
npm start
# Open http://127.0.0.1:4173
```

Or start using `npm run dev` (build + preview). When changing source files or the snapshot, rebuild before previewing.

```bash
npm test
python -m unittest discover -s tests -v
python collector.py
npm run build
```

The Python collector may take several minutes and requires outbound internet access. The in-app **Reload data** button reloads the published snapshot; it does not initiate scraping or force Vercel deployment.

## Dashboard modules

- **Overview:** record count, priority review, local references, distinct CVEs, source coverage, publication activity, priority and topic summaries.
- **Malaysia Watch:** distinguishes related content from Malaysian publisher origin.
- **CVE Tracker:** grouped CVEs with source evidence, reported CVSS, CISA KEV in view, official exploitation language and retained EPSS scores. Open a CVE for source links and evidence.
- **Financial Sector:** financial-sector flagged records, Malaysia relevance and defensive review checklist.
- **Technology Watch:** adjustable technology keywords; keywords do not establish vulnerable product versions.
- **Threat Feed:** search, date, publisher, priority, topic, filters and CSV export.

All date timestamps shown for snapshots and source checks use Malaysia time. Record dates retain their original date types.

## Repository structure

```
web/                       Web frontend
assets/                    Original vector logo and PNG variants
scripts/build.mjs          Builds the explicit public artifact allowlist
scripts/serve.mjs          Local preview server
scripts/vercel_hook.py      Optional GitHub Actions deploy trigger
vercel.json                 Vercel settings and security response headers
collector.py                Python collection pipeline
intel.py                    Classification and prioritisation
sources.json                Source configuration
data/snapshot.json          Latest public metadata
data/seed_references.json   User-supplied references
data/*.csv                  Initial research export (not continuously refreshed)
SOURCE_RESEARCH.md          Initial source audit
.github/workflows/          Automated refresh workflow
tests/                      Collector and frontend model tests
```

Only web assets, approved branding files, the public source directory and snapshot are published to `dist/`. All other project files are outside the deployed artifact. The Vercel output directory is generated at build time; do not commit it.

## Source coverage and safety

The source audit includes government advisories, Malaysian authorities, financial regulators, vendor advisories, structured CVE data, research, security news and manual reference material. Source availability varies, and a missing result does not establish that no threat exists. Collection is metadata-focused, with outbound source links. It does not bypass access controls or collect from private accounts. Respect publisher terms and access restrictions; use official feeds/data APIs when available.

- **Seed references:** user-supplied references are excluded from the default feed until explicitly enabled; the historical Carnegie catalog is a separate opt-in.
- Records are references, not confirmed incidents. Duplicate reports may cover the same event. MYSENTRY triage is a review heuristic, not official CVSS or a risk rating. Keyword labels and source origin do not establish local compromise or affected versions.
- Never include private customer, financial, incident, or internal infrastructure data in this public repository or the snapshot. The system has no authentication layer.
- Frontend renders untrusted source metadata as text, validates outbound HTTP(S) links, escapes CSV formulas and sends a restrictive Content Security Policy.

## Future development

For larger ingestion volumes, move snapshot storage to a managed database or object store with controlled access and retain GitHub Actions as the collection scheduler. Add alert delivery, authenticated internal workflows, semantic incident deduplication and verified local incident summaries only after establishing reliable provenance. Keep public and private datasets separate.
