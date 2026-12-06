# Synora — SEO, AIO, GEO & Content Strategy & Audit Report

**Project:** Synora (`https://synora.codesec.me/`)  
**Repository:** [https://github.com/altafpasha/synora](https://github.com/altafpasha/synora)  
**Obsidian Community Plugin:** [`obsidian-synora` (`id: synora`)](https://community.obsidian.md/plugins/synora)  
**Author / Organization:** Altaf Pasha / CodeSec  
**Audit & Publication Date:** `2026-12-07`  
**Branch:** `feat/synora-seo-aio-content`

---

## 1. Executive Summary & Positioning

Synora is positioned clearly across all pages, documentation, blog articles, repository docs, and plugin metadata as:

> **"An open-source, self-hosted synchronization plugin for Obsidian across desktop and mobile."**

Rather than relying on keyword stuffing, deprecated FAQ/HowTo rich-result markup, or invented statistics, this implementation focuses on genuine technical utility:

- **26 indexable static pages** under `https://synora.codesec.me/` (`1` homepage, `1` docs hub + `15` docs guides, `1` blog hub + `8` long-form technical articles).
- **Crawlability & feeds:** Clean `docs/robots.txt`, `docs/sitemap.xml` (exact 26 canonical URLs), and valid RSS 2.0 `docs/blog/feed.xml` (8 articles).
- **Structured data (JSON-LD only):** `Organization` (`CodeSec`), `WebSite` (`Synora`), `SoftwareApplication` (strictly factual, no invented ratings/reviews/download counts), `CollectionPage` (`/docs/`), `Blog` (`/blog/`), `Article` (docs subpages and blog posts), and `BreadcrumbList`.
- **Social sharing cards:** Branded `1200x630` PNG graphic (`docs/assets/og-preview.png`) plus complete Open Graph and Twitter/X `summary_large_image` tags across all 26 pages.

---

## 2. SEO Research & Keyword Strategy

### Methodological Honesty (Researched Intent vs. Unverified Estimates)

- **Researched / directly observed search intent:** Verified web search results, Obsidian Sync official pricing (`Sync Standard` $4/mo annual / $5 monthly; `Sync Plus` $8/mo annual / $10 monthly), and community threads (`r/ObsidianMD`, competitor docs) show strong recurring questions around syncing Obsidian **Android + Desktop** for free, avoiding manual CouchDB reverse proxies, preventing **Syncthing** `.obsidian` conflicts and `.sync-conflict` files, and protecting notes with **client-side E2EE**.
- **No fabricated volume/difficulty metrics:** Search volume numbers, Keyword Difficulty (`KD%`) scores, SERP rank predictions, and traffic forecasts are intentionally omitted because third-party SEO keyword databases were not queried. Target terms below represent **intent opportunities grounded in real community pain points**, not volume claims.

### Keyword Taxonomy

| Tier | Target Keywords | Primary Landing Page |
| :--- | :--- | :--- |
| **Primary** | `Self-hosted Obsidian sync` | Homepage (`/`) |
| **Secondary** | `Obsidian sync plugin`, `Obsidian self-hosted sync`, `Obsidian sync Android`, `Obsidian sync desktop and mobile`, `Obsidian Sync alternative`, `Open-source Obsidian sync`, `Private Obsidian synchronization`, `End-to-end encrypted Obsidian sync`, `Obsidian sync server`, `Self-hosted notes synchronization` | Homepage (`/`), `/docs/`, `/blog/obsidian-sync-alternatives/` |
| **Long-tail** | `sync Obsidian Android desktop with own server`, `lightweight self-hosted Obsidian sync 1 GB RAM VPS`, `Obsidian sync server Ubuntu ARM64`, `prevent Obsidian sync overwrites conflict copies`, `pair Obsidian mobile with QR code` | `/blog/sync-obsidian-android-desktop/`, `/blog/obsidian-sync-1gb-vps/`, `/blog/obsidian-qr-device-pairing/`, `/blog/obsidian-sync-conflict-resolution/` |
| **Comparison** | `Obsidian Sync vs Self-hosted LiveSync`, `Obsidian Sync vs Syncthing`, `Remotely Save alternatives`, `SQLite vs CouchDB sync server` | `/blog/obsidian-sync-alternatives/`, `/blog/sqlite-vs-couchdb-sync-server/` |
| **Technical** | `ML-KEM-768 X25519 Obsidian E2EE`, `AES-256-GCM SYN2 vault encryption`, `Cloudflare Tunnel Obsidian sync`, `expectedRevision optimistic sync` | `/blog/obsidian-notes-end-to-end-encryption/`, `/docs/quantum-safe-sync/`, `/docs/encryption/` |
| **Question / AIO** | `What is Synora?`, `Can I sync Obsidian between Android and desktop?`, `Does Synora work without a domain?`, `How much server RAM does Synora need?`, `What happens when two devices edit the same note?` | Homepage `#faq`, `/docs/faq/` |

### Complete URL-to-Topic Mapping (`26` Pages)

| URL | Primary Topic / Search Intent | Schema Types |
| :--- | :--- | :--- |
| `/` | Self-hosted Obsidian sync across Desktop, Android & iOS | `Organization`, `WebSite`, `SoftwareApplication` |
| `/docs/` | Official Synora documentation directory | `CollectionPage`, `BreadcrumbList` |
| `/docs/getting-started/` | Quickstart VPS to Desktop & Mobile sync | `Article`, `BreadcrumbList` |
| `/docs/server-installation/` | Ubuntu `install.sh` bootstrap & Docker flags | `Article`, `BreadcrumbList` |
| `/docs/architecture/` | Lite SQLite vs Standard CouchDB hardware architecture | `Article`, `BreadcrumbList` |
| `/docs/cloudflare-tunnel/` | Zero-port Quick Tunnel & Named Tunnel HTTPS | `Article`, `BreadcrumbList` |
| `/docs/https-custom-domains/` | Permanent Cloudflare Tunnel vs Caddy 2 Let's Encrypt | `Article`, `BreadcrumbList` |
| `/docs/desktop-installation/` | Obsidian Community Plugin desktop install | `Article`, `BreadcrumbList` |
| `/docs/mobile-setup/` | Android & iOS foreground sync and background OS limits | `Article`, `BreadcrumbList` |
| `/docs/qr-pairing/` | `obsidian://synora-pair` 5-min QR device enrollment | `Article`, `BreadcrumbList` |
| `/docs/quantum-safe-sync/` | Hybrid `ML-KEM-768 + X25519` + `Argon2id` architecture | `Article`, `BreadcrumbList` |
| `/docs/encryption/` | `SYN2` / `SYN1` payload & blinded-path cryptography | `Article`, `BreadcrumbList` |
| `/docs/security-model/` | Per-device `syn_dev_` tokens, WebSocket auth & audit logs | `Article`, `BreadcrumbList` |
| `/docs/backup-restore/` | Automated `tar.gz` backups & safe restores | `Article`, `BreadcrumbList` |
| `/docs/upgrade/` | Non-destructive Lite SQLite -> Standard CouchDB migration | `Article`, `BreadcrumbList` |
| `/docs/troubleshooting/` | Tunnel, Docker, E2EE & `.conflict-` recovery steps | `Article`, `BreadcrumbList` |
| `/docs/faq/` | Complete technical FAQ & constraints | `Article`, `BreadcrumbList` |
| `/blog/` | Synora technical guides hub (category & tag filters + RSS) | `Blog`, `BreadcrumbList` |
| `/blog/sync-obsidian-android-desktop/` | How to Sync Obsidian Between Android and Desktop | `Article`, `BreadcrumbList` |
| `/blog/obsidian-sync-alternatives/` | Honest Comparison of Obsidian Sync Alternatives | `Article`, `BreadcrumbList` |
| `/blog/self-hosted-obsidian-sync-server/` | Build a Self-Hosted Obsidian Sync Server on Ubuntu | `Article`, `BreadcrumbList` |
| `/blog/obsidian-notes-end-to-end-encryption/` | How End-to-End Encryption & PQC Protect Vaults | `Article`, `BreadcrumbList` |
| `/blog/obsidian-sync-1gb-vps/` | Sync Obsidian on a 1 GB RAM VPS (Lite Mode) | `Article`, `BreadcrumbList` |
| `/blog/obsidian-qr-device-pairing/` | Secure QR Pairing Without Leaking Credentials | `Article`, `BreadcrumbList` |
| `/blog/obsidian-sync-conflict-resolution/` | Preventing Overwrites & Recoverable `.conflict-` Copies | `Article`, `BreadcrumbList` |
| `/blog/sqlite-vs-couchdb-sync-server/` | SQLite WAL vs CouchDB 3.4 Storage Architecture | `Article`, `BreadcrumbList` |

---

## 3. AIO / GEO Optimization Notes

Aligned with Google Search Central guidance:
1. **Direct answer architecture:** Homepage and FAQ pages provide concise, unambiguous definitions and factual technical parameters (`1 GB RAM`, `25 MB` blob ceiling, `5-minute` QR TTL, `isDesktopOnly: false`, MIT License).
2. **Restricted/deprecated schemas avoided:** Uses visible HTML FAQ cards on `/` and `/docs/faq/` **without** `FAQPage` or `HowTo` JSON-LD blocks.
3. **Clear provenance:** Visible `Author: Altaf Pasha (CodeSec)`, publication/modified dates (`2026-12-07`), official GitHub links, and external standards references (`NIST FIPS 203`, `sqlite.org`, `docs.couchdb.org`, `help/obsidian.md`).

---

## 4. Obsidian Community Plugin & GitHub Discoverability

### Plugin Manifest (`manifest.json` & `plugin/manifest.json`)
- Updated `"description"` symmetrically on both files (keeping parity required by `.github/workflows/ci.yml` and remaining under Obsidian's 250-character cap at **156 characters**):
  `"Self-hosted Obsidian synchronization across desktop and mobile with QR pairing, offline recovery, conflict preservation, and optional end-to-end encryption."`
- Preserved `"id": "synora"`, `"version": "0.4.0"`, `"minAppVersion": "1.5.0"`, `"isDesktopOnly": false`, and zero unsupported manifest fields.

### Recommended GitHub Repository Settings (Manual Action in GitHub UI)
Set under **GitHub Repository → About (gear icon)**:
- **Description:** `Self-hosted Obsidian synchronization across desktop, Android, and iOS with QR pairing, offline recovery, conflict preservation, and optional Quantum-Safe E2EE.`
- **Website:** `https://synora.codesec.me/`
- **Topics:** `obsidian`, `obsidian-plugin`, `obsidian-sync`, `self-hosted`, `synchronization`, `end-to-end-encryption`, `android`, `ios`, `open-source`, `privacy`

---

## 5. Social Sharing Copy Pack (Ready to Publish Manually)

### LinkedIn Post
> Built **Synora** (`v0.4.0`) — an open-source, self-hosted synchronization plugin and Ubuntu server stack for Obsidian across Windows, macOS, Linux, Android, and iOS.
>
> Self-hosting notes shouldn't require wiring CouchDB CORS rules and reverse proxies by hand:
> - Hardware-aware installer picks Lite Mode (SQLite WAL on `1 GB RAM`) or Standard Mode (CouchDB 3.4 on `2+ GB RAM`)
> - Outbound HTTPS via Cloudflare Tunnel or Caddy 2
> - 5-minute single-use QR device enrollment (`obsidian://synora-pair`) with zero permanent secrets inside QR codes
> - Optional client-side E2EE combining `ML-KEM-768` + `X25519` hybrid key exchange, `HKDF-SHA-256`, `Argon2id` recovery, and `AES-256-GCM`
>
> Docs & plugin: https://synora.codesec.me/
> GitHub (MIT): https://github.com/altafpasha/synora

### Reddit (`r/ObsidianMD` / `r/selfhosted`)
> **Synora v0.4.0 — Open-source, self-hosted Obsidian sync across Desktop, Android, and iOS (1 GB VPS installer + QR pairing + optional PQC E2EE)**
>
> Hey everyone — I built Synora because I wanted a self-hosted Obsidian sync workflow across laptop, Android, and iOS without maintaining complex reverse proxies or risking silent overwrites when mobile devices go offline.
>
> **How it works:**
> - **One-line Ubuntu 22.04/24.04 server setup (AMD64/ARM64):** detects hardware and picks Lite Mode (`1 GB RAM / 1 vCPU` SQLite WAL + Cloudflare Tunnel) or Standard Mode (`2+ GB RAM` CouchDB 3.4 + Tunnel or Caddy).
> - **Available in Obsidian Community Plugins:** search `Synora` (`isDesktopOnly: false`, zero Node/Electron dependencies in the plugin bundle).
> - **QR pairing:** 5-minute single-use `obsidian://synora-pair` codes (never stores API setup keys or device tokens in the QR payload).
> - **Conflict safety:** uses SHA-256 hashes + optimistic revisions (`expectedRevision`) and creates `.conflict-...` copies rather than overwriting offline notes.
> - **Optional E2EE (`SYN2`):** client-side `AES-256-GCM` for notes, images, PDFs, and HMAC-blinded paths, with `ML-KEM-768 + X25519` hybrid key wrapping and `Argon2id` recovery.
>
> Official Obsidian Sync is still great if you want zero maintenance and want to support Obsidian directly — Synora is for folks who prefer owning the server and storage.
>
> Repo: https://github.com/altafpasha/synora | Docs & Guides: https://synora.codesec.me/

### Hacker News (*Show HN*)
> **Show HN: Synora – Self-hosted Obsidian sync across desktop and mobile with SQLite/CouchDB and optional ML-KEM-768 E2EE**
>
> URL: https://synora.codesec.me/
>
> Synora is an MIT-licensed Obsidian sync plugin + Fastify/Docker backend targeting Ubuntu 22.04/24.04 (AMD64 & ARM64). On a 1 GB VPS it runs Node's built-in SQLite in WAL mode behind Cloudflare Tunnel; on 2+ GB hosts it can run CouchDB 3.4 on an isolated bridge network, with one-command migration between them.
>
> Clients authenticate with revocable per-device bearer tokens, scan via SHA-256 hashes, flush an offline `pendingQueue` on mobile foreground resume, create `.conflict-...` copies on revision mismatches, and optionally encrypt files + filenames locally (`SYN2` / `AES-256-GCM` + `ML-KEM-768` + `X25519`). Happy to answer architecture or threat-model questions!

### Obsidian Forum
> **[Plugin & Server] Synora — Self-hosted synchronization across Desktop, Android & iOS (v0.4.0)**
>
> Synora is now available in Obsidian Community Plugins (`obsidian://show-plugin?id=synora`). It pairs pure Web APIs inside Obsidian (`isDesktopOnly: false`) with a guided self-hosted Ubuntu server installer supporting 1 GB RAM SQLite setups, 2+ GB CouchDB setups, Cloudflare Quick/Named Tunnels, QR pairing, non-destructive conflict review, and optional client-side encryption.
>
> Docs & Server Guide: https://synora.codesec.me/docs/ | Source: https://github.com/altafpasha/synora

---

## 6. Search Engine Webmaster Setup Guide (Manual Actions Required)

> Note: Neither Google Search Console nor Bing Webmaster Tools has been submitted or verified automatically from this workspace. Complete these manual steps after deploying to GitHub Pages.

### A. Google Search Console (`https://search.google.com/search-console`)
1. **Add property:** Choose **Domain property** (`synora.codesec.me` or apex DNS TXT verification on `codesec.me`) OR **URL prefix** (`https://synora.codesec.me/`).
2. **Verify ownership:**
   - **Recommended:** Add the Google Search Console `TXT` DNS record (`google-site-verification=...`) at your DNS provider for `synora.codesec.me` (or apex domain).
   - **Alternative (HTML file / meta tag):** Place Google's verification token inside `docs/index.html` `<head>` or commit the HTML verification file under `docs/`.
3. **Submit sitemap:** Under **Indexing → Sitemaps**, submit:
   `https://synora.codesec.me/sitemap.xml`
4. **URL Inspection & Live Test:** Run **Inspect any URL → Test Live URL** on:
   - `https://synora.codesec.me/`
   - `https://synora.codesec.me/blog/`
   - `https://synora.codesec.me/blog/sync-obsidian-android-desktop/`
   Verify Googlebot sees rendered content (`HTTP 200`, valid canonical, indexable, mobile-friendly) and review **Enhancements / Rich Results** (Article, Organization, Breadcrumbs).
5. **Monitor Coverage & Search Performance:** Check **Pages (Indexing)** after 3–7 days for excluded/duplicate anomalies, and review **Search Results** queries/CTR over time.

### B. Bing Webmaster Tools (`https://www.bing.com/webmasters/`)
1. Sign in and import directly from verified Google Search Console (fastest) **or** verify via DNS CNAME/TXT or `<meta name="msvalidate.01" ...>`.
2. Submit sitemap URL: `https://synora.codesec.me/sitemap.xml`.
3. Run **URL Inspection** on `/` and `/blog/` and review **Site Scan** after deployment.

---

## 7. Optional Privacy-Conscious Analytics Integration

Synora includes a dormant, **zero-cookie** analytics dispatcher in [docs/assets/app.js](assets/app.js) wired to `data-analytics-event` attributes across key conversion buttons (`install_cta_click`, `install_cta_copy`, `plugin_click`, `docs_click`, `blog_click`, `github_click`, `share_click`).

- **Default behavior:** Disabled (`null`); sets zero cookies and makes zero external beacons.
- **How to enable Plausible, Umami, Cloudflare Web Analytics, or a self-hosted collector:**
  1. Include your privacy-first analytics `<script defer ...>` tag inside `<head>`, OR set `<meta name="synora-analytics-endpoint" content="https://analytics.example.com/collect">` / `window.SYNORA_ANALYTICS = { endpoint: "..." }`.
  2. Click events on Install CTAs, Community Plugin buttons, Docs links, and GitHub links automatically invoke `window.plausible(...)`, `window.umami.track(...)`, or `navigator.sendBeacon(...)`.

---

## 8. Pre-Change Issues Found, Fixes Implemented & Validation Results

### Issues Discovered During Initial Inspection
1. **No blog system or editorial content hub:** Zero `/blog/` pages, no RSS feed (`feed.xml`), and no structured comparison / deep-dive articles targeting Android/Desktop sync, 1 GB VPS sizing, QR pairing, or conflict safety.
2. **Missing technical crawl controls:** `docs/sitemap.xml` and `docs/robots.txt` did not exist.
3. **Incomplete social & Open Graph assets:** Missing raster `1200x630` PNG social card (`og:image` & `twitter:card="summary_large_image"`).
4. **Missing JSON-LD structured data:** Zero Schema.org markup on Homepage (`Organization`, `WebSite`, `SoftwareApplication`) or Docs pages (`BreadcrumbList`, `Article`/`CollectionPage`).
5. **Empty brand image alt attribute & missing homepage FAQ block:** Header logo `<img alt="">` and homepage lacked an FAQ section + side-by-side comparison table.

### Validation Summary (Local Workspace Checks)
- **Site & SEO Validator (`validate_site.py`):** Passed all **26 HTML pages** (unique `<title>`, unique `<meta name="description">`, unique HTTPS `<link rel="canonical">`, non-empty `<img alt>`, relative link integrity, TOC `#id` targets, viewport meta, skip links, no accidental `noindex`, no secret leaks).
- **JSON-LD Schema Validator (`validate_schema.py`):** Passed **0 errors** on all **26 HTML files** (`Organization`, `WebSite`, `SoftwareApplication`, `CollectionPage`, `Blog`, `Article`, `BreadcrumbList` — zero deprecated `HowTo` or restricted `FAQPage` schemas).
- **XML & Feed Validation:** `docs/sitemap.xml` (`26` URLs matching canonicals 1:1) and `docs/blog/feed.xml` (`8` RSS items) parsed cleanly as valid XML.
- **Manifest & Build Compatibility:** `manifest.json` and `plugin/manifest.json` verified identical (`version: 0.4.0`, `156`-character description, `isDesktopOnly: false`); `cd server && npm test` passed `24/24` tests and `cd plugin && npm run build && npm test` built `main.js` and passed `17/17` tests.
- **Shell Script Syntax (`bash -n`):** Passed across `docs/install.sh` and `installer/*.sh`.
- **Remaining Manual / Post-Merge Actions:**
  1. Review & merge branch `feat/synora-seo-aio-content` to `main` (per instructions, not pushed yet).
  2. Update GitHub repository **About** description and topics listed in Section 4.
  3. Complete Google Search Console & Bing Webmaster Tools verification and submit `https://synora.codesec.me/sitemap.xml` after deploy.
