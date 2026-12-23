# VIGILO Privacy Policy (DRAFT)

> **STATUS: DRAFT — PENDING PUBLIC HOSTING**
> Host this document at a public HTTPS URL, replace `[PUBLIC_PRIVACY_POLICY_URL]`, and link it in Microsoft Edge Add-ons (Partner Center) before submission.

**Effective Date:** 23 December 2026
**Last Updated:** 23 December 2026
**Developer / Publisher:** Supreme Quads
**Contact Email:** [ansh988820@gmail.com](mailto:ansh988820@gmail.com)
**Public Privacy Policy URL:** `[PUBLIC_PRIVACY_POLICY_URL]`
**Hosted Backend API:** `https://vigilo-api-4qre.onrender.com`

---

## 1. Overview

VIGILO is a Manifest V3 browser security extension (Microsoft Edge / Chromium) designed to detect phishing, typosquatting, brand impersonation, Unicode homograph attacks, and suspicious web pages in real time.

We do **not** sell user data, serve advertisements, or use browsing activity for marketing, profiling, or credit decisions. Data processed by VIGILO is strictly limited to delivering and operating the extension's single security purpose.

---

## 2. Data We Collect and Process

### A. Data Transmitted to the VIGILO Analysis Backend (Over HTTPS)
When protection is enabled in the extension popup, VIGILO sends:

1. **Visited Web URLs (`http://` and `https://`):** The URL navigated to in the browser is sent via HTTPS `POST` to `/api/analyze-url` strictly for real-time phishing and threat classification.
   - Internal browser URLs (`edge://`, `chrome://`, `about:`, `file://`, `chrome-extension://`, `devtools://`, `view-source:`) and loopback addresses (`127.0.0.1`, `[::1]`) are **excluded** and are not transmitted.
2. **Conditional DOM Warning Content:** Only when the content script detects upstream security warning keywords (e.g., Cloudflare, Safe Browsing, or SmartScreen warning interstitial text), the page's `document.title` and up to the first **4,000 characters** of `document.body.innerText` are sent to confirm the interstitial threat. Normal web page content is **not** transmitted.
   - **Protection Toggle:** Toggling protection **OFF** in the extension popup stops **both** URL navigation analysis and conditional DOM inspection requests.

### B. Sensitive Query Parameter Redaction
The original URL is evaluated in memory for real-time phishing detection. Before any qualifying threat URL is stored in the backend database (`threat_records.url`), VIGILO redacts values of sensitive query parameters (such as `access_token`, `refresh_token`, `id_token`, `token`, `code`, `password`, `passwd`, `email`, `session`, `sid`, `auth`, `reset`, `otp`, `pin`, `csrf`, `sig`, `key`, `state`, `card`, and `cvv`), replacing their values with `[REDACTED]`. Non-sensitive query parameters may be preserved.

### C. Data Stored Locally in Your Browser (`chrome.storage.local` / `chrome.storage.sync`)
- Protection toggle state (`protectionEnabled`)
- Selected display language (`vigilo_language` / `language`)
- Blocked threat counter (`threatsBlockedCount`) and last blocked threat label (`lastThreat`)
- Recent activity summary (up to 5 domains with status: `safe`, `suspicious`, or `blocked`, and timestamp)
- Latest analysis result for the active tab (`currentWebsite`, `currentStatus`, `currentThreatScore`, `currentAnalysis`)

### D. Data NOT Collected by the Extension
Verified against the current codebase:
- **No passwords** or `<input type="password">` values.
- **No cookies** or browser session identifiers.
- **No form input values**.
- **No third-party advertising, tracking, or analytics SDKs**.
- **No external font requests** (Google Fonts dependencies have been removed; extension UI uses local system fonts).
- **No remote JavaScript execution**.

---

## 3. Threat-Only Backend Persistence & Storage

- **Safe / Low-Risk URLs:** Analyzed in memory to return a verdict to the browser and **not persisted** to the backend database.
- **Qualifying Threats (`status != "Safe"` and `threat_score >= 51`):** Persisted in the backend **Neon PostgreSQL** database across 7 relational tables (`campaigns`, `threat_records`, `threat_evidence`, `threat_iocs`, `threat_score_breakdowns`, `threat_timelines`, `threat_tags`), storing the redacted URL, domain, threat indicators, score breakdown, and timestamp.
- **Retention Period (Approved Policy — 90 Days):** VIGILO retains persisted threat records (`threat_records`) for up to **90 days** from their creation timestamp (`created_at`, UTC). The same 90-day retention period applies to their associated records:
  - Threat evidence (`threat_evidence`)
  - Indicators of Compromise (`threat_iocs`)
  - Score breakdowns (`threat_score_breakdowns`)
  - Threat tags (`threat_tags`)
  - Threat timelines (`threat_timelines`)
- **Referential Integrity & Campaign Retention:** When expired threat records are removed, all associated child records are deleted with their parent threat in child-first foreign-key order to preserve referential integrity. Campaign records (`campaigns`) are retained while they still have associated threat records and may be removed once orphaned and inactive beyond the retention cutoff.
- **Deletion Process (No Automated Daily Job Claimed):** Expired records are removed through the documented dry-run-first retention cleanup process (`tools/retention_cleanup.py`). Automated scheduled daily deletion is **not** currently enabled in production, and historical records are only removed when the retention cleanup process is explicitly executed.

---

## 4. Infrastructure & Third-Party Processors

VIGILO relies on the following infrastructure providers to operate:
- **Render** (API hosting): Processes HTTPS requests to `https://vigilo-api-4qre.onrender.com` for real-time URL analysis and standard service logs.
- **Neon** (managed PostgreSQL database): Stores qualifying threat records (`status != "Safe"` and `threat_score >= 51`) when configured with a TLS-enabled PostgreSQL connection string (e.g., `sslmode=require`).

External threat intelligence providers (`backend/engine/external_intel/`) are **not wired** into the live analysis pipeline in the current codebase. If enabled in the future, this policy will be updated before activation.

---

## 5. Security Controls

- All production extension-to-backend traffic uses **HTTPS (TLS)**; unencrypted HTTP and `localhost` endpoints are rejected in production builds.
- Administrative read APIs (`/api/threats`, `/api/campaigns`, `/api/stats`) require server-side API key authentication (`VIGILO_ADMIN_API_KEY`); no permanent admin secret is embedded in the browser extension.
- Backend destination inspection enforces SSRF protection (blocking private, loopback, link-local/metadata, and non-global IPv4/IPv6 addresses), IP pinning against DNS rebinding, and strict redirect limits (max 5 hops).
- Public analysis endpoints enforce request size limits (`HTTP 422`) and rate limiting (`HTTP 429`).

---

## 6. User Controls & Data Deletion

- **Pause / Disable Protection:** Toggle protection **OFF** at any time from the VIGILO extension popup.
- **Clear Local Extension Data:** Uninstall the extension or clear extension storage in Microsoft Edge (`edge://extensions`).
- **Request Backend Deletion:** Users can request deletion of any persisted threat record by emailing [ansh988820@gmail.com](mailto:ansh988820@gmail.com) with the domain or `analysis_id`. *(Self-service automated deletion endpoints are not yet implemented.)*

---

## 7. Changes to This Policy

Updates to this policy will be published at `[PUBLIC_PRIVACY_POLICY_URL]` with an updated "Last Updated" date.
