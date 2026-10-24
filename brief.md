# HackTheBot

### Concept & Overview
A vulnerability disclosure and bug bounty platform with an internal automated Chromium Playwright bot. 

The application has strict Content Security Policy (CSP) restrictions (`frame-src 'none'`, `connect-src 'none'`, `media-src 'none'`, `font-src 'none'`, `base-uri 'none'`).

The dashboard page allows CSS `<style>` injection in search queries sanitized by Bleach (with `attributes={}` strictly prohibiting HTML attributes, preventing DOM-based XSS and form injection).

### Vulnerability & Exploitation
1. **Bi-directional CSS Injection / Sequential `@import` Leaking:**
   Using recursive `@import`, an attacker dynamically exfiltrates the bot's secret 24-character anti-CSRF token sequentially within a single 5-second bot visit.
2. **CSRF Submission:**
   Once the token is recovered, the attacker submits a report containing an auto-submitting form targeting `/set_flag`. The bot visits this report, automatically sends the authenticated `POST` request with the valid CSRF token, and awards the flag to the attacker's registered account.
