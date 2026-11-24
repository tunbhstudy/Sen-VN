# SEN WEB SEO ENGINEERING STANDARD (`SEN-STD-SEO-001`)
- **Standard ID:** `SEN-STD-SEO-001`
- **Version:** `1.0.0`
- **Applies To:** `DomainProfile == "web"` (or `seo_standard == "on"`)

## 1. Technical Crawlability (`SEO-TECH-01..04` — REQUIRED)
- `SEO-TECH-01`: Project must provide `robots.txt` (`public/robots.txt`) or `robots.ts`/`robots.js` without an unguarded blanket `Disallow: /`.
- `SEO-TECH-02`: Project must provide `sitemap.xml`, `sitemap.ts`/`sitemap.js`, or sitemap generator config (`next-sitemap.config.*`).
- `SEO-TECH-03`: Root layout/HTML or page metadata must define canonical URL (`rel="canonical"`, `alternates.canonical`, or `metadataBase`).
- `SEO-TECH-04`: Project must define custom `404`/`not-found` handling and web manifest (`manifest.ts`, `manifest.json`, or `site.webmanifest`).

## 2. On-Page Metadata & Social (`SEO-META-01..05` — REQUIRED)
- `SEO-META-01`: Root `<html lang="...">` must declare a valid non-empty BCP-47 language tag (e.g. `vi`, `en`, `vi-VN`).
- `SEO-META-02`: Entry layout/page must define a non-placeholder `title` (`10–70` chars; `> 65` emits warning; blocks `"Create Next App"`, `"Untitled"`, `"TBD"`, `"Vite + React"`).
- `SEO-META-03`: Entry layout/page must define a non-placeholder `description` (`50–170` chars; `> 160` emits warning).
- `SEO-META-04`: OpenGraph (`openGraph`/`og:title`, `og:description`, `og:image`) and Twitter card metadata must be defined.
- `SEO-META-05`: Responsive `<meta name="viewport">` (or Next.js App Router built-in viewport) must be present.

## 3. Semantic HTML & Accessibility (`SEO-SEM-01..04`)
- `SEO-SEM-01` (`REQUIRED`): At most one literal `<h1>` per page template, and at least one `<h1>` on the primary landing page.
- `SEO-SEM-02` (`RECOMMENDED`): Heading hierarchy should not skip levels (`h1 -> h3` without `h2`).
- `SEO-SEM-03` (`REQUIRED`): Every `<img>` / `<Image>` tag must have a non-empty `alt` attribute unless explicitly marked decorative (`aria-hidden="true"` or `role="presentation"`).
- `SEO-SEM-04` (`RECOMMENDED`): Layouts/pages should include semantic landmarks (`<main>`, `<header>`, `<footer>` or `<nav>`).

## 4. Structured Data (`SEO-SCHEMA-01` — REQUIRED)
- `SEO-SCHEMA-01`: Project must provide JSON-LD structured data (`application/ld+json`) referencing `https://schema.org` (`@context`) and `@type`, with valid JSON syntax for static literals.

## 5. Performance & Core Web Vitals Signals (`SEO-PERF-01..03` — RECOMMENDED)
- `SEO-PERF-01`: Images should specify `width`/`height` or use `next/image` with lazy loading where appropriate.
- `SEO-PERF-02`: External `<script src="...">` tags should use `async`/`defer` or `next/script`.
- `SEO-PERF-03`: Webfonts should use `next/font` or `display=swap` / `font-display: swap`.
