# R11 browser audit (read-only)

Measures the staged commercial pages in a real browser. Every script performs anonymous `GET` navigations only: no form is submitted, no credential is entered, no
request carries a token. Point it at the local overlay (`python3 ../serve_overlay.py 8811`) for staged pages, or at the live origin for a baseline.

```
npm install                       # axe-core 4.14.1 (pinned)
export PLAYWRIGHT_MODULE=/path/to/node_modules/playwright   # or install playwright locally
node audit.js    http://127.0.0.1:8811 out r11 [pages,comma,list]  # 12 widths overflow, console/failed requests, axe (desktop + mobile menu open), SEO meta, lab perf
node contrast.js http://127.0.0.1:8811 pricing,login               # failing foreground/background pairs, grouped
node rules.js    http://127.0.0.1:8811 login axe-rule-id[,more]    # offending nodes for named axe rules
node offenders.js http://127.0.0.1:8811 api-docs:390               # elements wider than the viewport
node clips.js    http://127.0.0.1:8811/public.html out home        # fixed clips used for visual review
```

What this does **not** establish: Firefox/WebKit/Safari/iOS rendering (Chromium only), field (CrUX) Core Web Vitals, WCAG conformance (automated rules plus review
cover a subset of WCAG 2.2 AA; no conformance claim is made), or anything about the deployed site unless pointed at it.
