## What this changes

## Checklist

- [ ] `node scripts/csp.js` after touching an inline `<script>` or `<style>`
- [ ] `node scripts/check.js index.html` and `node scripts/test-engine.js` pass
- [ ] A matching change comes with the vector that failed before it (`scripts/test-engine.js`)
- [ ] A catalog change was verified: `node scripts/verify-catalog.js --only=<typed form>`
- [ ] A change to the view updates `TOUR` and bumps `TOUR_VERSION`
- [ ] No new host in the Content Security Policy, no `style=` attribute, no inline handler
