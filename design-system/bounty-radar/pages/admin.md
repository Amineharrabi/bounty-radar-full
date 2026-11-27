# Admin Page Overrides

> **PROJECT:** Bounty Radar
> **Generated:** 2026-11-27 03:07:03
> **Page Type:** Dashboard / Data View

> ⚠️ **IMPORTANT:** Rules in this file **override** the Master file (`design-system/MASTER.md`).
> Only deviations from the Master are documented here. For all other rules, refer to the Master.

---

## Page-Specific Rules

### Layout Overrides

- **Max Width:** 1400px or full-width
- **Grid:** 12-column grid for data flexibility
- **Sections:** Hero (product + live preview or status) > Key metrics/indicators > How it works > CTA (Start trial / Contact)

### Spacing Overrides

- **Content Density:** High — optimize for information display

### Typography Overrides

- No overrides — use Master typography

### Color Overrides

- **Strategy:** Dark or neutral. Status colors (green/amber/red). Data-dense but scannable.
- **Background (owner request):** absolute black `#000000`, no gradients. Neutral surfaces: card `#111111`, muted `#1C1C1C`, glass `rgba(17,17,17,.72)`.

### Component Overrides

- Avoid: Cancel paste or drop events to force manual typing
- Avoid: Block paste or require manual OTP transcription with no alternative

---

## Page-Specific Components

- No unique components for this page

---

## Recommendations

- Effects: Real-time chart animations, alert pulse/glow, status indicator blink animation, smooth data stream updates, loading effect
- Forms: Allow paste in every input and textarea, including password, email confirmation and verification code fields; validate the pasted value instead
- Security / Accessibility: Allow password managers and paste; offer passkeys OAuth or another non-cognitive method
- CTA Placement: Primary CTA in nav + After metrics
