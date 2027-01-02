# EU CRA 2026/2027 SBOM & Art. 14 ENISA Linter

> **Free Local Preflight** (SBOM stays on disk) | **[Free Browser Score + ENISA Kit](https://tryouraitools.com/tools/eu-cra-sbom-enisa-kit/?utm_source=github&utm_medium=readme_top&utm_campaign=eu_cra_2026)** | **[$9 30d Hosted MCP Solo (1,000 calls)](https://www.creem.io/product/prod_34dKCEf27Tx4xWTisGufUx)** · **[$49 90d Team Pass (5 devs, 15,000 calls)](https://www.creem.io/product/prod_1CENIyBiLdpYRZkObnGTce)** (one-time, zero auto-renew, shared across 5 Track B gateways; excludes `eu-trade-api.tryouraitools.com`) · **[Claim API Key](https://secops-api.tryouraitools.com/claim)**

![EU CRA 2026/2027 SBOM & Art. 14 ENISA Linter](media/hero-linear-1200x627.png)

![EU CRA 2026/2027 5s Red/Green Demo](media/demo-5s.gif)

![EU CRA 2026/2027 SBOM & Art. 14 Overview](media/eu-cra-sbom-art14-readme-1200x627.png)

**[Install from Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=flyinghippo.eu-cra-sbom-art14-linter)** · Quick Open: `ext install flyinghippo.eu-cra-sbom-art14-linter`

```bash
code --install-extension flyinghippo.eu-cra-sbom-art14-linter
```

## Try in 5 Seconds (No SBOM File Needed)
1. Press `Ctrl+Shift+P` (`Cmd+Shift+P` on macOS).
2. Run **`EU CRA Linter: 1-Click Try Sample Broken SBOM (5s Demo)`**.
3. Inspect the instant red/green scorecard flagging missing Annex I Part II SBOM fields and Art. 14 `24h` reporting gaps locally before running on production repos.
4. Optional: after purchasing a Hosted MCP Pass, click **Open in VS Code & Auto-Activate** on the `/claim` receipt page (`checkout_id` only, stored in VS Code `SecretStorage`, zero raw keys in URLs).



Audit **CycloneDX / SPDX SBOMs**, **`security.txt`**, and **`.cra-enisa.json`** readiness manifests against **Regulation (EU) 2024/2847 (EU Cyber Resilience Act)** - Article 14 reporting (**in force since September 11, 2026**: `24h` early warning, `72h` detailed notification, `14-day` final report) and Annex I Part II SBOM completeness (full compliance **December 11, 2027**).

> Technical SBOM/config conformance preflight only; not legal advice or ENISA certification under Regulation (EU) 2024/2847.

## Free Local Scan vs Optional Hosted Plans
- **Free Local Static Linter ($0)**: Unlimited scans in VS Code, Cursor, Windsurf, VSCodium, and CI (`src/cli.js`).
- **Free Hosted Sandbox (`2 free calls/day per IP`)**: Optional live preflight via [secops-api.tryouraitools.com/docs](https://secops-api.tryouraitools.com/docs) (`POST /mcp`).
- **30-Day Solo Pass ($9 one-time, zero auto-renew)**: 1,000 live calls / 30 days + SARIF 2.1.0 export ([Get $9 Solo Pass](https://www.creem.io/product/prod_34dKCEf27Tx4xWTisGufUx)).
- **90-Day Team Pass ($49 one-time, zero auto-renew)**: Up to 5 devs, 15,000 calls / 90 days shared across 5 Track B gateways ([Get $49 Team Pass](https://www.creem.io/product/prod_1CENIyBiLdpYRZkObnGTce)).
- **Claim API Key**: [secops-api.tryouraitools.com/claim](https://secops-api.tryouraitools.com/claim)
- **Browser Companions**: [EU CRA SBOM & ENISA Kit](https://tryouraitools.com/tools/eu-cra-sbom-enisa-kit/?utm_source=github&utm_medium=readme&utm_campaign=eu_cra_2026) · [Art. 14 24h Early Warning Generator](https://tryouraitools.com/tools/eu-cra-article-14-24h-early-warning-generator/?utm_source=github&utm_medium=readme&utm_campaign=eu_cra_2026)

## Local Test & Package
```bash
npm test
npm run package
```

## Feedback & Reviews

Found a real issue caught before CI/prod? Please [leave a quick review on VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=flyinghippo.eu-cra-sbom-art14-linter&ssr=false#review-details) (or open a GitHub issue) so we can prioritize new checks.
