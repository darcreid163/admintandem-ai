# AdminTandem AI — Native

**TEST ONLY — not approved for production or WordPress.org.** This clean-history repository is the Native source lane. On the audit metadata candidate branch, the source differs from the original distributed 2.1.30 test ZIP in documentation, plugin headers and the localization domain for two existing messages only. It is the public Native source lane. Use only a separate test site with a backup.

- Canonical service: https://admintandemai.ru/mcp
- Author: Andriyanov N.G. · GPL-2.0-or-later (see [license](okean-ai-admin/LICENSE)).
- [Test download](https://admintandemai.ru/ustanovka/) · [Direct ZIP](https://admintandemai.ru/wp-content/uploads/2026/12/admintandem-ai-test.zip)
- Original baseline ZIP (not the candidate branch): 1,498,033 bytes; SHA-256 `11315c95a00ac524d03041885bfd7720a3b162996c88dbbcb2c2e9cd9416f7eb`; 96 files. `okean-ai-admin/` preserves the internal installation identity. `SHA256SUMS` records exact member content (run from plugin folder).
- No Cloud Core, licensed WoodMart files, credentials, or production records are included. The server component is maintained separately in a private repository.
- Current 2.1.30 is the Commercial test profile. The separate manually reviewed WordPress.org profile is not yet a release candidate approved for submission. Do not tag or submit this test build.

## Qualification

Initial CI verifies intake member integrity and PHP syntax on PHP 8.2 and 8.5. It does **not** close the outstanding independent audit (former issue #299), establish reproducible source-build lineage, demonstrate every tool, or validate billing. Existing audit evidence is retained privately; the open findings and acceptance criteria carry forward to the new repositories rather than being reset. This working branch is not packaged or deployed. A new distributable version and reviewed full acceptance are required before release.

## Install for testing

Download the ZIP without unpacking. In a separate test WordPress installation, choose Plugins → Add New → Upload Plugin, activate AdminTandem AI and connect using the account consent flow. Use the single canonical MCP endpoint. Do not use the test package on a production site.

