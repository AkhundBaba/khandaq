# Software licensing

Copyright (C) 2026 Akhund Baba Software Development Services.

## First-party scope

Al-Khandaq's first-party source code, documentation, build tools and original
detection rules are licensed under GPL-3.0-only, except the first-party fleet
server and its frontend in crates/khandaq-fleet/, which are AGPL-3.0-only.
The root LICENSE contains GPLv3; crates/khandaq-fleet/LICENSE and
LICENSES/AGPL-3.0-only.txt contain AGPLv3. The version is fixed at version 3;
no automatic permission for a later license version is granted by this notice.

Shared core, time, wire-protocol and fleet-client crates remain GPL-3.0-only.
The fleet server combines them with AGPL-covered code using the licenses'
section 13 compatibility provisions. AGPL's network-source requirements apply
to the covered combination as those provisions specify. Communication over the
documented protocol alone does not relabel an independent endpoint as AGPL.

## Third-party material and branding

Third-party code, fonts, data and downloaded rules retain their own licenses and
notices; the source licenses above do not relicense those materials. See
packaging/common/THIRD-PARTY-NOTICES.txt, path-specific notices, and release SBOMs.
The bundled Mona Sans, Inter, JetBrains Mono and Noto fonts carry OFL-1.1 terms. The LOLRMM
catalogue is Apache-2.0; Echap-derived indicators carry CC-BY-4.0 attribution.
Downloaded YARA Forge sections have their own per-rule terms and filters.
Licensed Bahij fonts are not included in the public source checkout.

The applicable source licenses permit commercial use and independent forks.
Trademark rights are addressed separately in TRADEMARKS.md. Contributions use
the inbound license of their files plus the certification described in DCO;
contributors retain copyright. DCO is not permission for separate proprietary
relicensing of their work.

## Distribution and services

Covered binaries carry the applicable source-license rights; installer terms
must not take those rights away. Distributions must provide corresponding source
and required notices/build/install material under the relevant license. Modified
AGPL-covered network software must provide its users the source offer required
by that license. The license texts control the precise obligations.

Organisation keys continue to identify entitlements in official builds. The source
license permits modifying those checks; keys do not restrict source-license rights.
Paid hosting, support and separately agreed services may have their own terms.

Existing proprietary releases retain the terms originally supplied with them.
The first open-source release requires a distinct approved version/tag, matching
source and package metadata, and reviewed redistributable assets. Do not silently
replace an earlier release's artifacts or describe its old EULA as this license.
