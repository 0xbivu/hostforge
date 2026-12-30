# Dependency notices for portable packages

The offline package builder copies the root license, copying and notice files for each external Cargo package. It uses the following local supplements only when the exact name and version match a package with no standalone notice. The release retains the complete Cargo license expression in both the inventory and SBOM. HostForge and its binary crate use the root MIT license.

| Package | Local file | Basis |
| --- | --- | --- |
| cms 0.2.3 | Apache-2.0.txt | The crate offers Apache-2.0 or MIT. The supplement uses the Apache option. |
| debversion 0.5.6 | Apache-2.0.txt | The crate declares Apache-2.0. |
| iced-x86 1.22.0 | iced-x86-MIT.txt | [Upstream license at the published source revision](https://github.com/icedland/iced/blob/cae65b1e90451f22c65f580d4acc752c8a486754/LICENSE.txt) |
| lazy-regex-proc_macros 3.6.2 | lazy-regex-MIT.txt | [Workspace license](https://github.com/Canop/lazy-regex/blob/3263b3380ef7ca68f134340a44da87b34311edb8/LICENSE), identical to the license shipped in lazy-regex 3.6.2 |
| yaxpeax-arm 0.5.0 | yaxpeax-arm-0BSD.txt | The crate declares 0BSD. The [SPDX permission and disclaimer](https://spdx.org/licenses/0BSD.html) follow an attribution to the listed author. |
| block2 0.6.2, dispatch2 0.3.1, objc2 0.6.5, objc2-encode 4.1.0 | objc2-LICENSE.md | The four published source revisions carry identical upstream notices. See the [block2](https://github.com/madsmtm/objc2/blob/b4167b582b2f75f9a1be75495c41b765344fd03c/LICENSE.md), [dispatch2](https://github.com/madsmtm/objc2/blob/8852b424193ca41602281b3d7540d7c8ed51e49a/LICENSE.md), [objc2](https://github.com/madsmtm/objc2/blob/d7d2fa23ceaa5e6096c923b081040e5d81b3b9df/LICENSE.md) and [objc2-encode](https://github.com/madsmtm/objc2/blob/8d214f5477365ffcbcbb7de058c86ed9a518efb7/LICENSE.md) sources. |

The [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0) text came from the local system's common licenses directory. Source revisions above came from the crates' packaged Cargo VCS metadata. Review new versions before changing the mappings in `scripts/release_notices.py`. Check target-specific redistribution obligations, including SDK terms, before releasing any platform package. Automated checks compare declared licenses and notice bytes.
