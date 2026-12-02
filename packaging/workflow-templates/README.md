# Production workflow templates

These are reference copies of the original vendor build/sign/package/publish
workflows. They are outside .github/workflows so they cannot run automatically
in this source repository. Official production operations remain separately
configured and approved by the maintainers.

For independent distributions, review all signing identities, trust roots, storage
locations, credentials and approval rules before adapting a workflow. Never use
production credentials in pull-request jobs. See docs/release-runbook.md.
