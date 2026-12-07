# eval-wheels

Built wheels of this fork, committed so a Cloud Batch VM can install them.

Not a source branch and not for merging. A Batch VM reaches the internet
through a Secure Web Proxy whose allowlist has no `github.com`, so a `uv`
git dependency cannot be fetched at run time -- it fails with
`response 403`. `raw.githubusercontent.com` *is* allowlisted, so a wheel
served from here installs where a clone cannot.

Each wheel lives under the short SHA of the commit it was built from, so a
run's lockfile URL says exactly which source it carries.

Delete this branch once the changes land upstream and a PyPI release
carries them; `pypi.org` is allowlisted and needs none of this.
