# Third-party data

- `lolrmm.json` is generated from LOLRMM (https://lolrmm.io,
  https://github.com/magicsword-io/LOLRMM), Copyright the LOLRMM authors,
  licensed under the Apache License 2.0 (`LICENSE-LOLRMM.txt`). Modified:
  trimmed to detection fields, client-only tools and generic patterns removed.
- `echap.json` is derived from Echap's stalkerware-indicators
  (https://github.com/AssoEchap/stalkerware-indicators), licensed CC BY 4.0
  (https://creativecommons.org/licenses/by/4.0/). Modified: only C2 domains of
  entries typed `stalkerware`.
- `curated.json` is our own, written from vendor documentation.

Regenerate with `scripts/gen_catalogue.py` (see its docstring for inputs).
