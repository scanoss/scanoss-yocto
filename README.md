# scanoss-yocto

Builds one SPDX 2.2 SBOM of a Yocto image from the SPDX archive the build already writes, and adds what SCANOSS knows about each recipe: its upstream component (PURL), its licenses and, optionally, the open-source code found in its sources.

The SBOM is a best effort based on the data SCANOSS has. Review the licenses, starting with the lists printed at the end of the run.

## Requirements

- Python 3.9 or later, and `zstd`
- A SCANOSS API key
- `scanoss-py` 1.54 or later, only to scan sources: `pip install scanoss`

Tested with Yocto Scarthgap and Honister.

## Usage

```bash
git clone https://github.com/scanoss/scanoss-yocto.git
export SCANOSS_API_KEY=<your key>

scanoss-yocto/scanoss-yocto.py tmp/deploy/images/<machine>/<image>-<machine>.rootfs.spdx.tar.zst \
    --downloads <DL_DIR> \
    --sources tmp/deploy/spdx/recipes \
    -o sbom.spdx.json
```

- `--downloads`: the build's `DL_DIR`. Its files are hashed to identify more recipes.
- `--sources`: the source archives of the recipes, to scan them. The build must set `SPDX_INCLUDE_SOURCES = "1"` and `SPDX_ARCHIVE_SOURCES = "1"`. Without this option the run takes seconds. The first scan is slow; later runs reuse its results.

The Linux kernel is not scanned unless you add `--scan-kernel`, but with both options above the code your patches add to it is.

## How it works

1. **Identify** each recipe by the hash and the download URL of its source. SCANOSS's PURL is used only when the URL confirms the origin.
2. **Scan** the sources, with `--sources`, to check the identification and note code from other projects.
3. **Conclude licenses** from SCANOSS data for the exact version. The license Yocto declares is never changed, and without enough evidence the result is `NOASSERTION`.

No source code leaves your machine: only hashes, fingerprints, file paths, recipe names and versions, and download URLs without credentials. `--hashes-only` sends no URLs.

All options, the review lists, a GitLab CI example and the known limits are in the [reference](docs/REFERENCE.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Never attach SBOMs, scan results or logs to an issue: they describe the product they come from.

## License

[MIT](LICENSE)
