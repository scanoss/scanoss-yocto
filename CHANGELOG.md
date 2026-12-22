# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- The code that kernel patches add is scanned, with `--sources` and `--downloads`: the build's kernel is compared with its original commit, and new files and blocks of added lines are scanned on their own. The result is in the kernel recipe's annotations and in the summary.

### Changed

- The code is split into modules, in the `scanoss_yocto` directory next to `scanoss-yocto.py`. Clone the repository instead of copying the script. Options and output are the same.
- The code has type hints, checked in CI, and its own data classes and error. Options, messages and output are the same.

### Fixed

- With `--sources` pointing at extracted directories, a file edited without changing its size is now scanned again. Its old result was reused. Yocto's `recipe-<name>.tar.zst` archives were not affected.

## [3.0.0]

First version in this repository.

- One SPDX 2.2 SBOM of a Yocto image (Scarthgap and Honister), with the packages installed, their recipes and their dependencies.
- Recipes identified by file hash, download URL, git repository or source scan. SCANOSS's PURL is used only when the download URL confirms the origin.
- `licenseConcluded` from SCANOSS data for the exact version, or the declared license when the scan confirms it.
- Optional source scan per recipe with `scanoss-py` or `scanoss-cli`, with results cached per recipe and per file.
- The Linux kernel is not scanned unless `--scan-kernel` is given.
- Summary with separate review lists.
