# scanoss-yocto reference

How the script works in detail. For a quick start see the [README](../README.md).

`scanoss-yocto.py` builds **one SPDX 2.2 JSON SBOM of a Yocto image** from the SPDX archive the build writes. For each recipe it adds the upstream component SCANOSS identifies, the licenses SCANOSS knows for it, and, optionally, what a scan of the recipe's sources finds.

![What happens to each recipe](scanoss-yocto-flow.png)

The SBOM is a best effort based on the data SCANOSS has. A person or an agent should still review the licenses, starting with the lists at the end of the run.

## What you get

- **What is installed in the image**: every package the image contains, the recipe each one was generated from, and Yocto's runtime and build dependencies. Recipes that are only needed to build are included and marked. Host tools (`-native`, `-cross`, `nativesdk-`) are left out.
- **A Package URL (PURL) per recipe**, and an annotation that says how SCANOSS identified it.
- **Licenses**: `licenseDeclared` is always what Yocto declares. `licenseConcluded` is what SCANOSS knows for the identified component and version. If SCANOSS has nothing, it is the declared license when the source scan finds the same license. Otherwise it is `NOASSERTION`.
- **With `--sources`**: for each recipe, the open-source components found in its files and the license evidence, as annotations.

## Requirements

- Python 3.9 or later, and `zstd`
- `scanoss-py` 1.54 or later for `--sources`: `pip install scanoss`
- `git`, only to check the kernel's patches
- A SCANOSS API key in `SCANOSS_API_KEY`
- the `scanoss_yocto` directory next to `scanoss-yocto.py`: clone the repository instead of copying one file

Tested with the SPDX 2.2 output of Yocto Scarthgap and of Honister (see [Known limits](#known-limits)).

## Run

```bash
export SCANOSS_API_KEY=<your key>
./scanoss-yocto.py tmp/deploy/images/<machine>/<image>-<machine>.rootfs.spdx.tar.zst \
    --downloads <DL_DIR> --sources tmp/deploy/spdx/recipes -o sbom-<machine>.spdx.json
```

| Option | Meaning |
|---|---|
| `--downloads DIR` | the build's `DL_DIR`; the source files found there are hashed to identify recipes |
| `--sources DIR` | the recipes' sources, each scanned with `scanoss-py`: the folder with Yocto's `recipe-<name>.tar.zst` archives, or one directory per recipe |
| `--tmp-dir DIR` | where a source archive is extracted while it is scanned (default: the system temporary directory) |
| `--scan-dir DIR` | where scan results are kept and reused (default `scanoss-scans`) |
| `--scanoss-py CMD` | how to run scanoss-py (default `scanoss-py`) |
| `--scanner NAME` | the scanner for `--sources`: `scanoss-py` (default) or `scanoss-cli` (see below) |
| `--scanoss-cli CMD` | how to run scanoss-cli, with `--scanner scanoss-cli` (default `scanoss-cli`) |
| `--scan-kernel` | with `--sources`, also scan the recipe that builds the Linux kernel (skipped by default, see below) |
| `--hashes-only` | send no download URLs, only file hashes |
| `--api-url URL` | SCANOSS API base URL (default `$SCANOSS_API_URL`, else `https://api.scanoss.com`) |
| `-o FILE` | output file (default `sbom.spdx.json`) |

All options are optional:

- Without `--downloads`, only the MD5s the Yocto SPDX records and the URLs are used, so fewer recipes are identified.
- Without `--sources`, nothing is scanned: the run takes seconds, and the SBOM says nothing about code from other projects inside the recipes.

While it runs, the script prints one line per scanned recipe and, at the end, a summary and the list of shipped recipes it could not identify. If the SCANOSS API cannot be reached or refuses the key, the script stops with a message and writes nothing; scans already done are kept.

## What is sent to SCANOSS

No source file and no file content leaves your machine.

- **To identify recipes**, per source download: the MD5 of the file, the recipe name and version, and the download URL, including URLs on your own servers. A URL with credentials or a port, and `ssh` or `file` URLs, are never sent; `;params`, query strings and fragments are removed. Use `--hashes-only` to send no URLs at all.
- **For licenses**: the PURL and version of each identified component (`POST /v3/licenses` and `POST /v3/license/evidence`).
- **With `--sources`**: what `scanoss-py scan` sends, for every recipe directory including your own code: file fingerprints and the files' relative paths.

## How a recipe is identified

Yocto knows a component by its source download (URL and checksum), not by a PURL. The script sends the hash of each source file to SCANOSS (`POST /v3/components/resolve`), which answers with candidate components. A recipe is identified only in these cases:

| Level | When | PURL written to the SBOM |
|---|---|---|
| `file+url` | the file's hash matches the component its download URL names | that component's PURL |
| `url` | the download URL names the component and SCANOSS has the recipe's version | that component's PURL |
| `git-repo` | a git source (`git://`, `git+https://`, `gitsm+…`) whose URL names the repository (a URL rule, with the recipe's name, and not just the parent project), even though SCANOSS does not know the commit or the version: the knowledge base keeps git releases by tag, rarely by commit | that repository's PURL at the commit Yocto fetched (`pkg:github/nxp-imx/linux-imx@0123456…`); the recipe's version when the SPDX gives no commit |
| `file` | the file's hash matches a component with the recipe's name. Same file, but the origin is not confirmed: it can be a mirror or a distribution package | built from the Yocto recipe |
| `scan` | none of the above, but the source scan points to one project (needs `--sources`; a project's copies, the same name under another owner or host, are counted together): a candidate that matches at least half of the recipe's scanned files, or a component the resolve API did not propose that matches at least 10 files and is named like the recipe: half of them when its name is the recipe's (`json-c`), 70% when the names only contain one another (`util-linux` for `util-linux-libuuid`) | built from the Yocto recipe |

Anything else (a candidate found only by name, a tarball whose URL names a component SCANOSS knows without that version) is not used. For a `git-repo` recipe the licenses are asked without inventing a version; SCANOSS answers with another version's, so they are only written as an annotation (see [Licenses](#licenses)).

A PURL "built from the Yocto recipe" is `pkg:generic/<recipe>@<version>?download_url=<URL>` (or `vcs_url=` for git sources). When the download URL confirms the identification, the SBOM has SCANOSS's PURL, also when its type is one SCANOSS uses beyond the [purl-spec](https://github.com/package-url/purl-spec) registry (`pkg:gitlab/…`, `pkg:gnu/…`, `pkg:sourceforge/…`). In every case the SCANOSS identification, its level and the other candidates are in an annotation on the recipe.

The summary separates the recipes that are not identified in two groups. **No source to look up**: recipes with nothing to ask SCANOSS about, because they have no download (packagegroups, configuration) or only `ssh` / `file` URLs (your own code). **No single component confirmed**: recipes with a public source for which SCANOSS could not confirm one component as the origin. Either the file hash and URL are not known (sources on servers SCANOSS has no rule for, files not in the knowledge base), or the source scan found matches spread over several components. What the scan found is in the recipe's annotations.

## The source scan

`--sources DIR` is the folder where the build writes its per-recipe source archives, `recipe-<name>.tar.zst`: `tmp/deploy/spdx/recipes`, `tmp/deploy/spdx/2.2/recipes` or `tmp/deploy/spdx/<machine>/recipes`, depending on the Yocto version. The script extracts one archive at a time into `--tmp-dir`, scans it and removes the extracted copy, so the largest recipe (the kernel, about 1.5 GB extracted) is what the temporary directory must hold. Already extracted sources work too: one directory per recipe, named `<recipe>`, `<recipe>-<version>` or `recipe-<recipe>`. Each recipe shipped in the image is scanned on its own; build-only recipes are not scanned.

The recipe that builds the Linux kernel is not scanned unless `--scan-kernel` is given: it takes most of the scan time, and its tens of thousands of files match hundreds of kernel trees, so the scan neither identifies it nor says anything usable about its license. It is found by the packages it produces (`kernel-<version>`, `kernel-image…`, `kernel-base`, `kernel-modules`, `kernel-vmlinux…`), so this works for `linux-yocto`, `linux-raspberrypi`, `linux-imx` and others. Recipes that build out-of-tree modules (they produce only `kernel-module-<name>` packages) are scanned as usual. The skipped recipe gets a `Source scan skipped` annotation and is listed in the summary. What your patches add to the kernel is scanned on its own (next section).

Scan results are kept in `--scan-dir` at two levels:

- **Per recipe**: while a recipe's archive (or directory tree), its version and its identification stay the same, its result is reused without extracting anything.
- **Per file**: otherwise every file of the recipe is hashed, and only the files with no result yet are scanned (copied, at the same relative paths, into a directory of their own and scanned with the same identified component). A result is reused for the same file content (MD5) with the same identified component, in any recipe and at any path; files `scanoss-py` skips (binary, too small, by name or extension) are recorded with their path and not sent again. The cached and new results make the recipe's results file, the same as a scan of every file. The cache is in `--scan-dir/file-cache/`, one compressed file per identified component; old entries stay.

A scan that fails is reported and skipped, and the cache is left as it was; the next run retries it.

`--scanner scanoss-cli` scans with `scanoss-cli` (the batch scanner, `/v3/wfp/scan`) instead of `scanoss-py`. It is faster, but when SCANOSS knows the identified component under a mirror it does not follow the identification as `scanoss-py` does, so more files end up under forks; that is why `scanoss-py` is the default. Its results are converted to `scanoss-py`'s shape (each file's best match, the component's declared licenses) and cached apart, so the two scanners' results never mix.

What the scan is used for:

- **It checks the identification.** If the identified project matches less than half of the recipe's files (its files under the same name at another owner or host count: they are copies of it) and another project matches more of them, the recipe gets a `Check the identification` annotation (recipes with fewer than 10 files are not checked) and is listed in the summary. Files under directories that hold bundled dependencies (`cargo_home`, `vendor`, `vendored`, `_vendor`, `node_modules`, `third_party`, `third-party`, `thirdparty`, `3rdparty`, `external`) are left out of that share: a Python package with Rust code can ship more files of vendored crates (under `cargo_home`) than of its own. If counting them gives the component a higher share (a project whose own code is in a directory named `external`), they are counted. A recipe whose files are all in such directories is not flagged. Those files still appear under code from other components.
- **It can identify a recipe** (level `scan`, above). A recipe that builds one part of a project (`util-linux-libuuid` of `util-linux`: the recipe's name is the project's plus a suffix) does not take the project's licenses: they are an annotation only, as are the project's root license files. Files under vendored-dependency directories are left out of the shares, as for the check. A component the resolve API did not propose (`pkg:github/karelzak/util-linux` for `util-linux-libuuid`, `pkg:github/eggert/tz` for `tzdata`) needs more: at least 10 files, and a name that is the recipe's (then half of the files is enough, as for a proposed one) or contains it or is contained in it (`tz` and `tzdata`; then at least 70%), so that a few files, a kernel spread over hundreds of components, a repackaging (`deadsnakes/python3.12-nightly` for `python3`) or a collection that copies the project are not taken for it. The annotation says `not proposed by the resolve API`, and the version is the recipe's: the scan names the component, not reliably its version. Its licenses are asked for that version and used only if SCANOSS knows it.
- **It can confirm the declared license.** When one component matches at least half of the files and every license it declares is within the recipe's declared license, the declared license is written to `licenseConcluded` (unless SCANOSS's license data already set it).
  When it does not, the `Source scan:` annotation names the dominant component, its share of the files and the licenses it declares, and says whether they are within the recipe's declared license. That annotation is about the license only; whether the recipe is identified is in its identification annotation.
- **It lists code from other components.** Each scanned recipe gets an annotation with the other components whose files were found in its sources, with file counts (`Code from other components found in this recipe's sources…`). They are not added as packages: a match means the file also exists in that component, which is often a project that copied it. The full per-file results are in `--scan-dir`.
- **It records license evidence**: the licenses seen, with where they were seen.

A license reported by the scan is never written to `licenseConcluded`. Scans of open-source code often match files that other projects copied, and those projects' licenses are not the recipe's.

## What your patches add to the kernel

The kernel is identified by repository and commit. With both `--sources` and `--downloads`, the script also checks what the build adds to that commit. It does not read the `.patch` files. It compares the kernel sources Yocto archives, already patched, with the original commit in the git clone Yocto keeps in `DL_DIR/git2`. So it does not matter which layer or `bbappend` a patch comes from, and the patches of one machine are found in the build of that machine: run the script once per machine.

Machines that share a build directory also share the folder of the source archives, so the kernel's archive is always the last one built. **Run the script for a machine before building the next one**, or use one `TMPDIR` per machine. The script compares the archive with the verification code in the image's SPDX: when it belongs to another build, it says so and does not check the patches.

What is scanned:

- every **new file**, whole;
- every **block of 8 or more added lines** in an existing file, on its own. Inside its file, the rest of the kernel hides it from the scanner.

The result is written as annotations of the kernel recipe: the new and modified files, and the components the added code is known from, each with its declared license, its files and its line numbers. The summary has one line per kernel. This is evidence to review: it changes neither the recipe's identification nor its `licenseConcluded`.

Short blocks are often not recognised. In a test with 30 blocks of each size copied from open-source projects, the scan found none of 6 or 8 lines, 17% of 10 lines, 70% of 15, 93% of 20 and all of 30. A block without a match is not proof that it is your own code. As in any scan, the component named can be a project that copied the code, not the one that wrote it.

When the comparison is not possible, the summary and an annotation say why, and the run goes on. It needs:

- the kernel's `recipe-<name>.tar.zst` under `--sources`, from the same build as the image;
- a kernel fetched with git, with its commit in the SPDX (Honister's SPDX has no commit);
- the full clone in `DL_DIR/git2`. A `DL_DIR` that keeps only mirror or shallow tarballs (`git2_….tar.gz`, `gitshallow_….tar.gz`) does not have it.

The comparison reads the clone and never changes it. It extracts the kernel into `--tmp-dir` (about 1.5 GB, removed at the end) and takes about a minute in every run; the scan results are reused. Recipes that build out-of-tree modules (`inherit module`) are not part of this: they are scanned in full, like any other recipe.

## Reading the summary

The run ends with a summary and the lists below, each only when it has entries. Each list says what to do with it.

| List | What it means | What to do |
|---|---|---|
| `Check these identifications (the scan does not support them)` | The source file identifies one component, but the scan matched it in less than half of the recipe's files (vendored files aside) and another component in more of them. Usually the file is known under a mirror. | Review. The SBOM PURL is built from the Yocto recipe in these cases; the annotation names both components. |
| `SCANOSS license adds a copyleft the declared one does not cover` | `licenseConcluded` (SCANOSS) has a copyleft license the declared one does not cover, at least as strong as the strongest declared one (same rule as for root license files below). | Review first. The declared license is never changed. |
| `SCANOSS license differs from the declared one (other licenses)` | `licenseConcluded` names another license family that is not such a copyleft: permissive variants (`MIT-open-group` against `MIT`, `BSD-2-Clause` against `BSD-3-Clause`), a minor version (`LGPL-2.1` against `LGPL-2.0-or-later`). | Review. The declared license is never changed. |
| `SCANOSS license differs only in form (-only / -or-later) or names part of the declared one` | Every license SCANOSS gives is in the declared one by family: `GPL-2.0` against `GPL-2.0-or-later`, or `LGPL-2.1` for a recipe declared `GPL-2.0-or-later AND LGPL-2.1-or-later`. | Usually nothing; SCANOSS writes licenses as its data has them. |
| `Detected copyleft license not in the declared one (root license files)` | A license file at the root of the identified release names a copyleft license the declared one does not cover, at least as strong as the strongest one it declares (GPL-3.0 in a GPL-2.0-only recipe, GPL in an LGPL one, MPL in a permissive one). Two detectors must agree on the license family in that file: one detector alone often reads a mention as the license (the GPL named in an LGPL text). A declared license covers the same license in the same major version or an earlier one, or a later one when it is `-or-later`; LGPL-3.0 covers the GPL-3.0 text its releases ship. License files of tests (`COPYING.TESTS`) are left out. Permissive variants and weaker licenses are only in the annotations. The line says which license, in which file, and the version when it is the closest one SCANOSS has. | Review the file. Nothing in the SBOM's license fields comes from it. |
| `No single component confirmed: matches were found…` | The scan found the recipe's files in several components and none could be confirmed as its origin. The line shows the one with most files. | See the recipe's annotations for the components found. |
| `No single component confirmed: not found by file hash or URL` | SCANOSS does not know this source file or its URL. | Run with `--sources` if you did not; otherwise nothing. |
| `No source to look up` | The recipe has no download, or only `ssh` / `file` URLs: your own code, configuration, packagegroups. | Nothing. |
| `Scan failed, run again to retry` | The scanner failed on these recipes; the rest of the run is complete. | Run again: only these are scanned. |
| `Kernel not scanned; --scan-kernel scans it` | The recipe that builds the Linux kernel was not scanned (the default). | Nothing, or run with `--scan-kernel`. |
| `What the patches add to the kernel` | How many files the build adds or modifies in the original kernel commit, and the components that code is known from. | Review the components and their licenses in the recipe's annotations. |
| `Kernel patches not checked` | The kernel could not be compared with its original commit. The line says why. | See [What your patches add to the kernel](#what-your-patches-add-to-the-kernel). |

## Licenses

- `licenseDeclared` is Yocto's, for recipes and installed packages.
- `licenseConcluded` of a recipe comes from the SCANOSS license data for its identified component and version (`POST /v3/licenses`). When the recipe was identified by its file's hash and SCANOSS has no license for that component, the other components known for the same file and with the same name are tried; the annotation names the one used. When every license SCANOSS returns is already in the declared expression, the declared expression is kept (so `Apache-2.0 OR MIT` stays a choice).
- Only the recipe's version counts. A candidate SCANOSS knows without that version (its version match is not exact or approximate, or it carries `VERSION_NOT_FOUND`) is never used for licenses: another version of a project can have another license (`dosfstools` 4.x is GPL-3.0, 2.11 is GPL-2.0). When the identified component itself lacks the version, or `/v3/licenses` answers for another version than the one asked, its licenses are written as an annotation that names the version they belong to (`Licenses SCANOSS has for …; not used as licenseConcluded: …`), never as `licenseConcluded`.
- An installed package takes its recipe's `licenseConcluded`, unless it declares a different license than the recipe.
- Every license expression written is valid SPDX 2.2: deprecated ids are written in their current form, ids that are not on the SPDX list become `LicenseRef-…` (defined in `hasExtractedLicensingInfos`). A license from SCANOSS is written as SCANOSS returns it: when it returns `GPL-2.0` or `GPL-2.0-only` and the recipe declares `GPL-2.0-or-later`, `licenseConcluded` shows the SCANOSS value and the recipe is listed as a difference.
- The run ends with the recipes where the SCANOSS license differs from the declared one, in three lists: a copyleft the declared license does not cover, other licenses, and differences of form only (see Reading the summary). The declared license is never changed; review the first list first.

### Licenses detected in the root license files

For each identified recipe, the script also asks `POST /v3/license/evidence` which licenses SCANOSS detected in the files of that release. When SCANOSS has no evidence for the recipe's version, it answers with the closest version it has (`on_version_not_found: show_closest_lt`, and `show_related_results` for packages); that version is used only when it has the same major number as the recipe's, and the annotation names it (`… of version 1.4.0 (SCANOSS has no evidence for 1.2.0; it is the closest version it has)`). It keeps only the release's own license files at its root: names starting with `LICENSE`, `LICENCE`, `COPYING` or `COPYRIGHT` (any case), and `NOTICE` files, reported apart as notices. "At the root" is at the top of the release, or one level down when every file is in one directory (`zlib-1.3.1/LICENSE`). Names that mark tooling or other projects (`LICENSE-BUILDTOOLS` in libffi, `THIRD-PARTY-…`; markers `THIRD`, `TOOL`, `VENDOR`, `BUNDLE`, `DEPEND`, `EXTERNAL`, `TEST`) are left out.

Each root file gets an annotation such as `Detected by SCANOSS in the root license file LICENSE: Zlib (licensecheck, scancode)`, with each license once and the detectors that found it. This is evidence of what the project says about itself: it is never written to `licenseDeclared` or `licenseConcluded`. The summary counts the recipes with any (and how many from the closest version), and lists under `Detected copyleft license not in the declared one (root license files)` the copyleft licenses the declared one does not cover (see Reading the summary; notices are not compared). For a recipe that builds one part of a project (`util-linux-libuuid`), the project's root files are annotated as the project's and not compared.

The evidence store does not cover every component yet; for most it answers that it has nothing, and those recipes get no annotation. If the service fails, a warning says so and the SBOM is written without these annotations.

## GitLab CI

```yaml
scanoss:
  stage: test
  image: python:3.12-slim
  needs: [build-image]          # the job that builds the image and keeps DL_DIR and tmp/deploy
  parallel:
    matrix:
      - MACHINE: [<machine>]    # one entry per machine
  before_script:
    - apt-get update -qq && apt-get install -y -qq zstd git
    - pip install -q scanoss
    - git clone -q --depth 1 https://github.com/scanoss/scanoss-yocto.git /opt/scanoss-yocto
  script:
    - /opt/scanoss-yocto/scanoss-yocto.py tmp/deploy/images/$MACHINE/<image>-$MACHINE.rootfs.spdx.tar.zst --downloads downloads --sources tmp/deploy/spdx/recipes -o sbom-$MACHINE.spdx.json
  cache:
    key: scanoss-scans-$MACHINE
    paths: [scanoss-scans/]     # recipes that did not change are not scanned again
    when: always                # keep finished scans even if the job fails
  artifacts:
    paths: [sbom-*.spdx.json]
```

- `SCANOSS_API_KEY` goes in the project's CI/CD variables (masked).
- `--downloads` points at the build's `DL_DIR` (`downloads` above).
- Yocto writes the per-recipe source archives (`recipe-<name>.tar.zst`) only when the build sets both `SPDX_INCLUDE_SOURCES = "1"` and `SPDX_ARCHIVE_SOURCES = "1"`. A recipe restored from the sstate cache has no archive; it is then not scanned, and the summary counts it under "No sources under --sources".

## Known limits

- **Honister**: its SPDX records one source URL per recipe and no checksums. The file found in `DL_DIR` is hashed without being checked against a checksum, only the recipe's first source is used, and git sources carry no commit, so they are identified by URL and version.
- A download that Yocto saves under another name (`;downloadfilename=`) is not found in `DL_DIR`, because the Scarthgap SPDX does not record that name. The recipe can still be identified by its URL.
- Recipes that share another recipe's source (for example `libgcc` and `gcc-runtime`, built from the gcc sources) have no download of their own and are not identified.
