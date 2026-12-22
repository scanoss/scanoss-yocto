# Contributing

Thank you for helping. Bug reports, questions and pull requests are all welcome.

## Never attach confidential data

An SBOM, a Yocto SPDX archive, a scan result or a run log describes the product it was built for: private repository URLs, recipe names, file names and hashes. Do not put any of them in an issue, a pull request, a commit or a test.

- Reduce the problem to one public recipe (name, version, download URL) whenever you can.
- For your own recipes, use invented names and hosts: `example-app`, `git.internal.example`, commit `0123456789abcdef…`.
- If the problem only shows with your real data, say so in the issue without the data, and send it to your SCANOSS contact privately.
- Never include an API key.

## Reporting a bug

Please tell us the Yocto release, the Python version, the scanner and its version (`scanoss-py --version`), the options you used, and what you expected for which public recipe.

## Development

The code uses only the Python standard library (3.9 or later). Please keep it that way: it must run in a CI job with nothing to install but `zstd` and the scanner. `scanoss-yocto.py` only starts the `scanoss_yocto` package next to it. Start reading at `run.py`, which has the steps in order:

| Module | What it does |
|---|---|
| `model.py`, `errors.py` | the data the modules share (SPDX and SCANOSS JSON, `Image`, `Identification`, `Scan`, `Verdict`), and the error that stops a run |
| `cli.py`, `run.py`, `summary.py` | the options, the steps of a run, what is printed at the end |
| `yocto.py` | reads the build's SPDX archive |
| `sources.py`, `api.py` | what is asked to SCANOSS, and how |
| `identify.py` | which component each recipe is |
| `scanner.py`, `scan_cache.py`, `scan_results.py` | scans the sources, keeps and reads the results |
| `kernel_patches.py` | finds and scans what patches add to the kernel |
| `licenses.py`, `evidence.py`, `copyleft.py` | `licenseConcluded`, license files, what to review |
| `sbom.py` | the packages, annotations and the output file |
| `expressions.py`, `purl.py`, `locations.py`, `util.py` | SPDX licenses, PURLs, download URLs, small helpers |

```bash
python3 tests/test_scanoss_yocto.py
pip install mypy==1.20.0 && mypy    # types, strict
```

The tests need `zstd` and `git`. They use no API key and no network: a mock server on 127.0.0.1 and a fake scanner answer. CI runs both on every pull request.

- Every function has type hints. A failure the user must know about raises `ScanossYoctoError` with a clear message; only `cli.py` ends the program.
- One logical change per pull request, with a test that fails without it.
- Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`, `test:`, `chore:`.
- Update `docs/REFERENCE.md` and `CHANGELOG.md` when the behaviour changes.

## Design rules

These rules come from results on real builds. A change that breaks one needs a strong reason, explained in the pull request.

1. **The SBOM lists what is installed in the image.** Build-only recipes are marked as such, and host tools are left out. A scan match never adds a package: it only says that a file also exists in that project.
2. **Only the download URL confirms where a source comes from.** The same hash proves it is the same file, which can sit in a fork, a mirror or a distribution package. Without the URL, the PURL is built from the recipe and SCANOSS's match is an annotation.
3. **`licenseDeclared` is never changed.** It is what Yocto declares.
4. **`licenseConcluded` comes only from data for the recipe's exact version**, or is the declared license when the source scan finds the same one. Another version can have another license.
5. **`NOASSERTION` is better than a doubtful license.** Anything uncertain is an annotation or an entry in the review lists.
6. **A license found by the scan is never a conclusion.** Files are copied between projects, and the other project's license is not the recipe's.
7. **A recipe that builds one part of a project does not take the whole project's licenses** (`util-linux-libuuid` of `util-linux`).
8. **Rules are general.** No special case for one recipe, host or customer. Test a new threshold on more than one build, and say so in the pull request.
9. **No source code leaves the machine**, and credentials, `ssh` and `file` URLs are never sent.
10. **The output is valid SPDX 2.2.** `pyspdxtools -i sbom.spdx.json` must pass.

Wrong data in SCANOSS itself (a license, a component) is not fixed here with an exception: open an issue that names the public component, and we pass it to the team that maintains the data.

## License of contributions

This project is released under the MIT License. By contributing you agree that your contribution is released under the same license, and you certify that you wrote it or have the right to submit it, including your employer's permission where needed.
