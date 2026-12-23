# HailBytes ASM Scan - GitHub Action

Trigger a HailBytes ASM scan from GitHub Actions, optionally wait for
completion, and upload the SARIF report to GitHub Code Scanning.

- **Gate deploys on your external attack surface.** Scan the hosts a release
  exposes and fail the job on critical or high findings.
- **Block only what's new.** With `fail-on-new-only`, a pull request fails only
  on findings its change introduced, not on existing tech debt.
- **See results in GitHub.** Findings land in the Security tab as Code Scanning
  alerts by way of SARIF.
- **Feed the inventory.** `mode: ingest` pushes SBOMs or asset lists from
  earlier steps into HailBytes.

## Requirements

This action drives a **HailBytes ASM** instance that runs in your own AWS or
Azure account. Your scan data stays in your cloud. If you don't have an
instance yet, deploy one from a marketplace:

- [HailBytes ASM on AWS Marketplace](https://aws.amazon.com/marketplace/pp/prodview-66d5bswmbtfhs)
- [HailBytes ASM on Azure Marketplace](https://marketplace.microsoft.com/en-us/product/virtual-machines/lcmcon1687976613543.hardened_ubuntu_with_rengine)
- [Product overview](https://hailbytes.com/asm/?utm_source=github&utm_medium=marketplace&utm_campaign=asm-scan-action)

Then create an API key in ASM and store it as the `HAILBYTES_API_KEY`
repository secret.

## Usage

```yaml
jobs:
  asm-scan:
    runs-on: ubuntu-latest
    permissions:
      security-events: write   # to upload SARIF
    steps:
      - uses: hailbytes/asm-scan-action@v1
        id: scan
        with:
          api-url: https://asm.example.com
          api-key: ${{ secrets.HAILBYTES_API_KEY }}
          project: prod
          target: example.com
          fail-on: critical,high
      - uses: github/codeql-action/upload-sarif@v3
        if: ${{ always() && steps.scan.outputs.sarif-path != '' }}
        with:
          sarif_file: ${{ steps.scan.outputs.sarif-path }}
```

## Inputs

See `action.yml` for the canonical list. Highlights:

| Input          | Default            | Description                                                  |
|----------------|--------------------|--------------------------------------------------------------|
| `mode`         | `trigger`          | `trigger` (start a scan) or `ingest` (POST asset JSON).      |
| `wait`         | `true`             | Block until the scan finishes and download SARIF.            |
| `timeout-minutes` | `30`            | Hard cap on the wait.                                        |
| `fail-on`      | `critical,high`    | Comma-separated severities that fail the workflow.           |

## Ingest mode

If you want to push assets discovered by another step (Trivy SBOM,
CycloneDX export, or just a hand-rolled JSON file) into HailBytes
without waiting for a scan:

```yaml
- uses: hailbytes/asm-scan-action@v1
  with:
    api-url: https://asm.example.com
    api-key: ${{ secrets.HAILBYTES_API_KEY }}
    project: prod
    mode: ingest
    ingest-file: ./assets.json
    credential-id: '42'
  env:
    HAILBYTES_WEBHOOK_SECRET: ${{ secrets.HAILBYTES_WEBHOOK_SECRET }}
```

The asset webhook signs payloads with the secret stored on the matching
`CloudCredential`. By default the action signs with `api-key`; set
`HAILBYTES_WEBHOOK_SECRET` to override.

## Outputs

| Output         | Mode         | Notes                                                  |
|----------------|--------------|--------------------------------------------------------|
| `scan-id`      | trigger      | The HailBytes scan id.                                 |
| `scan-status`  | trigger+wait | `success`, `failed`, or `timeout`.                     |
| `sarif-path`   | trigger+wait | Path to the downloaded SARIF file.                     |
| `ingest-count` | ingest       | Number of assets accepted by the webhook.              |
| `new-finding-count` | trigger+wait | Findings counted for `fail-on` (net-new only with `fail-on-new-only=true`). Not set when `fail-on` is empty. |

In `trigger` + `wait` mode the step exits non-zero (failing the job) when
the scan times out, when the scan itself fails or is aborted, or when a
finding matches `fail-on`. A failed/aborted scan is never treated as a
pass — the action does not evaluate the (partial or empty) report in that
case.

## Releasing

Releases are cut from the maintainers' source repository. Do not edit the
public `hailbytes/asm-scan-action` copy directly; fix bugs in the source and
re-publish.
