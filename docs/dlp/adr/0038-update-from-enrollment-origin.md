# 0038. Endpoint updates come from the enrollment origin and must match the catalog SHA-256

## Status

Accepted

## Date

2026-12-18

## Context

From product 1.3.0 an enrolled endpoint downloads a newer package for its OS and architecture ([FR-FLT-005](../requirements/FUNCTIONAL.md)). The updater must not follow a redirect to another host, and it must not install a ZIP whose digest differs from the catalog. Stable and beta rings are still Planned ([FR-FLT-013](../requirements/FUNCTIONAL.md)); this branch has one catalog.

## Decision

The Unix and Windows updaters call `GET /api/dlp/agent/update` on the HTTPS origin stored at enrollment. They send the endpoint credential, the installed product version, and the platform. Redirects are refused. A release is installed only when its version is newer and the ZIP SHA-256 matches the catalog. A damaged or older package leaves the installed version in place. The updater does not take a package from a public URL the operator types at update time.

## Consequences

The control plane chooses the package. An endpoint that cannot reach its enrollment origin stays on the installed version. Ring selection and rollback are not in this branch.

## Alternatives considered

- **Download the latest GitHub Release directly.** Rejected. The endpoint would need a second trust path, and a draft release is not a public download ([ADR 0006](0006-supply-chain-releases.md)).
- **Install any newer ZIP without checking the catalog digest.** Rejected. A replaced download would run as SYSTEM or root.
