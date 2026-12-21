# Audit run-4 (unit review of 0.5.2)

Made with the Cloudflare `security-audit` skill in its unit-review workflow on commit `e1246a0`
(0.5.2 plus the threat model draft): four units, a second pass over two of them, a second check
of every finding, the cross-unit pass, the history lens, the dependency check (22 packages, no
advisory), the dependency-parser step, the variant search and the chain step. No code was
executed; each finding is a source claim that a second agent checked.

`FINAL-REPORT.md` is the report as the skill wrote it. It says "INCOMPLETE" because one finding
cites a file in the source of a dependency, which is not part of this repository.

What became of the findings (numbers as in the report):

| # | Finding | State |
|---|---|---|
| 1 | Links list internal and shared addresses | fixed in 0.5.3 |
| 2 | `/import` parses 256 KiB before the session check; any form charset | fixed in 0.5.3 |
| 3, 7 | Shared login lock keeps new browsers out | fixed in 0.5.3 (no shared lock by default) |
| 4 | Link period ignores a lowered `MAX_DAYS` | fixed in 0.5.3 |
| 5 | Sessions survive the first start that records the password | fixed in 0.5.3 |
| 6 | A shared address locks out the operator or a guest | fixed in 0.5.3 |
| 8 | One address service vetoes the own-address check | fixed in 0.5.3 |
| 9 | Base image and build frontend by tag | frontend removed; base image by tag is an accepted risk (threat model N6) |
| 10 | Swallowed apt failure plus rebuild in the publish job | fixed in 0.5.3 |
| 11, 16 | `/ips.txt` gate is a fixed header list | partly fixed in 0.5.3: more headers count; a trusted proxy inside `LIST_ALLOWED_NETWORKS` is still served without `LIST_TOKEN` (start-up warning), because all-in-one BunkerWeb setups fetch the list from that address |
| 12 | IPv6 always widened to /64 | fixed in 0.5.3 (`INVITE_PREFIX_V6`, tunnel ranges refused) |
| 13 | Removal backfill misses older removals | fixed in 0.5.3 |
| 14 | Trusted proxy without client header is taken as the client | fixed in 0.5.3 |
| 15 | Example with two shared networks | fixed in 0.5.3 (alias on `bw-services`) |

Primitives: the rebuild in the publish jobs, the unpinned CI tools, the `|| true` in the
Dockerfile and the admin bootstrap in the compose example are fixed in 0.5.3. Open: any reader of
`/ips.txt` sets the "BunkerWeb picked the list up" mark (set `LIST_TOKEN` so only BunkerWeb can read).
