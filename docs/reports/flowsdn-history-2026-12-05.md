# flowsdn: lines, tests and hours, 2026-09-07 to 2026-12-05

Measured on the flowsdn repository at main `eb6ed11` (2026-12-05 02:41 CT), 1,320 commits on main's first-parent line, 1,335 on all branches. Counting rules are the StormKernel report's: a code line is not blank and not comment-only; test code is files under `tests/`, `*tests.rs`, `*_test.rs` and the `test/` container; docs are Markdown lines. Hours are agent-hours from commit times: a session is commits less than an hour apart, first to last plus 30 minutes. Sessions run in parallel, so hours are not wall clock.

## Totals today

| Measure | flowsdn | Cilium (baseline) | Ratio |
|---|---|---|---|
| Code lines | 92,366 Rust | 481,945 (417,688 Go + 64,257 BPF C) | 19.2% |
| Test code lines | 40,886 | 302,549 Go | 13.5% |
| Test functions | 1,181 (#[test], #[tokio::test]) | 4,123 (func Test*) | 28.6% |
| Tests per 1,000 code lines | 12.8 | 8.6 | 1.5x |
| Test lines per code line | 0.44 | 0.72 | |
| Source files | 452 .rs | 4,809 .go/.c/.h | |
| Markdown lines | 71,476 | 24,834 (its manual is reStructuredText, not counted) | |
| Agent-hours | 172.5 in 68 sessions | | |
| Code lines per agent-hour | 535 | | |

Cilium was counted at its main `5762f54e` (2026-11-24), `vendor/`, generated `.pb.go` and `zz_generated` files excluded. It is the function flowsdn replaces, not a line-for-line target: flowsdn carries no Envoy, no Hubble UI and no cloud-provider IPAM beyond Azure.

## Against the stormcos snapshot of the same day

The automated epic snapshot (stormcentral#2035, flowsdn `docs/reports/README.md`) says 96,918 Rust code lines, 999 test functions, 172.0 agent-hours and 563 lines per hour for 2026-12-05. The differences are counting rules, not code: this report splits out test code (40,886 lines) and the tools and xtask crates (4,068), and counts `#[tokio::test]` (182) as well as `#[test]` (999). All `.rs` code lines together are 133,252. Hours agree.

## Written over the project

| | Added | Deleted | Net |
|---|---|---|---|
| Rust, non-test | 117,472 | 13,666 | 103,806 |
| Rust, test | 48,204 | 4,984 | 43,220 |
| Markdown | 79,806 | 8,329 | 71,477 |

Raw lines, blanks and comments included, from `git log --numstat` on main. Net Rust non-test (103,806) against 92,366 code lines today means about 11% of what stands is blank or comment.

## Week by week

| Week of | Commits | Code lines | Test lines | Test fns | Docs lines | Hours | Sessions |
|---|---|---|---|---|---|---|---|
| 2026-09-07 | 256 | 23,252 | 11,702 | 423 | 57,922 | 17.5 | 8 |
| 2026-09-21 | 102 | 37,724 | 19,548 | 687 | 62,729 | 10.3 | 6 |
| 2026-09-28 | 60 | 39,689 | 22,105 | 717 | 63,937 | 5.8 | 3 |
| 2026-10-05 | 236 | 48,156 | 27,820 | 804 | 66,052 | 33.1 | 20 |
| 2026-10-12 | 53 | 52,338 | 28,710 | 838 | 66,668 | 10.0 | 5 |
| 2026-11-02 | 66 | 56,581 | 29,473 | 883 | 67,223 | 8.7 | 3 |
| 2026-11-09 | 33 | 58,853 | 29,913 | 903 | 67,535 | 6.4 | 3 |
| 2026-11-16 | 273 | 72,752 | 34,794 | 1036 | 69,532 | 37.1 | 10 |
| 2026-11-23 | 234 | 92,366 | 40,886 | 1181 | 71,469 | 43.1 | 9 |
| 2026-11-30 | 1 | 92,366 | 40,886 | 1181 | 71,476 | 0.5 | 1 |

No commits in the weeks of 2026-10-19 and 2026-10-26 (the project was paused). Code lines are the count at the week's last commit. The week of 2026-11-30 is one docs commit; the project has been idle since the Nov 28 batch.

Three pushes made the project: the first two weeks (37,724 code lines, 29 h), the week of Oct 5 (+8,500 code lines in 33 h, 20 sessions) and Nov 16 to 28 (+33,500 code lines in 80 h). The last two weeks wrote 36% of today's code.

## Where the code is

| Crate | Code | Test | Test fns |
|---|---|---|---|
| flowsdn-agent | 20,272 | 10,277 | 258 |
| flowsdn-bpftest | 11,084 | 194 | 7 |
| flowsdn-config | 6,500 | 2,425 | 65 |
| flowsdn-bpf | 5,526 | 0 | 0 |
| flowsdn-k8s | 5,164 | 3,237 | 77 |
| flowsdn-kvstore | 4,032 | 1,029 | 33 |
| flowsdn-scripttest | 3,931 | 2,451 | 96 |
| flowsdn-bpf-abi | 2,753 | 1,204 | 56 |
| flowsdn-cni | 2,517 | 1,139 | 42 |
| flowsdn-bpf-loader | 2,359 | 691 | 25 |
| flowsdn-connector | 2,327 | 113 | 21 |
| flowsdn-bgp-proto | 2,009 | 1,406 | 35 |
| flowsdn-policy | 1,707 | 1,517 | 37 |
| flowsdn-reconcile | 1,557 | 2,897 | 72 |
| flowsdn-l7 | 1,400 | 267 | 10 |
| flowsdn-clustermesh | 1,360 | 886 | 23 |
| 20 smaller crates | 11,900 | 9,250 | 290 |
| tools + xtask | 4,068 | 97 | 40 |
| test/ (the test container) | 0 | 4,552 | 22 |

36 crates. flowsdn-bpf (5,526 lines, no unit tests) is the datapath; its tests are flowsdn-bpftest (11,084 lines of harness) plus 1,531 fixture files under `tests/` (scripttest corpus 168 txtar, 44 golden outputs, a fuzz corpus).

## Tests and validation

- 1,181 unit and integration test functions in Rust; 1,531 fixture files (scripttest, golden, fuzz).
- The test container (`test/`, 4,552 lines, 22 tests) runs the short suite on a node: the last run, `440ee5d178` on pvetest1 at 1ef644fb, passed 13 of 13.
- The release gate installs every flowsdn release on pvetest1 or pvetest2 and C2NR0Q2; 14.15-flowsdn passed on both on 2026-12-04.
- Build failures filed by sc-build: 119 `build-failure` issues (2 in Sep, 42 in Oct, 75 in Nov), one per failed job. Issues overall: 631 filed, 514 closed (281 Sep, 68 Oct, 164 Nov), 117 open.

## Sources

- flowsdn main `eb6ed11`; `git log --numstat --first-parent main`; `git log --all --format=%ct` for hours.
- cilium/cilium main `5762f54e`, depth-1 clone, counted with the same code-line rule.
- stormcentral: `test list`, GitHub issues of glennswest/flowsdn (labels `build-failure`).
- Scripts: `fhist.py` (weekly snapshots), the StormKernel report's `repo-count.py` and `hours.py`.
