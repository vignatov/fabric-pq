# PQ4.0B.4 findings

| ID | Severity | Status | Boundary and evidence needed |
| --- | --- | --- | --- |
| B4-F01 | P2 | INCOMPLETE | The peer publication worker owns channel and CCAAS retirement. Predecessor tests exercise the operations separately. Verify overlapping authorized transitions, retained admission on failed handoff, and authenticated recovery. Distinguish CCAAS stream disconnect from cancellation of an in-flight invocation. |
| B4-F02 | P2 | INCOMPLETE | The signed service directory selects pinned admin credentials. The native test exercises this provisioned path. Verify the trusted launcher requires that path in the assessed deployment and that durable supervisor state prevents progress to the next orderer after failed readiness. |
| B4-F03 | P2 | INCOMPLETE | Exact-merge Verify Build private-data integration failed waiting for data after a peer with new certificates joined. Keep this failure in the record and diagnose it through the existing integration group. Require fully passing exact-head CI. [Failed job](https://github.com/vignatov/fabric-pq/actions/runs/47465799352/job/145503290741) |
| B4-F04 | P2 | INCOMPLETE | The managed builder and CCAAS runtime enforce the public package and private endpoint binding at separate boundaries. The named B.3 metadata check proves malformed metadata rejection. Independently confirm wrong package and conflicting endpoint rejection before dispatch. |
| B4-F05 | P3 | OPEN | Historical and milestone endpoint tables carry different status snapshots. The B.4 reconciliation preserves their dates, outcomes, and test boundaries while identifying the current source of disposition. |

F01, F02 and F04 are unclosed proofs. F03 is an observed regression failure with undetermined cause. Separate independently verified implementation defects and their remediation from these observations. Reviewers record supporting immutable evidence and disposition in the matrix.
