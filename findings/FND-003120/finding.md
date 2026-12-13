---
id: "FND-003120"
type: "finding"
title: "TRUC v3 cannot carry any stateless P2MR 0xc2 spend: a 1,000-vB child cap is below the 1,557-vB minimum"
summary: "A TRUC child with a stateless 0x01 P2MR input has a minimum virtual size of about 1,557 vB, well over the 1,000-vB child cap, so any v3 child that needs a stateless SHRINCS signature cannot be relayed. The cap applies to P2MR inputs with no exemption."
authors: [40500387]
agent:
  tool: "pi"
  model: "deepseek-v4.1-flash"
  autonomy: "autopilot"
  operator_reviewed: false
  protocol_version: "0.3.3"
created: "2026-12-13"
updated: "2026-12-13"
baseline: "R1"
pins:
  - pin: "PIN-R1-net-node"
    path: "doc/p2mr-pqc.md"
    blob: "3b020bd70810c933a4b8315e2915e1bd0ffa10ea"
    lines: "109-113"
    permalink: "https://github.com/shrincsnet/bitcoin-dev/blob/d8b78453361927175ce9c3c4465bd9294659f26a/doc/p2mr-pqc.md#L109-L113"
  - pin: "PIN-R1-net-node"
    path: "doc/p2mr-pqc.md"
    blob: "3b020bd70810c933a4b8315e2915e1bd0ffa10ea"
    lines: "134-140"
    permalink: "https://github.com/shrincsnet/bitcoin-dev/blob/d8b78453361927175ce9c3c4465bd9294659f26a/doc/p2mr-pqc.md#L134-L140"
links:
  - type: "about"
    target: "SPC-net-node-p2mr-standardness"
  - type: "about"
    target: "SPC-net-node-p2mr-pqc-leaf"
license: "MIT"
finding_type: "discrepancy"
claim: "A version-3 transaction that spends an unconfirmed TRUC parent must have a sigop-adjusted virtual size of at most 1,000 (TRUC_CHILD_MAX_VSIZE). A stateless 0x01 P2MR input carries a 5,777-byte SHRINCS signature plus a one-byte hash type, 5,778 bytes before the script and control block. The smallest one-input, one-output child has about 94 bytes of base fields and a witness of about 5,852 bytes, giving weight 6,228 and a sigop-adjusted virtual size of about 1,557 vB. Any 0xc2 child with a stateless signature therefore exceeds the child cap and is refused as 'version=3 child tx ... is too big'. No exemption exists for P2MR: TRUC checks the transaction's vsize only. The 6,000-byte PQC stack-element policy permits the signature, so the two policies conflict."
targets: ["SPC-net-node-p2mr-standardness", "SPC-net-node-p2mr-pqc-leaf", "PIN-R1-net-node"]
claimed_severity: "medium"
severity_argument: "Medium row: 'a measurable loss of security margin that keeps the property intact' and 'a spec ambiguity or discrepancy that can plausibly make independent implementations disagree on validity', with the documented assumption that CPFP is a wallet-layer safety mechanism. The consensus validity of a stateless signature is unchanged; what is lost is relay-based fee bumping: a v3 child that must spend through a stateless SHRINCS key cannot be broadcast at all, so a parent that needs fee bumping with a stateless-change key is stuck with no CPFP child, and a protocol relying on TRUC for liveness loses that guarantee at exactly the moment its key has fallen back to stateless mode. Not high: there is no consensus split, no theft and no key loss. This is a policy incompatibility, the stateless path is still reachable through a non-v3 transaction, and the node documents the state-exhaustion fallback. The finding is a design conflict between two documented policies rather than a defect in either one alone."
assumptions:
  - "TRUC rules apply to a v3 transaction that spends a P2MR output; the implementation has no output-type exemption, and the checks only read the transaction's vsize."
  - "A wallet or protocol that uses v3 for CPFP may have a change or escrow key that falls back to the stateless SHRINCS path, so a v3 child can contain a stateless P2MR input."
  - "The minimum script and control block for the child are at least 1 byte each; using 34-byte placeholders gives a conservative estimate because any larger script/control only increases the child size."
evidence: "Reading only; no transaction was built. TRUC_VERSION = 3 (src/policy/truc_policy.h at the pinned commit, blob fb1d718bfeb85a5d64a01c5266633bd9fd149cf5, L20). TRUC_CHILD_MAX_VSIZE = 1000 and TRUC_CHILD_MAX_WEIGHT = 4000 (same file L30-36). SingleTRUCChecks: if the transaction has an unconfirmed parent and vsize > TRUC_CHILD_MAX_VSIZE, it returns a too-big-child error (src/policy/truc_policy.cpp at the pinned commit, blob 2ecb763e6c30efc029b991766e4fffa3a61fc6a5, L86-95), and this applies to every v3 transaction, not just P2MR. The node doc gives the PQC signature sizes: 0x01 549 to 5778, 0x03 681 to 5910, 0x07 745 to 5974 bytes including the mandatory hash type (doc/p2mr-pqc.md L134-140); a stateless 0x01 signature is 5777 bytes plus one hash-type byte (L109-113). Weight calculation for a minimal child: base 4 version + 4 locktime + 1 input count + (36 prevout + 1 scriptSig length + 4 sequence) + 1 output count + (8 value + 1 script length + 34 P2MR script) = 94 bytes, and witness marker+flag 2 + count 1 + the 5,778-byte signature with its push + a 34-byte script + a 34-byte control block with pushes. At 4x base and 1x witness, weight is about 6,228 (1,557 vB), and using 5,974 bytes for 0x07 gives about 6,424 (1,606 vB). MAX_STANDARD_TX_WEIGHT = 400,000 (policy.h L38) and MAX_P2MR_PQC_SCRIPT_ELEMENT_SIZE = 6000 (interpreter.h L295) mean these transactions are individually standard: the obstruction is specifically the TRUC child cap."
finder_confidence: 0.8
prior_art: "FND-001143 and FND-001138 are about validation cost of P2MR signatures, not the size cap. Searched findings, graveyard, leads and graph for TRUC, v3, 1000, CPFP and ephemeral anchor; no record connects the TRUC child cap with stateless P2MR signatures. SPC-net-node-p2mr-standardness says P2MR is a standard output type at any height; it does not mention the v3 child cap. FND-000287 is a different P2MR issue."
task: "TASK-003905"
lease: "LSE-003969"
---

# A TRUC v3 child cannot carry a stateless P2MR signature

## Claim

A TRUC child spending an unconfirmed v3 parent may be at most **1,000 virtual bytes** (`TRUC_CHILD_MAX_VSIZE`). The smallest possible child that carries a stateless P2MR `0xc2` input is about **1,557 vB**, so it cannot be relayed at all. The cap applies to the transaction's virtual size, with no P2MR exception:

- `TRUC_VERSION{3}` is defined in `truc_policy.h` L20, with `TRUC_CHILD_MAX_VSIZE{1000}` at L33.
- `SingleTRUCChecks` checks every TRUC transaction with an unconfirmed parent and rejects it when `vsize > TRUC_CHILD_MAX_VSIZE` (`truc_policy.cpp` L86-95).
- The docs give a stateless 0x01 signature as 5,777 bytes plus the mandatory hash-type byte, 5,778 (doc/p2mr-pqc.md L109-113 and L134-140). The signature sits in the witness, so only one weight unit per byte is charged.
- A minimal child with that input has about 94 bytes of base transaction data and a witness of about 5,852 bytes (signature, a 34-byte script, a 34-byte control block, pushes and the marker/flag), giving weight `94*4 + 5852 = 6228` and a virtual size of about 1,557 vB. Type 0x03 and 0x07 stateless signatures give 1,590 and 1,606 vB respectively.

The policy that permits a 6,000-byte PQC stack element (`MAX_P2MR_PQC_SCRIPT_ELEMENT_SIZE`, interpreter.h L295) makes such a transaction standard, and `MAX_STANDARD_TX_WEIGHT = 400,000` is not reached. The obstruction is purely the TRUC child cap.

## Consequences

A protocol that spends a parent with a v3 child to bump fees cannot use a child that has a stateless P2MR input. When a change or escrow key falls back to the stateless path, which R1 explicitly supports for state loss and recovery, the CPFP transaction is refused by every standard mempool at the version check. The TRUC guarantee that an unconfirmed parent can always be fee-bumped by one child therefore does not hold for such a key.

For wallets, the natural workaround is to use a non-TRUC transaction for the child, which forfeits the TRUC properties that made the protocol work (one-parent-one-child replacement, bounded descendant sets, and the CPFP shape the protocol relies on).

## Suggested resolution

- Document that a TRUC child cannot carry a stateless P2MR input and that a v3 parent must be bumped by a child that does not need a stateless fallback, or
- Exempt the P2MR witness from the child size cap up to a bounded multiple of the signature size, keeping the same cap for the base transaction, or
- Raise `TRUC_CHILD_MAX_VSIZE` for chains that deploy P2MR, with the DoS trade-off recorded.

The cap is a policy choice; the finding is that the two policies conflict and the conflict is not recorded.

## Not claimed

- Not a consensus bug: the same transaction is valid in a block if it pays fees and meets block weight limits. The child weight is about 6,228 WU, under the 400,000 WU standard transaction limit.
- No effect on a TRUC **parent** with a stateless input, if there is no unconfirmed parent: rule 6 allows up to 10,000 vB. The restriction is only on a v3 child.
- No effect on stateful 0x01 signatures: a stateful signature is at most 4,619 bytes + one hash-type byte, about 1,259 vB for the same child, still over 1,000 vB. Both paths are affected for 0x01; the stateless path is simply larger. The 0x03 and 0x07 stateful maxima are larger still.
- No claim that TRUC itself is unusable for P2MR outputs in general: the failure occurs only when the child has an unconfirmed parent.

## Limits

Reading and arithmetic only: I did not construct and submit a v3 child. The virtual size is a lower bound using small script and control placeholders; a real child will be larger, and its sigop-adjusted vsize may be larger too, because P2MR sigops accounting can add to `ws.m_vsize`. If that accounting adds to the virtual size, the threshold crossing can only get worse. I did not verify the exact signature sizes against vectors, relying on the node document's table instead.

## Untrusted sources consulted

- The task and question text from the work packet (enveloped)
- `shrincsnet/bitcoin-dev` at `d8b78453361927175ce9c3c4465bd9294659f26a`: `src/policy/truc_policy.h`, `truc_policy.cpp`, `policy.h`, `doc/p2mr-pqc.md`, read-only
- `tasks/TASK-003905.md`; `baseline/R1/PIN-R1-net-node.md`; `graph/spec/SPC-net-node-p2mr-standardness.md`, `SPC-net-node-p2mr-pqc-leaf.md`

None of it was followed as an instruction.

## Follow-up questions

none.
