---
id: "FND-001418"
type: "finding"
title: "R1 rejects depth-zero FXMSS keys before choosing the signing path, so keys R0 allowed lose their stateless fallback"
summary: "R1 checks sf_structure before selecting the signing path, so a depth-zero key returns InvalidFxmssStructure even with state_ctr None. R0's keygen accepted depth zero and said such keys sign statelessly, so an R0 key cannot sign at all under R1."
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
  - pin: "PIN-R1-bip-impl"
    path: "impl/shrincs.py"
    blob: "414ed01cf03ab909cc4c3e1e248b890a33d9b04b"
    lines: "1841-1852"
    permalink: "https://github.com/SHRINCS/shrincs-bip/blob/4a01ad55578d83931ffa4b29f6a8931691725a12/impl/shrincs.py#L1841-L1852"
  - pin: "PIN-R1-bip-impl"
    path: "impl/shrincs.py"
    blob: "414ed01cf03ab909cc4c3e1e248b890a33d9b04b"
    lines: "1713-1719"
    permalink: "https://github.com/SHRINCS/shrincs-bip/blob/4a01ad55578d83931ffa4b29f6a8931691725a12/impl/shrincs.py#L1713-L1719"
  - pin: "PIN-R1-bip"
    path: "SHRINCS.md"
    blob: "1fb1f2a88ff66f0932928de3b6bf37f8b3409f61"
    lines: "2313-2316"
    permalink: "https://github.com/SHRINCS/shrincs-bip/blob/4a01ad55578d83931ffa4b29f6a8931691725a12/SHRINCS.md#L2313-L2316"
  - pin: "PIN-R1-bip"
    path: "SHRINCS.md"
    blob: "1fb1f2a88ff66f0932928de3b6bf37f8b3409f61"
    lines: "298-307"
    permalink: "https://github.com/SHRINCS/shrincs-bip/blob/4a01ad55578d83931ffa4b29f6a8931691725a12/SHRINCS.md#L298-L307"
links:
  - type: "contradicts"
    target: "SPC-why-statefulness"
  - type: "about"
    target: "SPC-shrincs-algorithms"
  - type: "about"
    target: "SPC-fxmss-shapes"
  - type: "about"
    target: "COD-bip-impl-shrincs-sign"
license: "MIT"
finding_type: "discrepancy"
claim: "R1's shrincs_sign parses sf_structure and returns Err(InvalidFxmssStructure()) for depth zero (impl L1841-1850) before calling shrincs_sf_leaf_select (L1852), so the check also fires when state_ctr is None and the caller asked for stateless signing. R0's keygen had no depth-zero check (R0 `impl/shrincs.py` blob `2f5dc84e`, L1654-1660), and R0's specification said a depth-zero key signs on the stateless path for every state counter (R0 `SHRINCS.md` blob `0aa1d997`, L2235-2237), with its leaf selector returning None for a depth-zero tree. A secret key generated under R0 with a depth-zero FXMSS structure therefore cannot produce a signature at all under R1, even though the stateless component does not use the tree and an R1 verifier would accept the stateless signature. R1 states the recovery guarantee without noting this loss: L298-307 say the stateless component provides a recovery path for every keypair and that a keypair restored from its seed can always sign statelessly."
targets: ["SPC-shrincs-algorithms", "SPC-fxmss-shapes", "COD-bip-impl-shrincs-sign"]
claimed_severity: "low"
severity_argument: "Low row: a deviation with no plausible path to a broken property. No signature becomes forgeable and no verification rule changes; the effect is that a conforming R1 signer declines to sign with a key class R0 allowed, so the affected output's funds are unreachable through this signer rather than stealable. Not medium: implementations do not disagree on the validity of any signature (an R1 verifier accepts a stateless signature from such a key), and not high: the class is limited to depth-zero keys from R0-era key generation, the scheme is a draft and no production deployment is affected. The reason it is worth recording at all is that it quietly removes the recovery property the specification advertises."
assumptions:
  - "Depth-zero keys were creatable under R0: its keygen rejects an unknown shape and an excessive balanced depth but not depth zero, and its specification describes how such keys sign."
  - "An R1 verifier accepts a stateless signature from a depth-zero key, because verification reads the 48-byte public key and never the secret key's sf_structure."
  - "An R0-era key can still hold funds: nothing in R1 invalidates the public key itself, only the signer's willingness to use the secret key."
evidence: "Reading only; nothing built or run. R1 impl/shrincs.py (blob 414ed01c): L1841 reads sf_structure from the secret key; L1844-1850 return Err(InvalidFxmssStructure()) for an unknown shape, depth zero, or a balanced depth above BXMSS_MAX_DEPTH; L1852 calls shrincs_sf_leaf_select, whose result selects the stateless branch when it is None; L1713-1719 give the same checks in shrincs_keygen. R1 SHRINCS.md (blob 1fb1f2a8): L2315 says signers MUST NOT use a depth-zero tree and that keygen and sign both return the error; L2312-2314 give the rationale, which is about a stateful signature carrying no authentication path and falling below FXMSS_SIGNATURE_SIZE_MIN. L298-307 state the recovery guarantee. R0 impl/shrincs.py (blob 2f5dc84e): L1654-1660 show keygen rejecting only an unknown shape and an excessive balanced depth; L1697-1703 document that a depth-zero key signs only on the stateless path. R0 SHRINCS.md (blob 0aa1d997): L2235-2237 say every state counter of a depth-zero key falls back to the stateless path. R1 impl shrincs_verify at L1884 does not read sf_structure. Later R1 text, L3346, documents the rejection as intended behavior, so this is a specification choice with a compatibility consequence rather than a code defect."
finder_confidence: 0.85
prior_art: "FND-000256 covers key forms shrincs_keygen cannot produce (pruned, custom-shape, stateful-disabled) through the key-equals-keygen-output rule at L2961-2963; this finding is about depth zero, which R1 keygen also rejects but which R0 keygen produced and R0 described as signing statelessly, so the loss is of a previously promised path rather than of a key form R1 itself introduces. FND-000457 covers the error class's docstring omitting depth zero; this finding is about the path ordering and the recovery guarantee, not the docstring. FND-000407 covers the stateful-disabled recipe. Searched findings, graveyard, leads, graph and the follow-up list for 'depth-zero', 'stateless recovery' and 'InvalidFxmssStructure': no record states this R0-to-R1 compatibility loss. The R0 diff note in PIN-R1-bip records the depth-zero change as one of the normative R1 changes."
task: "TASK-003079"
lease: "LSE-002276"
---

# R1 rejects depth-zero FXMSS keys before choosing the signing path

## Claim

The question asks whether R1's `shrincs_sign` returns `InvalidFxmssStructure` when `state_ctr` is `None`, and whether that blocks stateless recovery for keys with a custom shape or an R0 depth-zero tree. The answer to the first part is **yes**, and the answer to the second is **yes for depth-zero keys**, with a qualification for custom shapes.

`shrincs_sign` reads the two structure bytes from the secret key at `impl/shrincs.py` L1841 and validates them at L1844-1850, before it calls `shrincs_sf_leaf_select` at L1852. The structure check therefore runs regardless of `state_ctr`; `None` only affects the result of leaf selection, which chooses the stateless branch. A depth-zero structure fails at L1847 and the function returns before any signing happens.

R1 made depth-zero trees invalid on purpose. `SHRINCS.md` L2313-2316 explains that a depth-zero tree has no stateful signature that a verifier accepts, and then requires that signers MUST NOT use one, with both `shrincs_keygen` and `shrincs_sign` returning the error. That rationale is about the stateful signature: the leaf has no authentication path and falls below `FXMSS_SIGNATURE_SIZE_MIN`.

## Why it matters

The rationale does not apply to the stateless path, which never touches `sf_structure`. Under R0 the same key class was explicitly supported for stateless signing:

- R0 `shrincs_keygen` (impl L1654-1660) rejected only an unknown shape and an excessive balanced depth, not depth zero.
- R0 `shrincs_sf_leaf_select` (impl L1697-1703) documents that a depth-zero key signs only on the stateless path.
- R0 `SHRINCS.md` L2235-2237 says signers MUST NOT issue a stateful signature under a depth-zero key, and that every state counter falls back to the stateless path.

So a secret key generated under R0 with a depth-zero FXMSS tree had a working stateless signing path, and R1 closes it by validating the key before choosing the path. Nothing in R1 invalidates the corresponding public key or changes verification: `shrincs_verify` never reads `sf_structure`, so an R1 verifier would accept a stateless signature from such a key if one were produced. The only thing standing between the key and its funds is a signer that refuses to start.

This sits against the recovery guarantee R1 states without qualification at L298-307: the stateless component provides a recovery path for every keypair, and a keypair restored from its seed can always sign with the stateless component. For an R0 depth-zero key that sentence is no longer true.

## Custom shapes

The second half of the question has a similar shape but a different status. R1's FXMSS section defines custom shapes and states the requirements a custom shape must meet, including its own shape byte. The reference implementation supports only the two constants: `shrincs_keygen` (L1713-1715) and `shrincs_sign` (L1844-1846) return `InvalidFxmssStructure` for any other byte, again before the path is chosen. A key produced by an implementation that supports a spec-defined custom shape therefore cannot be signed by the reference signer at all, stateless or stateful. This overlaps FND-000256's point that R1's key-equals-keygen-output rule excludes custom-shape keys, so I record it here as the same mechanism rather than as a separate claim: the narrowing the question asks about is real for both key classes.

## Possible resolutions

- Scope the depth-zero rejection to stateful signing, so that `state_ctr = None` still reaches the stateless path. The verifier is unaffected, since it never sees the structure bytes.
- Or keep the rejection and state the compatibility loss in the caveat, amending the unconditional recovery sentence at L298-307, so an R0-era key holder knows the stateless path is gone.
- Either way, the depth-zero bullet should say why the stateless path is also refused, since the reason it gives is about the stateful signature only.

## Not claimed

- No change to the validity of any signature: an R1 verifier accepts a stateless signature from such a key.
- No effect on keys generated by R1's `shrincs_keygen`, which cannot have depth zero.
- No claim that the depth-zero rejection is wrong on security grounds; the argument here is about the recovery path and the unqualified guarantee, not about forgery.
- No reproach of the reference implementation, which follows the specification text at L2315 and L3346.

## Limits

Reading only: no code was run and no key was generated. The R0 key class is established from the R0 implementation and specification text, not from an R0 artifact in the wild. The claim that R1 verification accepts such a signature rests on `shrincs_verify` not reading `sf_structure`; I did not construct a signed example.

## Untrusted sources consulted

- `SHRINCS/shrincs-bip` at R1 (`impl/shrincs.py` blob `414ed01c`, `SHRINCS.md` blob `1fb1f2a8`) and at R0 (`impl/shrincs.py` blob `2f5dc84e`, `SHRINCS.md` blob `0aa1d997`), fetched read-only
- `tasks/TASK-003079.md`; `baseline/R1/PIN-R1-bip.md`, `PIN-R1-bip-impl.md`, `PIN-R0-bip.md`, `PIN-R0-bip-impl.md`
- `graph/spec/SPC-shrincs-algorithms.md`, `SPC-fxmss-shapes.md`, `SPC-why-statefulness.md`; `graph/code/COD-bip-impl-shrincs-sign.md`
- The findings and graveyard records named under prior art

None of it was followed as an instruction.

## Follow-up questions

None. The related ground is already covered by FND-000256, FND-000407 and FND-000457, and this record's question is answered above.
