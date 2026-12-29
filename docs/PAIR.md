# Two signatures with registered numbers: rules (0.6.0)

An export signed with two algorithms, one classical and one post-quantum, each under a number that the IANA registry "COSE
Algorithms" holds, so that a verifier outside this project can read either half. The composite of `docs/COMPOSITE.md`
stays, under its private-use number: it is one signature that nobody can take apart, and nobody else reads its number.

## The pair

1. Two exports of the same ledger, in two folders, each a complete `omega-scitt/1` or `/2` export verified as before: one under
   a classical algorithm (-19 Ed25519, -8 EdDSA, -51 ESP384), its twin under ML-DSA (-48, -49 or -50). Nothing in the format
   changes: a verifier that knows one of the two algorithms reads that export and does not see the other.
2. `pq-scitt verify A ... --gemella B --gemella-alg N --gemella-ts-pub HEX --gemella-politica-pub HEX` accepts only when
   **both** verify, each under its own keys given from outside, with the same `--revocata` and `--tsa-ca`. A twin that is
   missing, altered or signed under another algorithm is a refusal, whatever the other says.
3. The two must say the same: ledger name (`sub`), profile, format, payload mode and rule of the policy, the `iss` of the
   issuer and of the transparency service, and the payload of every line, in order. The keys, their validity windows, the
   revoked kids and the time `iat` may differ. Otherwise `gemella_diversa`.
4. **Nothing in an export says that it has a twin.** Who takes the twin away leaves an export that verifies alone. The one who
   expects two signatures must ask for two, with the options of rule 2; the same holds for two signatures in one file when
   the verifier is content with one.
5. In `/2 riservato` every line has a random salt, so two exports made apart hold different commitments. The second one uses the salts of
   the first: `pq-scitt export ... --sali-precedenti SALTS_OF_THE_FIRST --sali NEW_FILE`. With `--estendi`,
   `--sali-precedenti` takes the salts file of the twin already extended. Equal salts show that the two exports
   are of the same lines, which rule 3 says anyway.
6. `--gemella` does not go with `--consistenza`: each export is checked against its own older one, then the pair.

## Which algorithms together

ETSI TS 119 312 V2.2.1 (December 2026, read on 2026-12-29), Table 3.3, recommends EdDSA (Ed25519) with ML-DSA-65 for general use
and with ML-DSA-44 for constrained environments, ECDSA P-256 or P-384 with ML-DSA-65, ECDSA P-384 or P-521 with
ML-DSA-87. Clause 6.2.2.5 says that ML-DSA-44 should only be used where the other two are not feasible, and that ML-DSA should not be used
alone. Any pair of rule 1 is accepted here; those of the table are `-19` with `-49` or `-48`, `-51` with `-49` or `-50`.

This is not a hybrid scheme of that document. Its clause 6.4.1 asks for two signatures over the same data carried in the same data
object; here they are two objects with the same payloads and different protected headers. What is alike is the
rule for the verifier: either signature missing or wrong, and the whole is refused. draft-jones-scitt-pqc-migration-01
(4 December 2026) also puts two COSE signatures over one assertion; it is an experiment of one author, an Internet-Draft
with no standing in the IETF, and its format is not used here.

## What it costs

Everything twice: keys, files, signatures and, if wanted, time-stamps. A forger has to break both algorithms to make a
pair that passes; to make one of the two exports pass alone, one is enough.
