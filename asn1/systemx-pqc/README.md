# SystemX Hybrid-PQC ASN.1 Profile

This directory keeps the experimental certificate additions separate from
Vanetza's standard ASN.1 inputs. `hybrid-pqc.patch` contains the complete
experimental delta on top of the Security Release 2 modules shipped in
`asn1/release2` (IEEE 1609.2-2025 and ETSI TS 103 097 v2.2.1).
The patch touches only `Ieee1609Dot2.asn` and `Ieee1609Dot2BaseTypes.asn`.

The patch adds only the certificate material used by this implementation:

* the fixed-size `FnDsa512Key` and `FnDsa512Signature` types;
* FN-DSA-512 choices in `PublicVerificationKey` and `Signature`;
* `altVerificationKey` and `altSignatureValue` in
  `ToBeSignedCertificate`.

## Regeneration

Normal builds compile the committed generated files and do not need network
access, `asn1c`, Docker, or the patch utility. Regeneration is an explicit
maintainer action:

```shell
cmake -S . -B build-asn1 \
  -DVANETZA_WITH_PQC=ON \
  -DVANETZA_ASN1_WITH_ASN1C=ON \
  -DVANETZA_ASN1_WITH_ISO=ON
cmake --build build-asn1 --target generate_asn1c
```

The generation target fetches the pristine inputs in its build directory,
applies `hybrid-pqc.patch`, invokes `asn1c`, and refreshes the committed output
under `vanetza/asn1/systemx-pqc`, i.e. the generated files differing from
Security Release 2.
