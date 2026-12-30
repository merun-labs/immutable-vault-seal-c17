# Cryptographic Prior-Art Proofs — `ZND-18` (`immutable-vault-seal-c17` · `v1.0.0`)

This directory archives definitive, independently verifiable prior-art certificates and OpenTimestamps (`.ots`) proofs anchored on the **Bitcoin Mainnet** via [RegistrarObra](https://registrarobra.com.br/verificar) (zero-upload local SHA-256 hashing; no private cadastral form is published here).

## Bitcoin Mainnet Anchor (Confirmed)

- **Bitcoin Block:** `#982298`
- **Block Hash:** `000000000000000000022df1d557ce00facacb2fe01afdfadacd0afff6e90100`
- **Block Timestamp:** `2026-12-30 11:33:57 UTC` (`30/12/2026 08:33:57 BRT`)
- **Bitcoin Transaction:** [`86451d580b653651f32e107a09c2c4e582c5c27047c7fba2513d1b61bbdc996a`](https://mempool.space/tx/86451d580b653651f32e107a09c2c4e582c5c27047c7fba2513d1b61bbdc996a)
- **Merkle Batch ID:** `fd9222f9-3a8d-418f-abfb-85c0a6b4e61a`
- **Declared Author / Entity:** `R. Morbeck` — `Merun Labs Ltda` (`ORCID 0009-0009-8291-4263`)

## Anchored Artifacts (`v1.0.0`)

| Artifact | Reference | Registration ID | SHA-256 (Original File) | Certificates | OTS Proof |
| :--- | :---: | :--- | :--- | :---: | :--- |
| `paper/ZND-18_Immutable_Vault_Seal_Supply_Chain_C17_EN.pdf` | `REG-2026-1230-F593C770` | `f593c770-eea9-4c9b-8c1d-80c08a617d9a` | `ecec27e3970f22e19a39c0b640d0ff9725e9e2d2b7ce91005c22b1c6912153e2` | `paper-en/` (`8` langs) | `ots/prova-blockchain-arquivo-F593C770.ots` |
| `paper/ZND-18_Separacao_Fisica_Cofres_Imutaveis_SEALED_C17_PT-BR.pdf` | `REG-2026-1230-4D204BD8` | `4d204bd8-0a6c-45cb-b99f-ce96ceefc09c` | `95b3c6b66c7e57ce9ff4a323a60bcc3ad7102ad03e8cc26df9232eb15176ddbd` | `paper-pt-br/` (`8` langs) | `ots/prova-blockchain-arquivo-4D204BD8.ots` |
| `immutable-vault-seal-c17_v1.0.0_2026-12-29_SOURCE_SNAPSHOT.txt` (canonical deterministic `v1.0.0` source manifest) | `REG-2026-1230-AB69A80B` | `ab69a80b-4305-4c5b-8e48-bbcbae6434cc` | `409a569fcbbc68aee51f20827728d8b97d47d8875ef5d25c7ff486daa9361fc0` | `source-v1.0.0/` (`en`) | `ots/prova-blockchain-arquivo-AB69A80B.ots` |

## Independent Verification (Zero Dependence on RegistrarObra)

Because future releases on `main` may revise the PDFs while these `.ots` proofs are permanently bound to the exact `v1.0.0` bytes, always extract the tagged `v1.0.0` PDF via `git show` before verifying with `ots`:

```bash
# Verify EN preprint (v1.0.0) against Bitcoin block #982298
git show v1.0.0:paper/ZND-18_Immutable_Vault_Seal_Supply_Chain_C17_EN.pdf > /tmp/ZND-18_EN_v1.0.0.pdf
sha256sum /tmp/ZND-18_EN_v1.0.0.pdf
# Expected: ecec27e3970f22e19a39c0b640d0ff9725e9e2d2b7ce91005c22b1c6912153e2
ots verify -f /tmp/ZND-18_EN_v1.0.0.pdf proof/registrarobra/ots/prova-blockchain-arquivo-F593C770.ots

# Verify PT-BR preprint (v1.0.0) against Bitcoin block #982298
git show v1.0.0:paper/ZND-18_Separacao_Fisica_Cofres_Imutaveis_SEALED_C17_PT-BR.pdf > /tmp/ZND-18_PT-BR_v1.0.0.pdf
sha256sum /tmp/ZND-18_PT-BR_v1.0.0.pdf
# Expected: 95b3c6b66c7e57ce9ff4a323a60bcc3ad7102ad03e8cc26df9232eb15176ddbd
ots verify -f /tmp/ZND-18_PT-BR_v1.0.0.pdf proof/registrarobra/ots/prova-blockchain-arquivo-4D204BD8.ots
```

Alternatively, verify any SHA-256 directly on any public Bitcoin explorer (`mempool.space` / `blockstream.info`) or at `https://registrarobra.com.br/verificar`.
