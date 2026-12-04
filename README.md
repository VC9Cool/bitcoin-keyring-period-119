# Bitcoin mainnet coinbase keyring for difficulty period 119

This audit covers heights 237,888 through 239,903 inclusive. It locates coinbase outputs by block height, transaction ID and output index. The audit covers public blockchain records.

| Check | Result |
| --- | ---: |
| Block headers and Merkle roots verified | 2,016 |
| Transaction IDs included in the Merkle checks | 579,793 |
| P2PK outputs | 116 |
| Distinct serialized public keys | 104 |
| P2PK outputs with compressed keys | 48 |
| Other coinbase outputs | 10,754 |
| P2PK outpoints spent at height 978,767 | 116 |

The 20,758-byte `keyring.csv` uses the case's canonical `height,txid,vout,pubkey` columns, lowercase hex, height and output-index order, and LF line endings. The other coinbase outputs are in `other_coinbase_outputs.csv`.

| File | SHA-256 |
| --- | --- |
| `keyring.csv` | `8bb4e21c7002be2a3fb6e63256289c880ed9f21c79b2794cc02a046e9f81d469` |
| `other_coinbase_outputs.csv` | `40150178443593c39691f7263496b9abf8fcda52588d395cee2b7b3052440c95` |

## Reproduce the audit

Install Python 3.12 and `duckdb==2.0.1` in a virtual environment, then run the following from the folder containing `rebuild.py` and `aws_data.py`.

```text
python -B rebuild.py 0 19 control
python -B rebuild.py 237888 239903 period119 --aws-cache bitcoin-parquet --utxo
```

The 20-block control has the published case SHA-256 `3c8a430c4d2a3db3cb716182e3c0a83d566452a78f8049ca24338b5e214819a2`. The full rebuild reads the AWS public Bitcoin Parquet partitions, hashes each coinbase transaction and verifies every header's hash, proof of work, parent link and transaction Merkle root. `audit.json` records the partitions used. In the shared workspace, the two scripts are in the sibling `findsatoshi-period101` directory.

The confirmed UTXO query was recorded on 2026-12-04 at 16:56:35 UTC with tip `0000000000000000000126998daec07c14e9d7ae44e7b55d46ca38698b225387`. Blockstream's outspend endpoint independently confirmed the spend of the P2PK outputs at heights 237,890, 238,401, 238,868, 239,351 and 239,823. A later UTXO query can return a later tip.

[Case evidence specification](https://findsatoshi.work/cases/the-genesis-keyring) · [AWS dataset](https://registry.opendata.aws/aws-public-blockchain/) · [Blockstream snapshot block](https://blockstream.info/block/0000000000000000000126998daec07c14e9d7ae44e7b55d46ca38698b225387)
