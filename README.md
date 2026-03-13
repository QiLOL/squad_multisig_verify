# Squads Multisig Parser

This script parses a `Squads multisig` account into structured JSON.

Currently supported:

- `Squads v3` (`SMPLecH534NA9acpos4G6x7uf3LWbCAwZQE9e8ZekMu`)
- `Squads v4` (`SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf`)

The parser auto-detects the version from the account `owner` when possible, then uses the matching decoder.

## Input Modes

### 1. Pass a multisig account address directly

The script will call `solana account <ADDRESS> --output json` automatically:

```bash
python3 parse_squad_multisig.py <MULTISIG_ADDRESS>
```

If you want to specify an RPC endpoint:

```bash
python3 parse_squad_multisig.py <MULTISIG_ADDRESS> --url https://api.mainnet-beta.solana.com
```

### 2. Read the output of `solana account --output json`

```bash
solana account <MULTISIG_ADDRESS> --output json | python3 parse_squad_multisig.py --stdin
```

### 3. Read from a JSON file

```bash
solana account <MULTISIG_ADDRESS> --output json > account.json
python3 parse_squad_multisig.py --account-file account.json
```

## Output

The output includes a `version` field so you can tell whether the account is `v3` or `v4`.

### Key fields for `v4`

- `createKey`
- `configAuthority`
- `isAutonomous`
- `threshold`
- `timeLockSeconds`
- `transactionIndex`
- `staleTransactionIndex`
- `rentCollector`
- `bump`
- `members`
- `summary`

Each entry in `members` includes:

- `key`
- `permissionsMask`
- `permissions`
- `canInitiate`
- `canVote`
- `canExecute`

### Key fields for `v3`

- `createKey`
- `threshold`
- `authorityIndex`
- `transactionIndex`
- `msChangeIndex`
- `bump`
- `allowExternalExecute`
- `members`
- `summary`

For `v3`, each member only includes `key`, because `v3` does not use the per-member permission bitmask model introduced in `v4`.

## Notes

- `v4` supports the current main layout and also falls back to the older layout described in legacy docs.
- `v3` currently parses the main `Ms` multisig account.
- If an account was over-allocated, trailing zero padding is ignored automatically.
- The documentation and command examples use placeholders only and do not include real multisig addresses.
