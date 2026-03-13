#!/usr/bin/env python3
"""Parse a Squads v4 multisig account into structured JSON.

Supported input modes:
1. Pass a multisig account pubkey and let this script call `solana account`.
2. Pipe the JSON output of `solana account --output json` to stdin.
3. Read JSON from a file that contains either CLI JSON or RPC getAccountInfo JSON.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


SQUADS_V3_PROGRAM_ID = "SMPLecH534NA9acpos4G6x7uf3LWbCAwZQE9e8ZekMu"
SQUADS_V4_PROGRAM_ID = "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf"
SQUADS_PROGRAM_IDS = {
    "v3": SQUADS_V3_PROGRAM_ID,
    "v4": SQUADS_V4_PROGRAM_ID,
}
MS_V3_DISCRIMINATOR = hashlib.sha256(b"account:Ms").digest()[:8]
MULTISIG_DISCRIMINATOR = hashlib.sha256(b"account:Multisig").digest()[:8]
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58encode(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    encoded = ""

    while number > 0:
        number, remainder = divmod(number, 58)
        encoded = BASE58_ALPHABET[remainder] + encoded

    leading_zeros = 0
    for byte in data:
        if byte == 0:
            leading_zeros += 1
        else:
            break

    return ("1" * leading_zeros) + (encoded or "")


ZERO_PUBKEY = b58encode(bytes(32))


class ParseError(ValueError):
    """Raised when account data does not match Squads v4 Multisig layout."""


@dataclass
class BorshReader:
    data: bytes
    offset: int = 0

    def remaining(self) -> int:
        return len(self.data) - self.offset

    def take(self, size: int) -> bytes:
        if self.offset + size > len(self.data):
            raise ParseError(
                f"unexpected end of data at offset {self.offset}, need {size} more bytes"
            )
        chunk = self.data[self.offset : self.offset + size]
        self.offset += size
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack("<H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.take(8))[0]

    def pubkey(self) -> str:
        return b58encode(self.take(32))

    def boolean(self) -> bool:
        value = self.u8()
        if value not in (0, 1):
            raise ParseError(f"invalid boolean value: {value}")
        return bool(value)


def permission_names(mask: int) -> list[str]:
    names: list[str] = []
    if mask & 0b001:
        names.append("Initiate")
    if mask & 0b010:
        names.append("Vote")
    if mask & 0b100:
        names.append("Execute")
    return names


def parse_pubkey_vec(reader: BorshReader, label: str) -> list[str]:
    item_count = reader.u32()
    max_possible_items = reader.remaining() // 32
    if item_count > max_possible_items:
        raise ParseError(
            f"{label} count {item_count} exceeds remaining capacity for {max_possible_items} items"
        )
    return [reader.pubkey() for _ in range(item_count)]


def parse_members(reader: BorshReader) -> list[dict[str, Any]]:
    member_count = reader.u32()
    max_possible_members = reader.remaining() // 33
    if member_count > max_possible_members:
        raise ParseError(
            f"member count {member_count} exceeds remaining capacity for {max_possible_members} members"
        )
    members: list[dict[str, Any]] = []

    for _ in range(member_count):
        key = reader.pubkey()
        mask = reader.u8()
        permissions = permission_names(mask)
        members.append(
            {
                "key": key,
                "permissionsMask": mask,
                "permissions": permissions,
                "canInitiate": "Initiate" in permissions,
                "canVote": "Vote" in permissions,
                "canExecute": "Execute" in permissions,
            }
        )

    return members


def summarize_members(members: list[dict[str, Any]]) -> dict[str, int]:
    voters = sum(1 for member in members if member["canVote"])
    proposers = sum(1 for member in members if member["canInitiate"])
    executors = sum(1 for member in members if member["canExecute"])
    return {
        "memberCount": len(members),
        "voterCount": voters,
        "proposerCount": proposers,
        "executorCount": executors,
    }


def finish_reader(
    reader: BorshReader, layout_name: str, *, allow_non_zero_trailing: bool = False
) -> tuple[int, bool]:
    trailing_bytes = reader.data[reader.offset :]
    has_non_zero_trailing = any(byte != 0 for byte in trailing_bytes)
    if trailing_bytes and has_non_zero_trailing and not allow_non_zero_trailing:
        raise ParseError(
            f"{len(trailing_bytes)} unread non-zero bytes left after {layout_name} parse"
        )
    return len(trailing_bytes), has_non_zero_trailing


def parse_multisig_body_current(reader: BorshReader) -> dict[str, Any]:
    create_key = reader.pubkey()
    config_authority = reader.pubkey()
    threshold = reader.u16()
    time_lock = reader.u32()
    transaction_index = reader.u64()
    stale_transaction_index = reader.u64()

    rent_collector_tag = reader.u8()
    rent_collector_key = reader.pubkey()
    if rent_collector_tag == 0:
        rent_collector = None
    elif rent_collector_tag == 1:
        rent_collector = rent_collector_key
    else:
        raise ParseError(f"invalid rent_collector option tag: {rent_collector_tag}")

    bump = reader.u8()
    members = parse_members(reader)
    trailing_padding_bytes, trailing_has_non_zero_data = finish_reader(reader, "current layout")

    summary = summarize_members(members)
    voter_count = summary["voterCount"]

    return {
        "layout": "current",
        "createKey": create_key,
        "configAuthority": config_authority,
        "isAutonomous": config_authority == ZERO_PUBKEY,
        "threshold": threshold,
        "timeLockSeconds": time_lock,
        "transactionIndex": transaction_index,
        "staleTransactionIndex": stale_transaction_index,
        "rentCollector": rent_collector,
        "bump": bump,
        "trailingPaddingBytes": trailing_padding_bytes,
        "trailingHasNonZeroData": trailing_has_non_zero_data,
        "members": members,
        "summary": {
            **summary,
            "rejectionCutoff": (voter_count - threshold + 1)
            if threshold <= voter_count and threshold > 0
            else None,
        },
    }


def parse_multisig_body_legacy(reader: BorshReader) -> dict[str, Any]:
    create_key = reader.pubkey()
    config_authority = reader.pubkey()
    threshold = reader.u16()
    time_lock = reader.u32()
    transaction_index = reader.u64()
    stale_transaction_index = reader.u64()
    reserved = reader.u8()
    bump = reader.u8()
    members = parse_members(reader)
    trailing_padding_bytes, trailing_has_non_zero_data = finish_reader(reader, "legacy layout")

    summary = summarize_members(members)
    voter_count = summary["voterCount"]

    return {
        "layout": "legacy_docs_variant",
        "createKey": create_key,
        "configAuthority": config_authority,
        "isAutonomous": config_authority == ZERO_PUBKEY,
        "threshold": threshold,
        "timeLockSeconds": time_lock,
        "transactionIndex": transaction_index,
        "staleTransactionIndex": stale_transaction_index,
        "reserved": reserved,
        "rentCollector": None,
        "bump": bump,
        "trailingPaddingBytes": trailing_padding_bytes,
        "trailingHasNonZeroData": trailing_has_non_zero_data,
        "members": members,
        "summary": {
            **summary,
            "rejectionCutoff": (voter_count - threshold + 1)
            if threshold <= voter_count and threshold > 0
            else None,
        },
    }


def parse_ms_v3_body(reader: BorshReader) -> dict[str, Any]:
    threshold = reader.u16()
    authority_index = reader.u16()
    transaction_index = reader.u32()
    ms_change_index = reader.u32()
    bump = reader.u8()
    create_key = reader.pubkey()
    allow_external_execute = reader.boolean()
    keys = parse_pubkey_vec(reader, "member")
    trailing_padding_bytes, trailing_has_non_zero_data = finish_reader(
        reader, "v3 ms layout", allow_non_zero_trailing=True
    )

    return {
        "layout": "ms_v3",
        "createKey": create_key,
        "threshold": threshold,
        "authorityIndex": authority_index,
        "transactionIndex": transaction_index,
        "msChangeIndex": ms_change_index,
        "bump": bump,
        "allowExternalExecute": allow_external_execute,
        "members": [{"key": key} for key in keys],
        "summary": {
            "memberCount": len(keys),
            "voterCount": len(keys),
            "proposerCount": len(keys),
            "executorCount": len(keys) if not allow_external_execute else None,
            "rejectionCutoff": (len(keys) - threshold + 1)
            if threshold <= len(keys) and threshold > 0
            else None,
        },
        "trailingPaddingBytes": trailing_padding_bytes,
        "trailingHasNonZeroData": trailing_has_non_zero_data,
    }


def parse_v4_multisig_account_data(data: bytes) -> dict[str, Any]:
    discriminator_present = data.startswith(MULTISIG_DISCRIMINATOR)
    body = data[8:] if discriminator_present else data
    errors: list[str] = []

    for parser in (parse_multisig_body_current, parse_multisig_body_legacy):
        try:
            parsed = parser(BorshReader(body))
            parsed["anchorDiscriminatorPresent"] = discriminator_present
            parsed["anchorDiscriminatorHex"] = MULTISIG_DISCRIMINATOR.hex()
            return parsed
        except ParseError as exc:
            errors.append(str(exc))

    raise ParseError("failed to parse account data as Squads v4 Multisig: " + " | ".join(errors))


def parse_v3_ms_account_data(data: bytes) -> dict[str, Any]:
    discriminator_present = data.startswith(MS_V3_DISCRIMINATOR)
    body = data[8:] if discriminator_present else data
    parsed = parse_ms_v3_body(BorshReader(body))
    parsed["anchorDiscriminatorPresent"] = discriminator_present
    parsed["anchorDiscriminatorHex"] = MS_V3_DISCRIMINATOR.hex()
    return parsed


def parse_multisig_account_data(data: bytes, owner: str | None = None) -> dict[str, Any]:
    if owner == SQUADS_V4_PROGRAM_ID:
        parsed = parse_v4_multisig_account_data(data)
        parsed["version"] = "v4"
        return parsed

    if owner == SQUADS_V3_PROGRAM_ID:
        parsed = parse_v3_ms_account_data(data)
        parsed["version"] = "v3"
        return parsed

    parse_attempts = (
        ("v4", parse_v4_multisig_account_data),
        ("v3", parse_v3_ms_account_data),
    )
    errors: list[str] = []

    for version, parser in parse_attempts:
        try:
            parsed = parser(data)
            parsed["version"] = version
            return parsed
        except ParseError as exc:
            errors.append(f"{version}: {exc}")

    raise ParseError("failed to parse account data as Squads multisig: " + " | ".join(errors))


def extract_account_payload(doc: Any) -> tuple[str | None, dict[str, Any]]:
    if isinstance(doc, dict) and isinstance(doc.get("account"), dict):
        pubkey = doc.get("pubkey") or doc.get("address")
        return pubkey, doc["account"]

    if (
        isinstance(doc, dict)
        and isinstance(doc.get("result"), dict)
        and isinstance(doc["result"].get("value"), dict)
    ):
        value = doc["result"]["value"]
        return None, value

    if isinstance(doc, dict) and "data" in doc and "owner" in doc:
        pubkey = doc.get("pubkey") or doc.get("address")
        return pubkey, doc

    raise ParseError("unsupported account JSON shape")


def decode_account_data_field(account: dict[str, Any]) -> bytes:
    data_field = account.get("data")
    if isinstance(data_field, list) and len(data_field) >= 1:
        return base64.b64decode(data_field[0])
    if isinstance(data_field, str):
        return base64.b64decode(data_field)
    raise ParseError("account JSON does not contain base64 data")


def load_json_input(args: argparse.Namespace) -> Any:
    if args.account_file:
        return json.loads(Path(args.account_file).read_text())

    if args.stdin:
        return json.loads(sys.stdin.read())

    if not args.address:
        raise ParseError("either provide an address, --account-file, or --stdin")

    command = ["solana", "account", args.address, "--output", "json"]
    if args.url:
        command.extend(["--url", args.url])

    try:
        result = subprocess.run(command, check=True, capture_output=True, text=True)
    except FileNotFoundError as exc:
        raise ParseError("`solana` CLI not found in PATH") from exc
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.strip() or exc.stdout.strip() or str(exc)
        raise ParseError(f"`solana account` failed: {stderr}") from exc

    return json.loads(result.stdout)


def build_output(
    address: str | None, account: dict[str, Any], parsed: dict[str, Any]
) -> dict[str, Any]:
    owner = account.get("owner")
    warnings: list[str] = []
    detected_version = parsed.get("version")

    if owner and detected_version in SQUADS_PROGRAM_IDS:
        expected_owner = SQUADS_PROGRAM_IDS[detected_version]
        if owner != expected_owner:
            warnings.append(
                f"account owner is {owner}, not canonical Squads {detected_version} program {expected_owner}"
            )
    elif owner:
        warnings.append(f"account owner {owner} is not a recognized Squads v3/v4 program")

    if parsed["summary"]["voterCount"] < parsed["threshold"]:
        warnings.append("threshold is greater than number of voting members")

    if parsed.get("trailingHasNonZeroData"):
        warnings.append(
            f"account has {parsed['trailingPaddingBytes']} trailing bytes after parsed fields; likely stale over-allocation data"
        )

    if detected_version == "v4":
        unknown_permission_members = [
            member["key"]
            for member in parsed["members"]
            if member["permissionsMask"] & ~0b111
        ]
        if unknown_permission_members:
            warnings.append(
                "some members contain unknown permission bits: "
                + ", ".join(unknown_permission_members)
            )

    return {
        "input": {
            "address": address,
            "owner": owner,
            "lamports": account.get("lamports"),
            "space": account.get("space"),
            "rentEpoch": account.get("rentEpoch"),
            "executable": account.get("executable"),
        },
        "version": detected_version,
        "squadsProgramIds": SQUADS_PROGRAM_IDS,
        "multisig": parsed,
        "warnings": warnings,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Parse a Squads v4 multisig account into structured JSON."
    )
    parser.add_argument(
        "address",
        nargs="?",
        help="Squads v4 multisig account address. If set, the script calls `solana account`.",
    )
    parser.add_argument(
        "--url",
        help="Optional Solana RPC URL or moniker passed through to `solana account --url`.",
    )
    parser.add_argument(
        "--account-file",
        help="Path to a JSON file produced by `solana account --output json` or getAccountInfo.",
    )
    parser.add_argument(
        "--stdin",
        action="store_true",
        help="Read JSON from stdin instead of calling `solana account`.",
    )
    return parser


def main() -> int:
    args = build_arg_parser().parse_args()

    try:
        document = load_json_input(args)
        address, account = extract_account_payload(document)
        raw_data = decode_account_data_field(account)
        parsed = parse_multisig_account_data(raw_data, owner=account.get("owner"))
        output = build_output(address or args.address, account, parsed)
        print(json.dumps(output, indent=2, ensure_ascii=False))
        return 0
    except (json.JSONDecodeError, ParseError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
