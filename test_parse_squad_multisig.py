import struct
import unittest

from parse_squad_multisig import (
    MS_V3_DISCRIMINATOR,
    MULTISIG_DISCRIMINATOR,
    SQUADS_V3_PROGRAM_ID,
    SQUADS_V4_PROGRAM_ID,
    parse_multisig_account_data,
)


def pk(byte: int) -> bytes:
    return bytes([byte]) * 32


class ParseSquadMultisigTests(unittest.TestCase):
    def test_parse_current_layout(self) -> None:
        body = b"".join(
            [
                pk(1),  # create_key
                bytes(32),  # config_authority
                struct.pack("<H", 2),  # threshold
                struct.pack("<I", 3600),  # time_lock
                struct.pack("<Q", 12),  # transaction_index
                struct.pack("<Q", 9),  # stale_transaction_index
                b"\x01",  # rent_collector option = Some
                pk(9),  # rent_collector key
                b"\xff",  # bump
                struct.pack("<I", 2),  # members length
                pk(2),
                b"\x07",  # Initiate + Vote + Execute
                pk(3),
                b"\x02",  # Vote
            ]
        )

        parsed = parse_multisig_account_data(
            MULTISIG_DISCRIMINATOR + body, owner=SQUADS_V4_PROGRAM_ID
        )

        self.assertEqual(parsed["layout"], "current")
        self.assertEqual(parsed["version"], "v4")
        self.assertTrue(parsed["anchorDiscriminatorPresent"])
        self.assertTrue(parsed["isAutonomous"])
        self.assertEqual(parsed["threshold"], 2)
        self.assertEqual(parsed["timeLockSeconds"], 3600)
        self.assertEqual(parsed["transactionIndex"], 12)
        self.assertEqual(parsed["staleTransactionIndex"], 9)
        self.assertEqual(parsed["summary"]["memberCount"], 2)
        self.assertEqual(parsed["summary"]["voterCount"], 2)
        self.assertEqual(parsed["summary"]["proposerCount"], 1)
        self.assertEqual(parsed["summary"]["executorCount"], 1)
        self.assertEqual(parsed["summary"]["rejectionCutoff"], 1)
        self.assertEqual(parsed["members"][0]["permissions"], ["Initiate", "Vote", "Execute"])
        self.assertEqual(parsed["members"][1]["permissions"], ["Vote"])
        self.assertEqual(parsed["trailingPaddingBytes"], 0)
        self.assertFalse(parsed["trailingHasNonZeroData"])

    def test_parse_legacy_layout_with_zero_padding(self) -> None:
        body = b"".join(
            [
                pk(1),  # create_key
                bytes(32),  # config_authority
                struct.pack("<H", 1),  # threshold
                struct.pack("<I", 0),  # time_lock
                struct.pack("<Q", 6),  # transaction_index
                struct.pack("<Q", 5),  # stale_transaction_index
                b"\x00",  # reserved
                b"\xff",  # bump
                struct.pack("<I", 2),  # members length
                pk(2),
                b"\x01",  # Initiate
                pk(3),
                b"\x07",  # Initiate + Vote + Execute
                bytes(33 * 3),  # simulate over-allocated zero padding
            ]
        )

        parsed = parse_multisig_account_data(
            MULTISIG_DISCRIMINATOR + body, owner=SQUADS_V4_PROGRAM_ID
        )

        self.assertEqual(parsed["layout"], "legacy_docs_variant")
        self.assertEqual(parsed["summary"]["memberCount"], 2)
        self.assertEqual(parsed["summary"]["voterCount"], 1)
        self.assertEqual(parsed["summary"]["executorCount"], 1)
        self.assertEqual(parsed["trailingPaddingBytes"], 99)
        self.assertFalse(parsed["trailingHasNonZeroData"])

    def test_parse_v3_layout(self) -> None:
        body = b"".join(
            [
                struct.pack("<H", 2),  # threshold
                struct.pack("<H", 5),  # authority_index
                struct.pack("<I", 7),  # transaction_index
                struct.pack("<I", 3),  # ms_change_index
                b"\x2a",  # bump
                pk(8),  # create_key
                b"\x01",  # allow_external_execute
                struct.pack("<I", 3),  # keys length
                pk(1),
                pk(2),
                pk(3),
                pk(4),  # stale trailing data from prior allocation
            ]
        )

        parsed = parse_multisig_account_data(MS_V3_DISCRIMINATOR + body, owner=SQUADS_V3_PROGRAM_ID)

        self.assertEqual(parsed["version"], "v3")
        self.assertEqual(parsed["layout"], "ms_v3")
        self.assertTrue(parsed["anchorDiscriminatorPresent"])
        self.assertEqual(parsed["threshold"], 2)
        self.assertEqual(parsed["authorityIndex"], 5)
        self.assertEqual(parsed["transactionIndex"], 7)
        self.assertEqual(parsed["msChangeIndex"], 3)
        self.assertTrue(parsed["allowExternalExecute"])
        self.assertEqual(parsed["summary"]["memberCount"], 3)
        self.assertEqual(parsed["summary"]["voterCount"], 3)
        self.assertEqual(parsed["summary"]["executorCount"], None)
        self.assertEqual(parsed["trailingPaddingBytes"], 32)
        self.assertTrue(parsed["trailingHasNonZeroData"])


if __name__ == "__main__":
    unittest.main()
