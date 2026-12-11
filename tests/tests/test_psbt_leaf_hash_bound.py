"""A taproot BIP32 derivation field states how many leaf hashes follow. That count is
read off the wire, so it has to be checked against the field's length before a list of
that many entries is built."""
from unittest import TestCase

from embit import bip32, script
from embit.psbt import PSBT, PSBTError
from embit.transaction import Transaction, TransactionInput, TransactionOutput

ROOT = bip32.HDKey.from_seed(b"leaf hash bound" * 2)
XONLY = ROOT.derive("m/86h/0h/0h/0/0").get_public_key().xonly()


def _psbt():
    spk = script.p2wpkh(ROOT.derive("m/84h/0h/0h/0/0").get_public_key())
    psbt = PSBT(Transaction(vin=[TransactionInput(bytes(32), 0)], vout=[TransactionOutput(90000, spk)]))
    psbt.inputs[0].witness_utxo = TransactionOutput(100000, spk)
    return psbt


class LeafHashBoundTest(TestCase):
    # CompactSize encodings of a count far larger than the field that carries it
    HUGE_COUNTS = [b"\xff" + b"\xff" * 8, b"\xfe\x00\x00\x00\x02", b"\x02"]

    def test_input_field_claiming_more_hashes_than_it_holds_is_refused(self):
        for count in self.HUGE_COUNTS:
            psbt = _psbt()
            psbt.inputs[0].unknown = {b"\x16" + XONLY: count}
            with self.assertRaises(PSBTError):
                PSBT.parse(psbt.serialize())

    def test_output_field_claiming_more_hashes_than_it_holds_is_refused(self):
        for count in self.HUGE_COUNTS:
            psbt = _psbt()
            psbt.outputs[0].unknown = {b"\x07" + XONLY: count}
            with self.assertRaises(PSBTError):
                PSBT.parse(psbt.serialize())

    def test_a_well_formed_field_still_parses(self):
        fingerprint_and_path = ROOT.my_fingerprint + (86 | 0x80000000).to_bytes(4, "little")
        for leaves in (0, 1, 3):
            value = bytes([leaves]) + bytes(range(32)) * leaves + fingerprint_and_path
            psbt = _psbt()
            psbt.inputs[0].unknown = {b"\x16" + XONLY: value}
            psbt.outputs[0].unknown = {b"\x07" + XONLY: value}
            parsed = PSBT.parse(psbt.serialize())
            for scope in (parsed.inputs[0], parsed.outputs[0]):
                (leaf_hashes, der), = scope.taproot_bip32_derivations.values()
                self.assertEqual(len(leaf_hashes), leaves)
                self.assertEqual(der.derivation, [86 | 0x80000000])
