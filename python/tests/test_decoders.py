import pytest

from emv_tlv import (
    TlvError,
    decode_aip,
    decode_cid,
    decode_cvm_list,
    decode_cvm_results,
    decode_tsi,
    decode_tvr,
    explain,
    tag_name,
)


def test_check_that_a_tvr_with_the_floor_limit_bit_is_explained():
    assert decode_tvr(bytes.fromhex("0000008000")) == ["Transaction exceeds floor limit"]


def test_check_that_a_tvr_with_several_bits_lists_each_and_flags_rfu_bits():
    result = decode_tvr(bytes.fromhex("8040000001"))
    assert result == [
        "Offline data authentication was not performed",
        "Expired application",
        "RFU (byte 5 bit 1)",
    ]


def test_check_that_a_tvr_of_the_wrong_length_is_rejected():
    with pytest.raises(TlvError):
        decode_tvr(b"\x00")


def test_check_that_tsi_bits_are_explained():
    assert decode_tsi(bytes.fromhex("E800")) == [
        "Offline data authentication was performed",
        "Cardholder verification was performed",
        "Card risk management was performed",
        "Terminal risk management was performed",
    ]


def test_check_that_aip_bits_are_explained():
    assert decode_aip(bytes.fromhex("3900")) == [
        "DDA supported",
        "Cardholder verification is supported",
        "Terminal risk management is to be performed",
        "CDA supported",
    ]


def test_check_that_cvm_results_are_explained_as_method_condition_and_result():
    assert decode_cvm_results(bytes.fromhex("420300")) == [
        "Method: Enciphered PIN verified online",
        "Condition: If terminal supports the CVM",
        "Result: Unknown",
    ]
    with pytest.raises(TlvError):
        decode_cvm_results(b"\x00")


def test_check_that_a_cvm_list_is_explained_with_amounts_x_and_y_and_each_rule():
    value = bytes.fromhex("000000000000271042031E031F00")
    assert decode_cvm_list(value) == [
        "Amount X: 0",
        "Amount Y: 10000",
        "Rule 1: Enciphered PIN verified online | If terminal supports the CVM"
        " | on failure: next rule",
        "Rule 2: Signature | If terminal supports the CVM | on failure: fail",
        "Rule 3: No CVM required | Always | on failure: fail",
    ]
    with pytest.raises(TlvError):
        decode_cvm_list(b"\x00" * 9)


@pytest.mark.parametrize(
    "cid,kind",
    [("00", "AAC (decline)"), ("40", "TC (approve offline)"), ("80", "ARQC (go online)")],
)
def test_check_that_a_cid_names_its_cryptogram_type(cid, kind):
    assert decode_cid(bytes.fromhex(cid)) == [f"Cryptogram: {kind}"]


def test_check_that_a_cid_reports_advice_required_and_rejects_an_empty_value():
    assert "Advice required" in decode_cid(b"\x08")
    with pytest.raises(TlvError):
        decode_cid(b"")


def test_check_that_a_dol_is_explained_and_tags_without_a_decoder_give_nothing():
    assert explain("9F38", bytes.fromhex("9F6604")) == [
        "9F66 (4 bytes) Terminal Transaction Qualifiers (TTQ)"
    ]
    assert explain("9F02", b"\x00") == []


def test_check_that_tag_names_are_found_case_insensitively_or_reported_unknown():
    assert tag_name("9f26") == "Application Cryptogram"
    assert tag_name("DF01") == "Unknown tag"
