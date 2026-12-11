from emv_tlv import Tlv, encode, parse, render
from emv_tlv.cli import main
from emv_tlv.render import mask


def test_check_that_a_field_55_renders_with_names_lengths_and_decoded_bits(field55):
    text = render(parse(field55))
    assert "9F27 Cryptogram Information Data [1] 80" in text
    assert "- Cryptogram: ARQC (go online)" in text
    assert "- Transaction exceeds floor limit" in text


def test_check_that_rendering_masks_pan_track_2_and_cardholder_name():
    data = encode(
        [
            Tlv(
                "70",
                b"",
                [
                    Tlv("5A", bytes.fromhex("4111111111111111")),
                    Tlv("57", bytes.fromhex("4111111111111111D28122011234567F")),
                    Tlv("5F20", b"TEST/CARD"),
                    Tlv("50", b"VISA"),
                ],
            )
        ]
    )
    text = render(parse(data))
    assert "411111******1111" in text
    assert "4111111111111111" not in text
    assert "TEST/CARD" not in text
    assert "(VISA)" in text
    assert "4111111111111111" in render(parse(data), masked=False)


def test_check_that_a_value_too_short_to_be_a_pan_is_left_as_it_is():
    assert mask("5A", bytes.fromhex("12345678")) == "12345678"


def test_check_that_a_value_that_cannot_be_decoded_is_flagged():
    assert "Cannot decode" in render(parse("950100"))


def test_check_that_the_decode_command_prints_a_field_55(capsys, field55):
    assert main(["decode", field55]) == 0
    assert "ARQC" in capsys.readouterr().out


def test_check_that_the_tvr_and_tsi_commands_decode_a_single_value(capsys):
    assert main(["tvr", "0000008000"]) == 0
    assert "floor limit" in capsys.readouterr().out
    assert main(["tsi", "0000"]) == 0
    assert "No bits set" in capsys.readouterr().out


def test_check_that_bad_input_exits_with_code_1_and_an_error_message(capsys):
    assert main(["decode", "9F27"]) == 1
    assert main(["tvr", "zz"]) == 1
    assert "error:" in capsys.readouterr().err
