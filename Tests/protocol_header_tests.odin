package Tests

import "../Core/Protocol"

import "core:encoding/endian"
import "core:testing"

metadata_bytes :: proc(value: string) -> []u8 {
	return transmute([]u8)value
}

@(test)
test_header_encodes_exact_big_endian_wire_layout :: proc(t: ^testing.T) {
	header := Protocol.ValhallaHeader{
		magic = Protocol.MAGIC,
		version = Protocol.VERSION,
		type = .PING,
		request_id = 0x0102030405060708,
		metadata_length = 2,
		payload_length = 3,
	}
	encoded: [Protocol.VALHALLA_HEADER_SIZE]u8
	testing.expect(t, Protocol.encode_header(header, encoded[:]))

	expected := [Protocol.VALHALLA_HEADER_SIZE]u8{
		0x56, 0x41, 0x55, 0x4C, 0x01, 0x00, 0x00, 0xF1,
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x00, 0x00, 0x00, 0x02,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
	}
	for byte, index in expected {
		testing.expect_value(t, encoded[index], byte)
	}

	decoded, status, err := Protocol.decode_header(encoded[:])
	testing.expect_value(t, status, Protocol.ValhallaHeaderDecodeStatus.Complete)
	testing.expect_value(t, err, Protocol.ValhallaHeaderError.None)
	testing.expect_value(t, decoded, header)
}

@(test)
test_header_decoder_waits_for_complete_fixed_header :: proc(t: ^testing.T) {
	encoded: [Protocol.VALHALLA_HEADER_SIZE]u8
	header := Protocol.ValhallaHeader{
		magic = Protocol.MAGIC,
		version = Protocol.VERSION,
		type = .PING,
	}
	testing.expect(t, Protocol.encode_header(header, encoded[:]))
	_, status, err := Protocol.decode_header(encoded[:Protocol.VALHALLA_HEADER_SIZE - 1])
	testing.expect_value(t, status, Protocol.ValhallaHeaderDecodeStatus.NeedMore)
	testing.expect_value(t, err, Protocol.ValhallaHeaderError.None)
}

@(test)
test_all_message_type_values_match_protocol_table :: proc(t: ^testing.T) {
	expected := [26]u16{
		0x0001, 0x0002, 0x0003, 0x0004,
		0x0010, 0x0011, 0x0012, 0x0013,
		0x0020, 0x0021, 0x0022, 0x0023, 0x0024, 0x0025, 0x0026, 0x0027, 0x0028,
		0x0030, 0x0031, 0x0032, 0x0033, 0x0034, 0x0035,
		0x00F0, 0x00F1, 0x00F2,
	}
	actual := [26]Protocol.ValhallaMessageType{
		.AUTH_REQUEST, .AUTH_RESPONSE, .LOGOUT_REQUEST, .LOGOUT_RESPONSE,
		.LIST_REQUEST, .LIST_RESPONSE, .STAT_RESPONSE, .STAT_REQUEST,
		.DOWNLOAD_REQUEST, .DOWNLOAD_ACCEPTED, .DOWNLOAD_DATA, .DOWNLOAD_COMPLETE,
		.UPLOAD_REQUEST, .UPLOAD_ACCEPTED, .UPLOAD_DATA, .UPLOAD_COMPLETE, .UPLOAD_RESULT,
		.CREATE_DIR_REQUEST, .CREATE_DIR_RESPONSE, .DELETE_REQUEST, .DELETE_RESPONSE,
		.RENAME_REQUEST, .RENAME_RESPONSE, .ERROR, .PING, .PONG,
	}
	for value, index in expected {
		testing.expect_value(t, u16(actual[index]), value)
	}
}

@(test)
test_header_decoder_rejects_reserved_flags_and_unknown_types :: proc(t: ^testing.T) {
	header := Protocol.ValhallaHeader{
		magic = Protocol.MAGIC,
		version = Protocol.VERSION,
		type = .PING,
	}
	encoded: [Protocol.VALHALLA_HEADER_SIZE]u8
	testing.expect(t, Protocol.encode_header(header, encoded[:]))

	encoded[5] = 1
	_, status, err := Protocol.decode_header(encoded[:])
	testing.expect_value(t, status, Protocol.ValhallaHeaderDecodeStatus.Invalid)
	testing.expect_value(t, err, Protocol.ValhallaHeaderError.InvalidFlags)

	encoded[5] = 0
	encoded[6] = 0
	encoded[7] = 5
	_, status, err = Protocol.decode_header(encoded[:])
	testing.expect_value(t, status, Protocol.ValhallaHeaderDecodeStatus.Invalid)
	testing.expect_value(t, err, Protocol.ValhallaHeaderError.InvalidType)
}

@(test)
test_header_decoder_enforces_custom_frame_limits :: proc(t: ^testing.T) {
	header := Protocol.ValhallaHeader{
		magic = Protocol.MAGIC,
		version = Protocol.VERSION,
		type = .PING,
		metadata_length = 4,
	}
	encoded: [Protocol.VALHALLA_HEADER_SIZE]u8
	testing.expect(t, Protocol.encode_header(header, encoded[:]))
	limits := Protocol.ValhallaFrameLimits{
		max_metadata_size = 3,
		max_payload_size = 0,
		max_frame_size = Protocol.VALHALLA_HEADER_SIZE + 3,
	}
	_, status, err := Protocol.decode_header(encoded[:], limits)
	testing.expect_value(t, status, Protocol.ValhallaHeaderDecodeStatus.Invalid)
	testing.expect_value(t, err, Protocol.ValhallaHeaderError.MetadataTooLarge)
}

@(test)
test_header_decoder_enforces_total_and_buffer_representable_lengths :: proc(t: ^testing.T) {
	header := Protocol.ValhallaHeader{
		magic = Protocol.MAGIC,
		version = Protocol.VERSION,
		type = .PING,
		metadata_length = 2,
	}
	encoded: [Protocol.VALHALLA_HEADER_SIZE]u8
	testing.expect(t, Protocol.encode_header(header, encoded[:]))

	limits := Protocol.ValhallaFrameLimits{
		max_metadata_size = 2,
		max_payload_size = 0,
		max_frame_size = Protocol.VALHALLA_HEADER_SIZE + 1,
	}
	_, status, err := Protocol.decode_header(encoded[:], limits)
	testing.expect_value(t, status, Protocol.ValhallaHeaderDecodeStatus.Invalid)
	testing.expect_value(t, err, Protocol.ValhallaHeaderError.FrameTooLarge)

	endian.put_u64(encoded[20:28], .Big, u64(max(u32)) + 1)
	limits.max_payload_size = max(u64)
	limits.max_frame_size = max(u64)
	_, status, err = Protocol.decode_header(encoded[:], limits)
	testing.expect_value(t, status, Protocol.ValhallaHeaderDecodeStatus.Invalid)
	testing.expect_value(t, err, Protocol.ValhallaHeaderError.PayloadTooLarge)
}

@(test)
test_metadata_validation_checks_message_schema_and_payload_rules :: proc(t: ^testing.T) {
	testing.expect(t, Protocol.validate_metadata(.PING, metadata_bytes(`{}`), 0))
	testing.expect(t, !Protocol.validate_metadata(.PING, metadata_bytes(`{"extra":true}`), 0))
	testing.expect(t, !Protocol.validate_metadata(.DOWNLOAD_REQUEST, metadata_bytes(`{"path":1}`), 0))
	testing.expect(t, !Protocol.validate_metadata(.PING, metadata_bytes(`{}`), 1))
	testing.expect(t, Protocol.validate_metadata(
		.DOWNLOAD_DATA,
		metadata_bytes(`{"transfer_id":"t","offset":0,"length":2}`),
		2,
	))
	testing.expect(t, !Protocol.validate_metadata(
		.DOWNLOAD_DATA,
		metadata_bytes(`{"transfer_id":"t","offset":0,"length":1}`),
		2,
	))
}

@(test)
test_metadata_validation_rejects_duplicate_json_object_keys :: proc(t: ^testing.T) {
	testing.expect(t, !Protocol.validate_metadata(
		.DOWNLOAD_REQUEST,
		metadata_bytes(`{"path":"first","path":"second"}`),
		0,
	))
}
