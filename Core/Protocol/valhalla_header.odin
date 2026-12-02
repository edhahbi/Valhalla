package Protocol

import "core:encoding/endian"

ValhallaHeader :: struct {
	magic: u32,
	version: u8,
	flags: u8,
	type: ValhallaMessageType,
	request_id: u64,
	metadata_length: u32,
	payload_length: u64,
}

ValhallaHeaderError :: enum {
	None,
	InvalidMagic,
	InvalidVersion,
	InvalidFlags,
	InvalidType,
	MetadataTooLarge,
	PayloadTooLarge,
	FrameTooLarge,
}

ValhallaHeaderDecodeStatus :: enum {
	NeedMore,
	Complete,
	Invalid,
}

ValhallaFrameLimits :: struct {
	max_metadata_size: u32,
	max_payload_size: u64,
	max_frame_size: u64,
}

DEFAULT_FRAME_LIMITS :: ValhallaFrameLimits{
	max_metadata_size = 64 * 1024,
	max_payload_size = 1024 * 1024,
	max_frame_size = 1024 * 1024 + 64 * 1024 + 28,
}

MAGIC :: u32(0x5641554C)
VERSION :: u8(1)
VALHALLA_HEADER_SIZE :: 28

encode_header :: proc(header: ValhallaHeader, out: []u8) -> bool {
	if len(out) < VALHALLA_HEADER_SIZE {
		return false
	}
	if validate_header(header, DEFAULT_FRAME_LIMITS) != .None {
		return false
	}

	endian.put_u32(out[0:4], .Big, header.magic)
	out[4] = header.version
	out[5] = header.flags
	endian.put_u16(out[6:8], .Big, u16(header.type))
	endian.put_u64(out[8:16], .Big, header.request_id)
	endian.put_u32(out[16:20], .Big, header.metadata_length)
	endian.put_u64(out[20:28], .Big, header.payload_length)
	return true
}

decode_header :: proc(
	input: []u8,
	limits := DEFAULT_FRAME_LIMITS,
) -> (header: ValhallaHeader, status: ValhallaHeaderDecodeStatus, err: ValhallaHeaderError) {
	if len(input) < VALHALLA_HEADER_SIZE {
		return {}, .NeedMore, .None
	}

	magic, magic_ok := endian.get_u32(input[0:4], .Big)
	message_type, type_ok := endian.get_u16(input[6:8], .Big)
	request_id, request_id_ok := endian.get_u64(input[8:16], .Big)
	metadata_length, metadata_length_ok := endian.get_u32(input[16:20], .Big)
	payload_length, payload_length_ok := endian.get_u64(input[20:28], .Big)
	if !magic_ok || !type_ok || !request_id_ok || !metadata_length_ok || !payload_length_ok {
		return {}, .Invalid, .InvalidType
	}

	header = ValhallaHeader{
		magic = magic,
		version = input[4],
		flags = input[5],
		type = ValhallaMessageType(message_type),
		request_id = request_id,
		metadata_length = metadata_length,
		payload_length = payload_length,
	}
	err = validate_header(header, limits)
	if err != .None {
		return {}, .Invalid, err
	}
	return header, .Complete, .None
}

validate_header :: proc(header: ValhallaHeader, limits: ValhallaFrameLimits) -> ValhallaHeaderError {
	if header.magic != MAGIC {
		return .InvalidMagic
	}
	if header.version != VERSION {
		return .InvalidVersion
	}
	if header.flags != 0 {
		return .InvalidFlags
	}
	if !is_known_message_type(header.type) {
		return .InvalidType
	}
	if header.metadata_length > limits.max_metadata_size {
		return .MetadataTooLarge
	}
	if header.payload_length > limits.max_payload_size ||
	   header.payload_length > u64(max(u32)) {
		return .PayloadTooLarge
	}

	metadata_and_header_size := u64(header.metadata_length) + VALHALLA_HEADER_SIZE
	if metadata_and_header_size > limits.max_frame_size {
		return .FrameTooLarge
	}
	if header.payload_length > limits.max_frame_size - metadata_and_header_size {
		return .FrameTooLarge
	}
	return .None
}

is_known_message_type :: proc(message_type: ValhallaMessageType) -> bool {
	switch message_type {
	case .AUTH_REQUEST, .AUTH_RESPONSE, .LOGOUT_REQUEST, .LOGOUT_RESPONSE,
	     .LIST_REQUEST, .LIST_RESPONSE, .STAT_RESPONSE, .STAT_REQUEST,
	     .DOWNLOAD_REQUEST, .DOWNLOAD_ACCEPTED, .DOWNLOAD_DATA, .DOWNLOAD_COMPLETE,
	     .UPLOAD_REQUEST, .UPLOAD_ACCEPTED, .UPLOAD_DATA, .UPLOAD_COMPLETE, .UPLOAD_RESULT,
	     .CREATE_DIR_REQUEST, .CREATE_DIR_RESPONSE, .DELETE_REQUEST, .DELETE_RESPONSE,
	     .RENAME_REQUEST, .RENAME_RESPONSE, .ERROR, .PING, .PONG:
		return true
	}
	return false
}
