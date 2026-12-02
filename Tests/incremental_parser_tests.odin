package Tests

import "../Core/Memory"
import "../Core/Parser"
import "../Core/Protocol"

import "core:testing"

bytes_from_string :: proc(value: string) -> []u8 {
	return transmute([]u8)value
}

build_packet :: proc(
	message_type: Protocol.ValhallaMessageType = .PING,
	metadata: []u8 = []u8{0x7B, 0x7D},
	payload: []u8 = nil,
	request_id: u64 = 0,
) -> []u8 {
	packet := make([]u8, Protocol.VALHALLA_HEADER_SIZE + len(metadata) + len(payload))
	header := Protocol.ValhallaHeader{
		magic = Protocol.MAGIC,
		version = Protocol.VERSION,
		type = message_type,
		request_id = request_id,
		metadata_length = u32(len(metadata)),
		payload_length = u64(len(payload)),
	}
	Protocol.encode_header(header, packet[:Protocol.VALHALLA_HEADER_SIZE])
	for byte, index in metadata {
		packet[Protocol.VALHALLA_HEADER_SIZE + index] = byte
	}
	for byte, index in payload {
		packet[Protocol.VALHALLA_HEADER_SIZE + len(metadata) + index] = byte
	}
	return packet
}

expect_complete :: proc(t: ^testing.T, parser: ^Parser.ValhallaParser) {
	#partial switch state in parser.state {
	case Parser.ValhallaCompleteState:
		testing.expect_value(t, state.phase, Parser.ValhallaParserPhase.Payload)
	case:
		testing.expect(t, false)
	}
}

@(test)
test_incremental_parser_accepts_one_byte_at_a_time :: proc(t: ^testing.T) {
	metadata := bytes_from_string(`{"transfer_id":"t","offset":0,"length":3}`)
	payload := []u8{0xAA, 0xBB, 0xCC}
	packet := build_packet(.DOWNLOAD_DATA, metadata, payload)
	defer delete(packet)

	buffer := Memory.buffer_create(u32(len(packet)))
	defer delete(buffer.data)
	parser := Parser.create_vault_parser(&buffer)
	defer Parser.parser_destroy(&parser)

	for byte in packet {
		testing.expect(t, Memory.buffer_write(&buffer, []u8{byte}))
		Parser.parser_state_machine(&parser)
	}

	expect_complete(t, &parser)
	testing.expect_value(t, parser.header.type, Protocol.ValhallaMessageType.DOWNLOAD_DATA)
	testing.expect_value(t, parser.header.request_id, u64(0))
	testing.expect_value(t, len(Memory.buffer_available(&parser.metadata)), len(metadata))
	testing.expect_value(t, len(Memory.buffer_available(&parser.payload)), len(payload))
	for byte, index in payload {
		testing.expect_value(t, Memory.buffer_available(&parser.payload)[index], byte)
	}
}

@(test)
test_incremental_parser_accepts_every_two_chunk_split :: proc(t: ^testing.T) {
	metadata := bytes_from_string(`{"path":"file"}`)
	packet := build_packet(.DOWNLOAD_REQUEST, metadata)
	defer delete(packet)

	for split in 1..<len(packet) {
		buffer := Memory.buffer_create(u32(len(packet)))
		parser := Parser.create_vault_parser(&buffer)

		testing.expect(t, Memory.buffer_write(&buffer, packet[:split]))
		Parser.parser_state_machine(&parser)
		testing.expect(t, Memory.buffer_write(&buffer, packet[split:]))
		Parser.parser_state_machine(&parser)

		expect_complete(t, &parser)
		testing.expect_value(t, len(Memory.buffer_available(&parser.metadata)), len(metadata))
		Parser.parser_destroy(&parser)
		delete(buffer.data)
	}
}

@(test)
test_incremental_parser_preserves_following_frames :: proc(t: ^testing.T) {
	first := build_packet(.PING, bytes_from_string(`{}`), nil, 12)
	second := build_packet(.PONG, bytes_from_string(`{}`), nil, 13)
	defer delete(first)
	defer delete(second)

	split := Protocol.VALHALLA_HEADER_SIZE + 1
	buffer := Memory.buffer_create(u32(len(first) + len(second)))
	defer delete(buffer.data)
	parser := Parser.create_vault_parser(&buffer)
	defer Parser.parser_destroy(&parser)

	testing.expect(t, Memory.buffer_write(&buffer, first))
	testing.expect(t, Memory.buffer_write(&buffer, second[:split]))
	Parser.parser_state_machine(&parser)
	expect_complete(t, &parser)
	testing.expect_value(t, parser.header.request_id, u64(12))
	testing.expect_value(t, len(Memory.buffer_available(&buffer)), split)

	Parser.parser_reset_message(&parser)
	Parser.parser_state_machine(&parser)
	#partial switch state in parser.state {
	case Parser.ValhallaIncompleteState:
		testing.expect_value(t, state.phase, Parser.ValhallaParserPhase.Metadata)
	case:
		testing.expect(t, false)
	}
	testing.expect(t, Memory.buffer_write(&buffer, second[split:]))
	Parser.parser_state_machine(&parser)
	expect_complete(t, &parser)
	testing.expect_value(t, parser.header.type, Protocol.ValhallaMessageType.PONG)
	testing.expect_value(t, parser.header.request_id, u64(13))
	testing.expect_value(t, len(Memory.buffer_available(&buffer)), 0)
}

@(test)
test_incremental_parser_rejects_invalid_magic :: proc(t: ^testing.T) {
	packet := build_packet()
	defer delete(packet)
	packet[0] = 0

	buffer := Memory.buffer_create(u32(len(packet)))
	defer delete(buffer.data)
	testing.expect(t, Memory.buffer_write(&buffer, packet))
	parser := Parser.create_vault_parser(&buffer)
	defer Parser.parser_destroy(&parser)
	Parser.parser_state_machine(&parser)

	#partial switch state in parser.state {
	case Parser.ValhallaParserError:
		testing.expect_value(t, state, Parser.ValhallaParserError.InvalidMagicBytes)
	case:
		testing.expect(t, false)
	}
	testing.expect(t, parser.metadata.data == nil)
	testing.expect(t, parser.payload.data == nil)
}

@(test)
test_incremental_parser_rejects_reserved_flags :: proc(t: ^testing.T) {
	packet := build_packet()
	defer delete(packet)
	packet[5] = 1

	buffer := Memory.buffer_create(u32(len(packet)))
	defer delete(buffer.data)
	testing.expect(t, Memory.buffer_write(&buffer, packet))
	parser := Parser.create_vault_parser(&buffer)
	defer Parser.parser_destroy(&parser)
	Parser.parser_state_machine(&parser)

	#partial switch state in parser.state {
	case Parser.ValhallaParserError:
		testing.expect_value(t, state, Parser.ValhallaParserError.InvalidFlags)
	case:
		testing.expect(t, false)
	}
	testing.expect(t, parser.metadata.data == nil)
}

@(test)
test_incremental_parser_rejects_unsupported_version :: proc(t: ^testing.T) {
	packet := build_packet()
	defer delete(packet)
	packet[4] = 2

	buffer := Memory.buffer_create(u32(len(packet)))
	defer delete(buffer.data)
	testing.expect(t, Memory.buffer_write(&buffer, packet))
	parser := Parser.create_vault_parser(&buffer)
	defer Parser.parser_destroy(&parser)
	Parser.parser_state_machine(&parser)

	#partial switch state in parser.state {
	case Parser.ValhallaParserError:
		testing.expect_value(t, state, Parser.ValhallaParserError.InvalidVersion)
	case:
		testing.expect(t, false)
	}
	testing.expect(t, parser.metadata.data == nil)
}

@(test)
test_incremental_parser_rejects_unknown_message_type :: proc(t: ^testing.T) {
	packet := build_packet()
	defer delete(packet)
	packet[6] = 0x01
	packet[7] = 0x05

	buffer := Memory.buffer_create(u32(len(packet)))
	defer delete(buffer.data)
	testing.expect(t, Memory.buffer_write(&buffer, packet))
	parser := Parser.create_vault_parser(&buffer)
	defer Parser.parser_destroy(&parser)
	Parser.parser_state_machine(&parser)

	#partial switch state in parser.state {
	case Parser.ValhallaParserError:
		testing.expect_value(t, state, Parser.ValhallaParserError.InvalidType)
	case:
		testing.expect(t, false)
	}
	testing.expect(t, parser.payload.data == nil)
}

@(test)
test_incremental_parser_rejects_metadata_over_limit_before_allocation :: proc(t: ^testing.T) {
	packet := build_packet()
	defer delete(packet)
	packet[16] = 0x00
	packet[17] = 0x01
	packet[18] = 0x00
	packet[19] = 0x01

	buffer := Memory.buffer_create(u32(len(packet)))
	defer delete(buffer.data)
	testing.expect(t, Memory.buffer_write(&buffer, packet))
	parser := Parser.create_vault_parser(&buffer)
	defer Parser.parser_destroy(&parser)
	Parser.parser_state_machine(&parser)

	#partial switch state in parser.state {
	case Parser.ValhallaParserError:
		testing.expect_value(t, state, Parser.ValhallaParserError.InvalidMetadataLength)
	case:
		testing.expect(t, false)
	}
	testing.expect(t, parser.metadata.data == nil)
	testing.expect(t, parser.payload.data == nil)
}

@(test)
test_incremental_parser_rejects_payload_over_limit_before_allocation :: proc(t: ^testing.T) {
	packet := build_packet()
	defer delete(packet)
	packet[20] = 0x00
	packet[21] = 0x00
	packet[22] = 0x00
	packet[23] = 0x00
	packet[24] = 0x00
	packet[25] = 0x10
	packet[26] = 0x00
	packet[27] = 0x01

	buffer := Memory.buffer_create(u32(len(packet)))
	defer delete(buffer.data)
	testing.expect(t, Memory.buffer_write(&buffer, packet))
	parser := Parser.create_vault_parser(&buffer)
	defer Parser.parser_destroy(&parser)
	Parser.parser_state_machine(&parser)

	#partial switch state in parser.state {
	case Parser.ValhallaParserError:
		testing.expect_value(t, state, Parser.ValhallaParserError.InvalidPayloadLength)
	case:
		testing.expect(t, false)
	}
	testing.expect(t, parser.metadata.data == nil)
	testing.expect(t, parser.payload.data == nil)
}

@(test)
test_incremental_parser_rejects_non_object_and_invalid_json_metadata :: proc(t: ^testing.T) {
	metadata_cases := [2][]u8{bytes_from_string(`[]`), bytes_from_string(`{"path":`)}
	for metadata in metadata_cases {
		packet := build_packet(.DOWNLOAD_REQUEST, metadata)
		buffer := Memory.buffer_create(u32(len(packet)))
		parser := Parser.create_vault_parser(&buffer)

		testing.expect(t, Memory.buffer_write(&buffer, packet))
		Parser.parser_state_machine(&parser)
		#partial switch state in parser.state {
		case Parser.ValhallaParserError:
			testing.expect_value(t, state, Parser.ValhallaParserError.InvalidMetadata)
		case:
			testing.expect(t, false)
		}

		@(test)
		test_incremental_parser_rejects_invalid_utf8_metadata :: proc(t: ^testing.T) {
			metadata := []u8{0x7B, 0x22, 0x78, 0x22, 0x3A, 0x22, 0xFF, 0x22, 0x7D}
			packet := build_packet(.PING, metadata)
			defer delete(packet)
			buffer := Memory.buffer_create(u32(len(packet)))
			defer delete(buffer.data)
			parser := Parser.create_vault_parser(&buffer)
			defer Parser.parser_destroy(&parser)

			testing.expect(t, Memory.buffer_write(&buffer, packet))
			Parser.parser_state_machine(&parser)
			#partial switch state in parser.state {
			case Parser.ValhallaParserError:
				testing.expect_value(t, state, Parser.ValhallaParserError.InvalidMetadata)
			case:
				testing.expect(t, false)
			}
		}

		Parser.parser_destroy(&parser)
		delete(buffer.data)
		delete(packet)
	}
}

@(test)
test_incremental_parser_rejects_transfer_length_mismatch :: proc(t: ^testing.T) {
	packet := build_packet(.UPLOAD_DATA, bytes_from_string(`{"transfer_id":"t","offset":0,"length":2}`), []u8{1})
	defer delete(packet)

	buffer := Memory.buffer_create(u32(len(packet)))
	defer delete(buffer.data)
	parser := Parser.create_vault_parser(&buffer)
	defer Parser.parser_destroy(&parser)
	testing.expect(t, Memory.buffer_write(&buffer, packet))
	Parser.parser_state_machine(&parser)

	#partial switch state in parser.state {
	case Parser.ValhallaParserError:
		testing.expect_value(t, state, Parser.ValhallaParserError.InvalidMetadata)
	case:
		testing.expect(t, false)
	}
}
