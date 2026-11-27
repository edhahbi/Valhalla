package Tests

import "../Core/Memory"
import "../Core/Parser"
import "../Core/Protocol"

import "core:encoding/endian"
import "core:testing"

build_packet :: proc(
	payload: []u8,
	message_type: Protocol.ValhallaMessageType = .PING,
) -> []u8 {
	packet := make([]u8, Protocol.VALHALLA_HEADER_SIZE + len(payload))
	endian.put_u32(packet[0:4], .Big, Protocol.MAGIC)
	packet[4] = Protocol.VERSION
	endian.put_u16(packet[5:7], .Big, u16(message_type))
	endian.put_u32(packet[7:Protocol.VALHALLA_HEADER_SIZE], .Big, u32(len(payload)))
	for byte, index in payload {
		packet[Protocol.VALHALLA_HEADER_SIZE + index] = byte
	}

	return packet
}

@(test)
test_incremental_parser_accepts_one_byte_at_a_time :: proc(t: ^testing.T) {
	payload := []u8{0xAA, 0xBB, 0xCC}
	packet := build_packet(payload)
	defer delete(packet)

	buffer := Memory.buffer_create(u32(len(packet)))
	defer delete(buffer.data)

	parser := Parser.create_vault_parser(&buffer)
	defer Parser.parser_destroy(&parser)

	for byte in packet {
		chunk := []u8{byte}
		testing.expect(t, Memory.buffer_write(&buffer, chunk))
		Parser.parser_state_machine(&parser)
	}

	switch state in parser.state {
	case Parser.ValhallaCompleteState:
		testing.expect_value(t, state.phase, Parser.ValhallaParserPhase.Payload)
	case Parser.ValhallaIncompleteState:
		testing.expect(t, false)
	case Parser.ValhallaParserError:
		testing.expect(t, false)
	}

	testing.expect_value(t, parser.type, Protocol.ValhallaMessageType.PING)
	testing.expect_value(t, parser.payload_length, u32(len(payload)))

	available := Memory.buffer_available(&parser.payload)
	testing.expect_value(t, len(available), len(payload))
	for byte, index in payload {
		testing.expect_value(t, available[index], byte)
	}
}

@(test)
test_incremental_parser_accepts_every_two_chunk_split :: proc(t: ^testing.T) {
	payload := []u8{10, 20, 30, 40}
	packet := build_packet(payload)
	defer delete(packet)

	for split in 1..<len(packet) {
		buffer := Memory.buffer_create(u32(len(packet)))

		parser := Parser.create_vault_parser(&buffer)
		testing.expect(t, Memory.buffer_write(&buffer, packet[:split]))
		Parser.parser_state_machine(&parser)

		testing.expect(t, Memory.buffer_write(&buffer, packet[split:]))
		Parser.parser_state_machine(&parser)

		switch state in parser.state {
		case Parser.ValhallaCompleteState:
			testing.expect_value(t, state.phase, Parser.ValhallaParserPhase.Payload)
		case Parser.ValhallaIncompleteState:
			testing.expect(t, false)
		case Parser.ValhallaParserError:
			testing.expect(t, false)
		}

		available := Memory.buffer_available(&parser.payload)
		testing.expect_value(t, len(available), len(payload))
		for byte, index in payload {
			testing.expect_value(t, available[index], byte)
		}

		Parser.parser_destroy(&parser)
		delete(buffer.data)
	}
}

@(test)
test_incremental_parser_reports_partial_states_before_completion :: proc(t: ^testing.T) {
	payload := []u8{1, 2, 3}
	packet := build_packet(payload)
	defer delete(packet)

	buffer := Memory.buffer_create(u32(len(packet)))
	defer delete(buffer.data)

	parser := Parser.create_vault_parser(&buffer)
	defer Parser.parser_destroy(&parser)

	for index in 0..<len(packet) {
		testing.expect(t, Memory.buffer_write(&buffer, packet[index:index + 1]))
		Parser.parser_state_machine(&parser)

		if index == len(packet) - 1 {
			switch state in parser.state {
			case Parser.ValhallaCompleteState:
				testing.expect_value(t, state.phase, Parser.ValhallaParserPhase.Payload)
			case Parser.ValhallaIncompleteState:
				testing.expect(t, false)
			case Parser.ValhallaParserError:
				testing.expect(t, false)
			}
		} else {
			switch state in parser.state {
			case Parser.ValhallaIncompleteState:
			case Parser.ValhallaCompleteState:
				// A complete header field advances immediately to the next phase.
			case Parser.ValhallaParserError:
				testing.expect(t, false)
			}
		}
	}
}

@(test)
test_incremental_parser_rejects_invalid_magic :: proc(t: ^testing.T) {
	buffer := Memory.buffer_create(4)
	defer delete(buffer.data)

	packet := []u8{0, 0, 0, 0}
	testing.expect(t, Memory.buffer_write(&buffer, packet))

	parser := Parser.create_vault_parser(&buffer)
	Parser.parser_state_machine(&parser)

	switch state in parser.state {
	case Parser.ValhallaParserError:
		testing.expect_value(t, state, Parser.ValhallaParserError.InvalidMagicBytes)
	case Parser.ValhallaIncompleteState:
		testing.expect(t, false)
	case Parser.ValhallaCompleteState:
		testing.expect(t, false)
	}
}

@(test)
test_incremental_parser_rejects_invalid_version :: proc(t: ^testing.T) {
	buffer := Memory.buffer_create(5)
	defer delete(buffer.data)

	packet := []u8{0x56, 0x4F, 0x4C, 0x54, 2}
	testing.expect(t, Memory.buffer_write(&buffer, packet))

	parser := Parser.create_vault_parser(&buffer)
	Parser.parser_state_machine(&parser)

	switch state in parser.state {
	case Parser.ValhallaParserError:
		testing.expect_value(t, state, Parser.ValhallaParserError.InvalidVersion)
	case Parser.ValhallaIncompleteState:
		testing.expect(t, false)
	case Parser.ValhallaCompleteState:
		testing.expect(t, false)
	}
}

@(test)
test_incremental_parser_rejects_invalid_type :: proc(t: ^testing.T) {
	buffer := Memory.buffer_create(7)
	defer delete(buffer.data)

	packet := []u8{0x56, 0x4F, 0x4C, 0x54, 1, 0xFF, 0xFF}
	testing.expect(t, Memory.buffer_write(&buffer, packet))

	parser := Parser.create_vault_parser(&buffer)
	Parser.parser_state_machine(&parser)

	switch state in parser.state {
	case Parser.ValhallaParserError:
		testing.expect_value(t, state, Parser.ValhallaParserError.InvalidType)
	case Parser.ValhallaIncompleteState:
		testing.expect(t, false)
	case Parser.ValhallaCompleteState:
		testing.expect(t, false)
	}
}

@(test)
test_incremental_parser_reset_restores_initial_state :: proc(t: ^testing.T) {
	payload := []u8{5, 6}
	packet := build_packet(payload)
	defer delete(packet)

	buffer := Memory.buffer_create(u32(len(packet)))
	defer delete(buffer.data)
	parser := Parser.create_vault_parser(&buffer)

	testing.expect(t, Memory.buffer_write(&buffer, packet))
	Parser.parser_state_machine(&parser)
	testing.expect_value(t, parser.payload_length, u32(len(payload)))

	Parser.reset_vault_parser(&parser)

	switch state in parser.state {
	case Parser.ValhallaIncompleteState:
		testing.expect_value(t, state.phase, Parser.ValhallaParserPhase.Magic)
	case Parser.ValhallaCompleteState:
		testing.expect(t, false)
	case Parser.ValhallaParserError:
		testing.expect(t, false)
	}

	testing.expect_value(t, parser.payload_length, u32(0))
	testing.expect(t, parser.payload.data == nil)

	Parser.parser_destroy(&parser)
}
