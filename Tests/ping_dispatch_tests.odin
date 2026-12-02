package Tests

import "../Core/Dispatcher"
import "../Core/Memory"
import "../Core/Parser"
import "../Core/Protocol"

import "core:testing"

make_ping_packet :: proc() -> []u8 {
	packet := make([]u8, Protocol.VALHALLA_HEADER_SIZE + 2)
	header := Protocol.ValhallaHeader{
		magic = Protocol.MAGIC,
		version = Protocol.VERSION,
		type = .PING,
		request_id = 7,
		metadata_length = 2,
	}
	Protocol.encode_header(header, packet[:Protocol.VALHALLA_HEADER_SIZE])
	packet[Protocol.VALHALLA_HEADER_SIZE] = '{'
	packet[Protocol.VALHALLA_HEADER_SIZE + 1] = '}'
	return packet
}

expect_pong_response :: proc(t: ^testing.T, buffer: ^Memory.Buffer) {
	response := Memory.buffer_available(buffer)
	testing.expect_value(t, len(response), Protocol.VALHALLA_HEADER_SIZE + 2)
	if len(response) != Protocol.VALHALLA_HEADER_SIZE + 2 {
		return
	}

	header, status, err := Protocol.decode_header(response)
	testing.expect_value(t, status, Protocol.ValhallaHeaderDecodeStatus.Complete)
	testing.expect_value(t, err, Protocol.ValhallaHeaderError.None)
	testing.expect_value(t, header.magic, Protocol.MAGIC)
	testing.expect_value(t, header.version, Protocol.VERSION)
	testing.expect_value(t, header.type, Protocol.ValhallaMessageType.PONG)
	testing.expect_value(t, header.request_id, u64(7))
	testing.expect_value(t, header.metadata_length, u32(2))
	testing.expect_value(t, header.payload_length, u64(0))
	testing.expect_value(t, response[Protocol.VALHALLA_HEADER_SIZE], u8('{'))
	testing.expect_value(t, response[Protocol.VALHALLA_HEADER_SIZE + 1], u8('}'))
}

@(test)
test_ping_dispatch_serializes_pong_without_overwriting_queued_request :: proc(t: ^testing.T) {
	request_buffer := Memory.buffer_create(128)
	response_buffer := Memory.buffer_create(128)
	defer delete(request_buffer.data)
	defer delete(response_buffer.data)

	parser := Parser.create_vault_parser(&request_buffer)
	defer Parser.parser_destroy(&parser)

	packet := make_ping_packet()
	defer delete(packet)
	testing.expect(t, Memory.buffer_write(&request_buffer, packet))
	testing.expect(t, Memory.buffer_write(&request_buffer, packet))

	ctx := Dispatcher.DispatchingContext{
		parser = &parser,
		response_buffer = &response_buffer,
	}
	complete, err := Dispatcher.dispatch(&ctx)

	testing.expect(t, complete)
	testing.expect(t, err == nil)
	expect_pong_response(t, &response_buffer)

	queued_request := Memory.buffer_available(&request_buffer)
	testing.expect_value(t, len(queued_request), len(packet))
	if len(queued_request) == len(packet) {
		for byte, index in packet {
			testing.expect_value(t, queued_request[index], byte)
		}
	}

	Memory.buffer_reset(&response_buffer)
	Memory.buffer_compact(&request_buffer)
	Parser.parser_reset_message(&parser)
	complete, err = Dispatcher.dispatch(&ctx)

	testing.expect(t, complete)
	testing.expect(t, err == nil)
	expect_pong_response(t, &response_buffer)
}

@(test)
test_ping_dispatch_waits_for_remaining_request_bytes :: proc(t: ^testing.T) {
	request_buffer := Memory.buffer_create(64)
	response_buffer := Memory.buffer_create(64)
	defer delete(request_buffer.data)
	defer delete(response_buffer.data)

	parser := Parser.create_vault_parser(&request_buffer)
	defer Parser.parser_destroy(&parser)

	packet := make_ping_packet()
	defer delete(packet)
	testing.expect(t, Memory.buffer_write(&request_buffer, packet[:5]))

	ctx := Dispatcher.DispatchingContext{
		parser = &parser,
		response_buffer = &response_buffer,
	}
	complete, err := Dispatcher.dispatch(&ctx)

	testing.expect(t, !complete)
	testing.expect(t, err == nil)
	testing.expect_value(t, response_buffer.write_position, u32(0))

	testing.expect(t, Memory.buffer_write(&request_buffer, packet[5:]))
	complete, err = Dispatcher.dispatch(&ctx)

	testing.expect(t, complete)
	testing.expect(t, err == nil)
	expect_pong_response(t, &response_buffer)
}
