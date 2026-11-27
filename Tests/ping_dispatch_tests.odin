package Tests

import "../Core/Dispatcher"
import "../Core/Memory"
import "../Core/Parser"
import "../Core/Protocol"

import "core:encoding/endian"
import "core:testing"

make_ping_packet :: proc() -> [Protocol.VALHALLA_HEADER_SIZE]u8 {
	packet: [Protocol.VALHALLA_HEADER_SIZE]u8
	endian.put_u32(packet[0:4], .Big, Protocol.MAGIC)
	packet[4] = Protocol.VERSION
	endian.put_u16(packet[5:7], .Big, u16(Protocol.ValhallaMessageType.PING))
	endian.put_u32(packet[7:Protocol.VALHALLA_HEADER_SIZE], .Big, 0)
	return packet
}

expect_pong_response :: proc(t: ^testing.T, buffer: ^Memory.Buffer) {
	response := Memory.buffer_available(buffer)
	testing.expect_value(t, len(response), Protocol.VALHALLA_HEADER_SIZE)
	if len(response) != Protocol.VALHALLA_HEADER_SIZE {
		return
	}

	magic, magic_ok := endian.get_u32(response[0:4], .Big)
	testing.expect(t, magic_ok)
	testing.expect_value(t, magic, Protocol.MAGIC)
	testing.expect_value(t, response[4], Protocol.VERSION)

	message_type, type_ok := endian.get_u16(response[5:7], .Big)
	testing.expect(t, type_ok)
	testing.expect_value(t, message_type, u16(Protocol.ValhallaMessageType.PONG))

	payload_length, length_ok := endian.get_u32(response[7:11], .Big)
	testing.expect(t, length_ok)
	testing.expect_value(t, payload_length, u32(0))
}

@(test)
test_ping_dispatch_serializes_pong_without_overwriting_queued_request :: proc(t: ^testing.T) {
	request_buffer := Memory.buffer_create(64)
	response_buffer := Memory.buffer_create(64)
	defer delete(request_buffer.data)
	defer delete(response_buffer.data)

	parser := Parser.create_vault_parser(&request_buffer)
	defer Parser.parser_destroy(&parser)

	packet := make_ping_packet()
	testing.expect(t, Memory.buffer_write(&request_buffer, packet[:]))
	testing.expect(t, Memory.buffer_write(&request_buffer, packet[:]))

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
