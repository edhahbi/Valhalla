package Tests

import "../Core/Network"
import "../Core/Protocol"

import "core:net"
import "core:thread"
import "core:testing"

Client_Test_Server :: struct {
	listener: net.TCP_Socket,
	request_type: Protocol.ValhallaMessageType,
	request_id: u64,
	failed: bool,
}

read_test_socket_exact :: proc(socket: net.TCP_Socket, buffer: []u8) -> bool {
	offset := 0
	for offset < len(buffer) {
		read, err := net.recv_tcp(socket, buffer[offset:])
		if err != .None || read == 0 {
			return false
		}
		offset += read
	}
	return true
}

client_test_server_thread :: proc(thread: ^thread.Thread) {
	server := cast(^Client_Test_Server)thread.user_args[0]
	socket, _, accept_err := net.accept_tcp(server.listener)
	if accept_err != .None {
		server.failed = true
		return
	}
	defer net.close(socket)

	encoded_header: [Protocol.VALHALLA_HEADER_SIZE]u8
	if !read_test_socket_exact(socket, encoded_header[:]) {
		server.failed = true
		return
	}
	header, status, header_err := Protocol.decode_header(encoded_header[:])
	if status != .Complete || header_err != .None {
		server.failed = true
		return
	}

	body := make([]u8, int(header.metadata_length + u32(header.payload_length)))
	defer delete(body)
	if !read_test_socket_exact(socket, body) ||
	   !Protocol.validate_metadata(header.type, body[:header.metadata_length], header.payload_length) {
		server.failed = true
		return
	}
	server.request_type = header.type
	server.request_id = header.request_id

	response: [Protocol.VALHALLA_HEADER_SIZE + 2]u8
	response_header := Protocol.ValhallaHeader{
		magic = Protocol.MAGIC,
		version = Protocol.VERSION,
		type = .PONG,
		request_id = header.request_id,
		metadata_length = 2,
	}
	if !Protocol.encode_header(response_header, response[:Protocol.VALHALLA_HEADER_SIZE]) {
		server.failed = true
		return
	}
	response[Protocol.VALHALLA_HEADER_SIZE] = '{'
	response[Protocol.VALHALLA_HEADER_SIZE + 1] = '}'
	written, send_err := net.send_tcp(socket, response[:])
	if send_err != .None || written != len(response) {
		server.failed = true
	}
}

@(test)
test_client_frame_codec_round_trips_payload :: proc(t: ^testing.T) {
	metadata := `{"transfer_id":"client-test","offset":0,"length":4}`
	payload := []u8{0, 1, 0xFE, 0xFF}
	message := Protocol.ValhallaMessage{
		header = Protocol.ValhallaHeader{
			magic = Protocol.MAGIC,
			version = Protocol.VERSION,
			type = .DOWNLOAD_DATA,
			request_id = 0x1020304050607080,
		},
		metadata = transmute([]u8)metadata,
		payload = payload,
	}

	encoded, encode_err := Network.encode_client_message(message, context.allocator)
	testing.expect(t, !Network.client_error_occurred(encode_err))
	if Network.client_error_occurred(encode_err) {
		return
	}
	defer delete(encoded, context.allocator)

	decoded, decode_err := Network.decode_client_frame(encoded, context.allocator)
	testing.expect(t, !Network.client_error_occurred(decode_err))
	if Network.client_error_occurred(decode_err) {
		return
	}
	client := Network.ValhallaClient{allocator = context.allocator}
	defer Network.destroy_client_message(&client, &decoded)

	testing.expect_value(t, decoded.header.type, Protocol.ValhallaMessageType.DOWNLOAD_DATA)
	testing.expect_value(t, decoded.header.request_id, u64(0x1020304050607080))
	testing.expect_value(t, string(decoded.metadata), metadata)
	testing.expect_value(t, len(decoded.payload), len(payload))
	for byte, index in payload {
		testing.expect_value(t, decoded.payload[index], byte)
	}
}

@(test)
test_client_frame_decoder_rejects_truncation_and_invalid_headers :: proc(t: ^testing.T) {
	metadata := `{}`
	message := Protocol.ValhallaMessage{
		header = Protocol.ValhallaHeader{
			magic = Protocol.MAGIC,
			version = Protocol.VERSION,
			type = .PING,
			request_id = 3,
		},
		metadata = transmute([]u8)metadata,
	}
	encoded, encode_err := Network.encode_client_message(message, context.allocator)
	testing.expect(t, !Network.client_error_occurred(encode_err))
	if Network.client_error_occurred(encode_err) {
		return
	}
	defer delete(encoded, context.allocator)

	_, truncated_err := Network.decode_client_frame(
		encoded[:len(encoded) - 1],
		context.allocator,
	)
	testing.expect_value(t, truncated_err.code, Network.ValhallaClientErrorCode.TruncatedFrame)

	invalid_header := make([]u8, len(encoded), context.allocator)
	defer delete(invalid_header, context.allocator)
	copy(invalid_header, encoded)
	invalid_header[0] = 0
	_, header_err := Network.decode_client_frame(invalid_header, context.allocator)
	testing.expect_value(t, header_err.code, Network.ValhallaClientErrorCode.InvalidHeader)

	invalid_metadata: [Protocol.VALHALLA_HEADER_SIZE + 1]u8
	invalid_metadata_header := Protocol.ValhallaHeader{
		magic = Protocol.MAGIC,
		version = Protocol.VERSION,
		type = .PING,
		request_id = 4,
		metadata_length = 1,
	}
	testing.expect(
		t,
		Protocol.encode_header(invalid_metadata_header, invalid_metadata[:Protocol.VALHALLA_HEADER_SIZE]),
	)
	invalid_metadata[Protocol.VALHALLA_HEADER_SIZE] = 'x'
	_, metadata_err := Network.decode_client_frame(invalid_metadata[:], context.allocator)
	testing.expect_value(t, metadata_err.code, Network.ValhallaClientErrorCode.InvalidMetadata)
}

@(test)
test_client_connects_sends_and_receives_correlated_messages :: proc(t: ^testing.T) {
	listener, listen_err := net.listen_tcp({address = net.IP4_Loopback, port = 0})
	testing.expect(t, listen_err == nil)
	if listen_err != nil {
		return
	}
	defer net.close(listener)

	endpoint, endpoint_err := net.bound_endpoint(listener)
	testing.expect(t, endpoint_err == nil)
	if endpoint_err != nil {
		return
	}

	server := Client_Test_Server{listener = listener}
	server_thread := thread.create(client_test_server_thread)
	server_thread.user_args[0] = rawptr(&server)
	thread.start(server_thread)
	defer thread.destroy(server_thread)

	client, connect_err := Network.create_client(endpoint)
	testing.expect(t, !Network.client_error_occurred(connect_err))
	if Network.client_error_occurred(connect_err) {
		return
	}
	defer Network.destroy_client(&client)

	metadata := `{}`
	request_id, response, request_err := Network.client_request(
		&client,
		.PING,
		transmute([]u8)metadata,
	)
	testing.expect(t, !Network.client_error_occurred(request_err))
	if Network.client_error_occurred(request_err) {
		return
	}
	defer Network.destroy_client_message(&client, &response)

	thread.join(server_thread)
	testing.expect(t, !server.failed)
	testing.expect_value(t, server.request_type, Protocol.ValhallaMessageType.PING)
	testing.expect_value(t, server.request_id, request_id)
	testing.expect_value(t, response.header.type, Protocol.ValhallaMessageType.PONG)
	testing.expect_value(t, response.header.request_id, request_id)
}
