package Tests

import "../Core/Network"
import "../Core/Protocol"
import "../Core/Security"

import "core:encoding/json"
import "core:fmt"
import "core:net"
import "core:os"
import "core:path/filepath"
import "core:thread"
import "core:testing"

Client_Test_Server :: struct {
	listener: net.TCP_Socket,
	request_type: Protocol.ValhallaMessageType,
	request_id: u64,
	request_payload_length: u64,
	large_response: bool,
	failed: bool,
}

Client_Transfer_Test_Server :: struct {
	listener: net.TCP_Socket,
	failed: bool,
	received: [9]u8,
	received_length: int,
	chunk_count: int,
}

TLS_Client_Test_Server :: struct {
	listener: net.TCP_Socket,
	tls_context: Security.TLS_Server_Context,
	request_type: Protocol.ValhallaMessageType,
	request_id: u64,
	handshake_completed: bool,
	failed: bool,
}

tls_test_flush_server_output :: proc(
	socket: net.TCP_Socket,
	session: ^Security.TLS_Session,
) -> bool {
	ciphertext: [16 * 1024]u8
	for Security.tls_pending_ciphertext(session) > 0 {
		length := Security.tls_drain_ciphertext(session, ciphertext[:])
		if length <= 0 || !send_test_socket_all(socket, ciphertext[:length]) {
			return false
		}
	}
	return true
}

tls_test_server_thread :: proc(thread: ^thread.Thread) {
	server := cast(^TLS_Client_Test_Server)thread.user_args[0]
	socket, _, accept_err := net.accept_tcp(server.listener)
	if accept_err != .None {
		server.failed = true
		return
	}
	defer net.close(socket)

	session, session_err := Security.create_tls_server_session(&server.tls_context)
	if session_err != .None {
		server.failed = true
		return
	}
	defer Security.destroy_tls_session(&session)

	ciphertext: [16 * 1024]u8
	plaintext: [4096]u8
	received: [4096]u8
	received_length := 0
	request_complete := false
	for _ in 0..<16 {
		length, receive_err := net.recv_tcp(socket, ciphertext[:])
		if receive_err != .None || length <= 0 ||
		   !Security.tls_feed_ciphertext(&session, ciphertext[:length]) {
			server.failed = true
			return
		}

		if !session.handshaked {
			step := Security.tls_handshake(&session)
			if !tls_test_flush_server_output(socket, &session) {
				server.failed = true
				return
			}
			if step != .Complete && step != .Need_Input {
				server.failed = true
				return
			}
			server.handshake_completed = session.handshaked
			if !session.handshaked {
				continue
			}
		}

		for {
			read, step := Security.tls_read_plaintext(&session, plaintext[:])
			if read > 0 {
				if read > len(received) - received_length {
					server.failed = true
					return
				}
				copy(received[received_length:received_length + read], plaintext[:read])
				received_length += read
				if received_length >= Protocol.VALHALLA_HEADER_SIZE {
					header, status, header_err := Protocol.decode_header(received[:received_length])
					if status != .Complete || header_err != .None {
						server.failed = true
						return
					}
					frame_length := Protocol.VALHALLA_HEADER_SIZE +
						int(header.metadata_length) + int(header.payload_length)
					if received_length >= frame_length {
						server.request_type = header.type
						server.request_id = header.request_id
						metadata_start := Protocol.VALHALLA_HEADER_SIZE
						metadata_end := metadata_start + int(header.metadata_length)
						request_complete = Protocol.validate_metadata(
							header.type,
							received[metadata_start:metadata_end],
							header.payload_length,
						)
						break
					}
				}
				continue
			}
			if step != .Need_Input {
				server.failed = true
				return
			}
			break
		}
		if request_complete {
			break
		}
	}
	if !request_complete || server.request_type != .PING {
		server.failed = true
		return
	}

	response: [Protocol.VALHALLA_HEADER_SIZE + 2]u8
	header := Protocol.ValhallaHeader{
		magic = Protocol.MAGIC,
		version = Protocol.VERSION,
		type = .PONG,
		request_id = server.request_id,
		metadata_length = 2,
	}
	if !Protocol.encode_header(header, response[:Protocol.VALHALLA_HEADER_SIZE]) {
		server.failed = true
		return
	}
	response[Protocol.VALHALLA_HEADER_SIZE] = '{'
	response[Protocol.VALHALLA_HEADER_SIZE + 1] = '}'
	offset := 0
	for offset < len(response) {
		written, step := Security.tls_write_plaintext(&session, response[offset:])
		if written <= 0 || step != .Progress {
			server.failed = true
			return
		}
		offset += written
	}
	if !tls_test_flush_server_output(socket, &session) {
		server.failed = true
	}
}

@(test)
test_tls_client_verifies_certificate_and_exchanges_protocol_frame :: proc(t: ^testing.T) {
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

	tls_context, tls_context_err := Security.create_tls_server_context(
		Security.TLS_Server_Config{
			certificate_path = "Tests/testdata/tls-cert.pem",
			private_key_path = "Tests/testdata/tls-key.pem",
		},
	)
	testing.expect_value(t, tls_context_err, Security.TLS_Error.None)
	if tls_context_err != .None {
		return
	}
	defer Security.destroy_tls_server_context(&tls_context)

	server := TLS_Client_Test_Server{
		listener = listener,
		tls_context = tls_context,
	}
	server_thread := thread.create(tls_test_server_thread)
	server_thread.user_args[0] = rawptr(&server)
	thread.start(server_thread)

	client, connect_err := Network.create_tls_client(
		endpoint,
		"localhost",
		"Tests/testdata/tls-cert.pem",
	)
	testing.expect(t, !Network.client_error_occurred(connect_err))
	if !Network.client_error_occurred(connect_err) {
		metadata := `{}`
		request_id, response, request_err := Network.client_request(
			&client,
			.PING,
			transmute([]u8)metadata,
		)
		testing.expect(t, !Network.client_error_occurred(request_err))
		if !Network.client_error_occurred(request_err) {
			testing.expect_value(t, response.header.type, Protocol.ValhallaMessageType.PONG)
			testing.expect_value(t, response.header.request_id, request_id)
			Network.destroy_client_message(&client, &response)
		}
		Network.destroy_client(&client)
	}

	thread.join(server_thread)
	thread.destroy(server_thread)
	testing.expect(t, !server.failed)
	testing.expect_value(t, server.request_type, Protocol.ValhallaMessageType.PING)
}

@(test)
test_tls_client_rejects_certificate_hostname_mismatch :: proc(t: ^testing.T) {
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

	tls_context, tls_context_err := Security.create_tls_server_context(
		Security.TLS_Server_Config{
			certificate_path = "Tests/testdata/tls-cert.pem",
			private_key_path = "Tests/testdata/tls-key.pem",
		},
	)
	testing.expect_value(t, tls_context_err, Security.TLS_Error.None)
	if tls_context_err != .None {
		return
	}
	defer Security.destroy_tls_server_context(&tls_context)

	server := TLS_Client_Test_Server{
		listener = listener,
		tls_context = tls_context,
	}
	server_thread := thread.create(tls_test_server_thread)
	server_thread.user_args[0] = rawptr(&server)
	thread.start(server_thread)

	client, connect_err := Network.create_tls_client(
		endpoint,
		"wrong-hostname.invalid",
		"Tests/testdata/tls-cert.pem",
	)
	testing.expect(t, Network.client_error_occurred(connect_err))
	testing.expect_value(
		t,
		connect_err.tls_error,
		Security.TLS_Error.Certificate_Verification_Failure,
	)
	if !Network.client_error_occurred(connect_err) {
		Network.destroy_client(&client)
	}

	thread.join(server_thread)
	thread.destroy(server_thread)
	testing.expect(t, !server.handshake_completed)
}

Client_Test_Transfer_Data_Metadata :: struct {
	transfer_id: string,
	offset: i64,
	length: i64,
}

Client_Test_Upload_Complete_Metadata :: struct {
	transfer_id: string,
	size: i64,
}

Client_Test_Download_Request_Metadata :: struct {
	path: string,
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

send_test_socket_all :: proc(socket: net.TCP_Socket, buffer: []u8) -> bool {
	offset := 0
	for offset < len(buffer) {
		written, err := net.send_tcp(socket, buffer[offset:])
		if err != .None || written <= 0 {
			return false
		}
		offset += written
	}
	return true
}

read_test_frame :: proc(
	socket: net.TCP_Socket,
) -> (header: Protocol.ValhallaHeader, body: []u8, ok: bool) {
	encoded_header: [Protocol.VALHALLA_HEADER_SIZE]u8
	if !read_test_socket_exact(socket, encoded_header[:]) {
		return {}, nil, false
	}
	decoded_header, status, header_err := Protocol.decode_header(encoded_header[:])
	if status != .Complete || header_err != .None {
		return {}, nil, false
	}
	body_length := int(decoded_header.metadata_length + u32(decoded_header.payload_length))
	body_data, allocation_err := make([]u8, body_length)
	if allocation_err != nil {
		return {}, nil, false
	}
	if !read_test_socket_exact(socket, body_data) {
		delete(body_data)
		return {}, nil, false
	}
	return decoded_header, body_data, true
}

send_test_frame :: proc(
	socket: net.TCP_Socket,
	message_type: Protocol.ValhallaMessageType,
	request_id: u64,
	metadata: string,
	payload: []u8 = nil,
) -> bool {
	header := Protocol.ValhallaHeader{
		magic = Protocol.MAGIC,
		version = Protocol.VERSION,
		type = message_type,
		request_id = request_id,
		metadata_length = u32(len(metadata)),
		payload_length = u64(len(payload)),
	}
	encoded_header: [Protocol.VALHALLA_HEADER_SIZE]u8
	return Protocol.encode_header(header, encoded_header[:]) &&
	       send_test_socket_all(socket, encoded_header[:]) &&
	       send_test_socket_all(socket, transmute([]u8)metadata) &&
	       send_test_socket_all(socket, payload)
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
	server.request_payload_length = header.payload_length

	if server.large_response {
		response_metadata := `{"transfer_id":"client-test","offset":0,"length":12000}`
		response_header := Protocol.ValhallaHeader{
			magic = Protocol.MAGIC,
			version = Protocol.VERSION,
			type = .DOWNLOAD_DATA,
			request_id = header.request_id,
			metadata_length = u32(len(response_metadata)),
			payload_length = 12000,
		}
		encoded_header: [Protocol.VALHALLA_HEADER_SIZE]u8
		if !Protocol.encode_header(response_header, encoded_header[:]) ||
		   !send_test_socket_all(socket, encoded_header[:]) ||
		   !send_test_socket_all(socket, transmute([]u8)response_metadata) {
			server.failed = true
			return
		}

		payload: [1024]u8
		offset := 0
		for offset < 12000 {
			chunk_length := min(len(payload), 12000 - offset)
			for index in 0..<chunk_length {
				payload[index] = u8((offset + index) % 251)
			}
			if !send_test_socket_all(socket, payload[:chunk_length]) {
				server.failed = true
				return
			}
			offset += chunk_length
		}
		return
	}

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

client_upload_test_server_thread :: proc(thread: ^thread.Thread) {
	server := cast(^Client_Transfer_Test_Server)thread.user_args[0]
	socket, _, accept_err := net.accept_tcp(server.listener)
	if accept_err != .None {
		server.failed = true
		return
	}
	defer net.close(socket)

	request_header, request_body, request_ok := read_test_frame(socket)
	if !request_ok {
		server.failed = true
		return
	}
	valid_metadata := Protocol.validate_metadata(
		request_header.type,
		request_body[:request_header.metadata_length],
		request_header.payload_length,
	)
	valid_request := request_header.type == .UPLOAD_REQUEST && valid_metadata
	delete(request_body)
	if !valid_request {
		server.failed = true
		return
	}
	accepted_sent := send_test_frame(
		socket,
		.UPLOAD_ACCEPTED,
		request_header.request_id,
		`{"transfer_id":"upload-test","chunk_size":4}`,
	)
	if !accepted_sent {
		server.failed = true
		return
	}

	for {
		header, body, frame_ok := read_test_frame(socket)
		if !frame_ok {
			server.failed = true
			return
		}
		metadata := body[:header.metadata_length]
		payload := body[header.metadata_length:]
		#partial switch header.type {
		case .UPLOAD_DATA:
			if !Protocol.validate_metadata(header.type, metadata, header.payload_length) {
				delete(body)
				server.failed = true
				return
			}
			data: Client_Test_Transfer_Data_Metadata
			unmarshal_err := json.unmarshal(metadata, &data, .JSON)
			data_valid := unmarshal_err == nil &&
			              data.transfer_id == "upload-test" &&
			              data.offset == i64(server.received_length) &&
			              data.length == i64(len(payload)) &&
			              len(payload) <= len(server.received) - server.received_length
			delete(data.transfer_id, context.allocator)
			if !data_valid {
				delete(body)
				server.failed = true
				return
			}
			copy(
				server.received[server.received_length:],
				payload,
			)
			server.received_length += len(payload)
			server.chunk_count += 1
		case .UPLOAD_COMPLETE:
			complete: Client_Test_Upload_Complete_Metadata
			unmarshal_err := json.unmarshal(metadata, &complete, .JSON)
			complete_valid := unmarshal_err == nil &&
			                  complete.transfer_id == "upload-test" &&
			                  complete.size == i64(server.received_length)
			delete(complete.transfer_id, context.allocator)
			delete(body)
			result_sent := send_test_frame(
				socket,
				.UPLOAD_RESULT,
				header.request_id,
				`{"transfer_id":"upload-test","success":true,"path":"remote.bin","message":""}`,
			)
			if !complete_valid || !result_sent {
				server.failed = true
			}
			return
		case:
			delete(body)
			server.failed = true
			return
		}
		delete(body)
	}
}

client_download_test_server_thread :: proc(thread: ^thread.Thread) {
	server := cast(^Client_Transfer_Test_Server)thread.user_args[0]
	socket, _, accept_err := net.accept_tcp(server.listener)
	if accept_err != .None {
		server.failed = true
		return
	}
	defer net.close(socket)

	request_header, request_body, request_ok := read_test_frame(socket)
	if !request_ok {
		server.failed = true
		return
	}
	request_metadata := request_body[:request_header.metadata_length]
	request: Client_Test_Download_Request_Metadata
	unmarshal_err := json.unmarshal(request_metadata, &request, .JSON)
	delete(request_body)
	request_valid := unmarshal_err == nil && request.path == "remote.bin"
	delete(request.path, context.allocator)
	accepted_sent := send_test_frame(
		socket,
		.DOWNLOAD_ACCEPTED,
		request_header.request_id,
		`{"transfer_id":"download-test","path":"remote.bin","size":9,"chunk_size":4}`,
	)
	if request_header.type != .DOWNLOAD_REQUEST || !request_valid || !accepted_sent {
		server.failed = true
		return
	}

	payload := []u8{0, 1, 2, 3, 4, 5, 6, 7, 8}
	for offset := 0; offset < len(payload); {
		chunk_length := min(4, len(payload) - offset)
		metadata := fmt.tprintf(
			`{{"transfer_id":"download-test","offset":%d,"length":%d}}`,
			offset,
			chunk_length,
		)
		if !send_test_frame(
			socket,
			.DOWNLOAD_DATA,
			request_header.request_id,
			metadata,
			payload[offset:offset + chunk_length],
		) {
			server.failed = true
			return
		}
		offset += chunk_length
		server.chunk_count += 1
	}
	if !send_test_frame(
		socket,
		.DOWNLOAD_COMPLETE,
		request_header.request_id,
		`{"transfer_id":"download-test","size":9}`,
	) {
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

@(test)
test_client_sends_and_receives_large_frames_incrementally :: proc(t: ^testing.T) {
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

	server := Client_Test_Server{listener = listener, large_response = true}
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

	request_metadata := `{"transfer_id":"client-test","offset":0,"length":10000}`
	request_payload, allocation_err := make([]u8, 10000, context.allocator)
	testing.expect(t, allocation_err == nil)
	if allocation_err != nil {
		return
	}
	defer delete(request_payload, context.allocator)
	for _, index in request_payload {
		request_payload[index] = u8(index % 251)
	}

	request_id, send_err := Network.client_send_request(
		&client,
		.UPLOAD_DATA,
		transmute([]u8)request_metadata,
		request_payload,
	)
	testing.expect(t, !Network.client_error_occurred(send_err))
	if Network.client_error_occurred(send_err) {
		return
	}

	response, receive_err := Network.client_receive_message(&client)
	testing.expect(t, !Network.client_error_occurred(receive_err))
	if Network.client_error_occurred(receive_err) {
		return
	}
	defer Network.destroy_client_message(&client, &response)

	thread.join(server_thread)
	testing.expect(t, !server.failed)
	testing.expect_value(t, server.request_type, Protocol.ValhallaMessageType.UPLOAD_DATA)
	testing.expect_value(t, server.request_payload_length, u64(10000))
	testing.expect_value(t, response.header.type, Protocol.ValhallaMessageType.DOWNLOAD_DATA)
	testing.expect_value(t, response.header.request_id, request_id)
	testing.expect_value(t, len(response.payload), 12000)
	testing.expect_value(t, response.payload[0], u8(0))
	testing.expect_value(t, response.payload[4095], u8(4095 % 251))
	testing.expect_value(t, response.payload[4096], u8(4096 % 251))
	testing.expect_value(t, response.payload[11999], u8(11999 % 251))
}

@(test)
test_client_upload_sends_sequential_chunks_and_waits_for_result :: proc(t: ^testing.T) {
	root := create_test_root(t)
	if len(root) == 0 {
		return
	}
	defer os.remove_all(root)
	defer delete(root, context.allocator)

	local_path, path_err := filepath.join({root, "source.bin"})
	testing.expect(t, path_err == nil)
	if path_err != nil {
		return
	}
	defer delete(local_path, context.allocator)
	payload := []u8{0, 1, 2, 3, 4, 5, 6, 7, 8}
	testing.expect(t, os.write_entire_file_from_bytes(local_path, payload) == nil)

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

	server := Client_Transfer_Test_Server{listener = listener}
	server_thread := thread.create(client_upload_test_server_thread)
	server_thread.user_args[0] = rawptr(&server)
	thread.start(server_thread)
	defer thread.destroy(server_thread)

	client, connect_err := Network.create_client(endpoint)
	testing.expect(t, !Network.client_error_occurred(connect_err))
	if Network.client_error_occurred(connect_err) {
		return
	}
	defer Network.destroy_client(&client)

	upload_err := Network.client_upload_file(&client, "remote.bin", local_path)
	testing.expect(t, !Network.client_error_occurred(upload_err))
	thread.join(server_thread)
	testing.expect(t, !server.failed)
	testing.expect_value(t, server.received_length, len(payload))
	testing.expect_value(t, server.chunk_count, 3)
	for byte, index in payload {
		testing.expect_value(t, server.received[index], byte)
	}
}

@(test)
test_client_download_validates_chunks_and_writes_destination :: proc(t: ^testing.T) {
	root := create_test_root(t)
	if len(root) == 0 {
		return
	}
	defer os.remove_all(root)
	defer delete(root, context.allocator)

	local_path, path_err := filepath.join({root, "download.bin"})
	testing.expect(t, path_err == nil)
	if path_err != nil {
		return
	}
	defer delete(local_path, context.allocator)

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

	server := Client_Transfer_Test_Server{listener = listener}
	server_thread := thread.create(client_download_test_server_thread)
	server_thread.user_args[0] = rawptr(&server)
	thread.start(server_thread)
	defer thread.destroy(server_thread)

	client, connect_err := Network.create_client(endpoint)
	testing.expect(t, !Network.client_error_occurred(connect_err))
	if Network.client_error_occurred(connect_err) {
		return
	}
	defer Network.destroy_client(&client)

	download_err := Network.client_download_file(&client, "remote.bin", local_path)
	testing.expect(t, !Network.client_error_occurred(download_err))
	thread.join(server_thread)
	testing.expect(t, !server.failed)
	testing.expect_value(t, server.chunk_count, 3)

	actual, read_err := os.read_entire_file_from_path(local_path, context.allocator)
	testing.expect(t, read_err == nil)
	if read_err == nil {
		defer delete(actual, context.allocator)
		testing.expect_value(t, len(actual), 9)
		expected_payload := []u8{0, 1, 2, 3, 4, 5, 6, 7, 8}
		for expected, index in expected_payload {
			testing.expect_value(t, actual[index], expected)
		}
	}
}
