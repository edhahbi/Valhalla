package Network

import "core:mem"
import "core:net"

import "../Memory"
import "../Protocol"
import "../Serializer"

ValhallaClientErrorCode :: enum {
	None,
	InvalidEndpoint,
	ConnectionFailed,
	NotConnected,
	InvalidMessage,
	AllocationFailed,
	SendFailed,
	ReceiveFailed,
	ConnectionClosed,
	InvalidHeader,
	InvalidMetadata,
	TruncatedFrame,
}

ValhallaClientError :: struct {
	code: ValhallaClientErrorCode,
	network_error: net.Network_Error,
	header_error: Protocol.ValhallaHeaderError,
}

ValhallaClient :: struct {
	socket: net.TCP_Socket,
	allocator: mem.Allocator,
	next_request_id: u64,
	connected: bool,
}

create_client :: proc(
	endpoint: net.Endpoint,
	allocator: mem.Allocator = context.allocator,
) -> (client: ValhallaClient, err: ValhallaClientError) {
	if endpoint.port < 0 || endpoint.port > 65535 {
		return {}, ValhallaClientError{code = .InvalidEndpoint}
	}

	socket, dial_err := net.dial_tcp_from_endpoint(endpoint)
	if dial_err != nil {
		return {}, ValhallaClientError{
			code = .ConnectionFailed,
			network_error = dial_err,
		}
	}

	client = ValhallaClient{
		socket = socket,
		allocator = allocator,
		connected = true,
	}
	return client, {}
}

client_error_occurred :: proc(err: ValhallaClientError) -> bool {
	return err.code != .None
}

client_send_message :: proc(
	client: ^ValhallaClient,
	message: Protocol.ValhallaMessage,
) -> ValhallaClientError {
	if !client.connected {
		return ValhallaClientError{code = .NotConnected}
	}

	encoded, encode_err := encode_client_message(message, client.allocator)
	if client_error_occurred(encode_err) {
		return encode_err
	}
	encoded_length := len(encoded)
	written, send_err := net.send_tcp(client.socket, encoded)
	delete(encoded, client.allocator)
	if send_err != .None || written != encoded_length {
		close_client(client)
		return ValhallaClientError{
			code = .SendFailed,
			network_error = send_err,
		}
	}
	return {}
}

client_send_request :: proc(
	client: ^ValhallaClient,
	message_type: Protocol.ValhallaMessageType,
	metadata: []u8,
	payload: []u8 = nil,
) -> (request_id: u64, err: ValhallaClientError) {
	if client.next_request_id == max(u64) {
		client.next_request_id = 0
	}
	client.next_request_id += 1
	request_id = client.next_request_id

	message := Protocol.ValhallaMessage{
		header = Protocol.ValhallaHeader{
			magic = Protocol.MAGIC,
			version = Protocol.VERSION,
			type = message_type,
			request_id = request_id,
		},
		metadata = metadata,
		payload = payload,
	}
	err = client_send_message(client, message)
	return
}

client_receive_message :: proc(
	client: ^ValhallaClient,
) -> (message: Protocol.ValhallaMessage, err: ValhallaClientError) {
	if !client.connected {
		return {}, ValhallaClientError{code = .NotConnected}
	}

	encoded_header: [Protocol.VALHALLA_HEADER_SIZE]u8
	read_err := client_read_exact(client, encoded_header[:])
	if client_error_occurred(read_err) {
		close_client(client)
		return {}, read_err
	}

	header, status, header_err := Protocol.decode_header(encoded_header[:])
	if status != .Complete {
		close_client(client)
		return {}, ValhallaClientError{
			code = .InvalidHeader,
			header_error = header_err,
		}
	}

	frame_length := Protocol.VALHALLA_HEADER_SIZE +
	                int(header.metadata_length) +
	                int(header.payload_length)
	encoded_frame, allocation_err := make([]u8, frame_length, client.allocator)
	if allocation_err != nil {
		close_client(client)
		return {}, ValhallaClientError{code = .AllocationFailed}
	}
	copy(encoded_frame, encoded_header[:])

	read_err = client_read_exact(client, encoded_frame[Protocol.VALHALLA_HEADER_SIZE:])
	if client_error_occurred(read_err) {
		delete(encoded_frame, client.allocator)
		close_client(client)
		return {}, read_err
	}

	message, err = decode_client_frame(encoded_frame, client.allocator)
	delete(encoded_frame, client.allocator)
	if client_error_occurred(err) {
		close_client(client)
	}
	return
}

client_request :: proc(
	client: ^ValhallaClient,
	message_type: Protocol.ValhallaMessageType,
	metadata: []u8,
	payload: []u8 = nil,
) -> (request_id: u64, response: Protocol.ValhallaMessage, err: ValhallaClientError) {
	request_id, err = client_send_request(client, message_type, metadata, payload)
	if client_error_occurred(err) {
		return
	}

	response, err = client_receive_message(client)
	if client_error_occurred(err) {
		return
	}
	if response.header.request_id != request_id {
		destroy_client_message(client, &response)
		close_client(client)
		return request_id, {}, ValhallaClientError{code = .InvalidMessage}
	}
	return
}

close_client :: proc(client: ^ValhallaClient) {
	if !client.connected {
		return
	}
	net.close(client.socket)
	client.socket = {}
	client.connected = false
}

destroy_client :: proc(client: ^ValhallaClient) {
	close_client(client)
}

destroy_client_message :: proc(client: ^ValhallaClient, message: ^Protocol.ValhallaMessage) {
	if len(message.metadata) > 0 {
		delete(message.metadata, client.allocator)
	}
	if len(message.payload) > 0 {
		delete(message.payload, client.allocator)
	}
	message^ = {}
}

encode_client_message :: proc(
	message: Protocol.ValhallaMessage,
	allocator: mem.Allocator,
) -> (encoded: []u8, err: ValhallaClientError) {
	if u64(len(message.metadata)) > u64(Protocol.DEFAULT_FRAME_LIMITS.max_metadata_size) ||
	   u64(len(message.payload)) > Protocol.DEFAULT_FRAME_LIMITS.max_payload_size {
		return nil, ValhallaClientError{code = .InvalidMessage}
	}
	frame_length := Protocol.VALHALLA_HEADER_SIZE + len(message.metadata) + len(message.payload)
	buffer_data, allocation_err := make([]u8, frame_length, allocator)
	if allocation_err != nil {
		return nil, ValhallaClientError{code = .AllocationFailed}
	}

	buffer := Memory.Buffer{data = buffer_data}
	mutable_message := message
	if !Serializer.serialize_message(&mutable_message, &buffer) {
		delete(buffer_data, allocator)
		return nil, ValhallaClientError{code = .InvalidMessage}
	}
	return buffer_data[:buffer.write_position], {}
}

decode_client_frame :: proc(
	encoded: []u8,
	allocator: mem.Allocator,
) -> (message: Protocol.ValhallaMessage, err: ValhallaClientError) {
	header, status, header_err := Protocol.decode_header(encoded)
	if status != .Complete {
		return {}, ValhallaClientError{
			code = .InvalidHeader,
			header_error = header_err,
		}
	}

	expected_length := u64(Protocol.VALHALLA_HEADER_SIZE) +
	                   u64(header.metadata_length) +
	                   header.payload_length
	if expected_length != u64(len(encoded)) {
		return {}, ValhallaClientError{code = .TruncatedFrame}
	}

	metadata_start := Protocol.VALHALLA_HEADER_SIZE
	metadata_end := metadata_start + int(header.metadata_length)
	payload_end := metadata_end + int(header.payload_length)
	metadata_source := encoded[metadata_start:metadata_end]
	payload_source := encoded[metadata_end:payload_end]
	if !Protocol.validate_metadata(header.type, metadata_source, header.payload_length) {
		return {}, ValhallaClientError{code = .InvalidMetadata}
	}

	metadata, metadata_err := make([]u8, len(metadata_source), allocator)
	if metadata_err != nil {
		return {}, ValhallaClientError{code = .AllocationFailed}
	}
	copy(metadata, metadata_source)

	payload, payload_err := make([]u8, len(payload_source), allocator)
	if payload_err != nil {
		if len(metadata) > 0 {
			delete(metadata, allocator)
		}
		return {}, ValhallaClientError{code = .AllocationFailed}
	}
	copy(payload, payload_source)

	return Protocol.ValhallaMessage{
		header = header,
		metadata = metadata,
		payload = payload,
	}, {}
}

client_read_exact :: proc(client: ^ValhallaClient, buffer: []u8) -> ValhallaClientError {
	offset := 0
	for offset < len(buffer) {
		read, read_err := net.recv_tcp(client.socket, buffer[offset:])
		if read_err != .None {
			return ValhallaClientError{
				code = .ReceiveFailed,
				network_error = read_err,
			}
		}
		if read == 0 {
			return ValhallaClientError{code = .ConnectionClosed}
		}
		offset += read
	}
	return {}
}
