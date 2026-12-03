package Network

import "core:mem"
import "core:net"

import "../Memory"
import "../Parser"
import "../Protocol"
import "../Serializer"
import "../Security"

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
	FileFailed,
	TLSFailure,
}

ValhallaClientError :: struct {
	code: ValhallaClientErrorCode,
	network_error: net.Network_Error,
	header_error: Protocol.ValhallaHeaderError,
	tls_error: Security.TLS_Error,
}

ValhallaClient :: struct {
	socket: net.TCP_Socket,
	tls: Security.TLS_Client_Session,
	allocator: mem.Allocator,
	receive_buffer: Memory.Buffer,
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

	receive_buffer_data, allocation_err := make(
		[]u8,
		int(Memory.BUFFER_SIZE),
		allocator,
	)
	if allocation_err != nil {
		return {}, ValhallaClientError{code = .AllocationFailed}
	}

	socket, dial_err := net.dial_tcp_from_endpoint(endpoint)
	if dial_err != nil {
		delete(receive_buffer_data, allocator)
		return {}, ValhallaClientError{
			code = .ConnectionFailed,
			network_error = dial_err,
		}
	}

	client = ValhallaClient{
		socket = socket,
		allocator = allocator,
		receive_buffer = Memory.Buffer{data = receive_buffer_data},
		connected = true,
	}
	return client, {}
}

create_tls_client :: proc(
	endpoint: net.Endpoint,
	server_name: string,
	trusted_ca_path: string = "",
	allocator: mem.Allocator = context.allocator,
) -> (client: ValhallaClient, err: ValhallaClientError) {
	if endpoint.port < 0 || endpoint.port > 65535 || len(server_name) == 0 {
		return {}, ValhallaClientError{code = .InvalidEndpoint}
	}

	receive_buffer_data, allocation_err := make(
		[]u8,
		int(Memory.BUFFER_SIZE),
		allocator,
	)
	if allocation_err != nil {
		return {}, ValhallaClientError{code = .AllocationFailed}
	}

	socket, dial_err := net.dial_tcp_from_endpoint(endpoint)
	if dial_err != nil {
		delete(receive_buffer_data, allocator)
		return {}, ValhallaClientError{
			code = .ConnectionFailed,
			network_error = dial_err,
		}
	}

	tls_session, tls_err := Security.create_tls_client_session(
		socket,
		server_name,
		trusted_ca_path,
	)
	if tls_err != .None {
		net.close(socket)
		delete(receive_buffer_data, allocator)
		return {}, ValhallaClientError{
			code = .TLSFailure,
			tls_error = tls_err,
		}
	}

	client = ValhallaClient{
		allocator = allocator,
		receive_buffer = Memory.Buffer{data = receive_buffer_data},
		socket = socket,
		tls = tls_session,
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

	if u64(len(message.metadata)) > u64(Protocol.DEFAULT_FRAME_LIMITS.max_metadata_size) ||
	   u64(len(message.payload)) > Protocol.DEFAULT_FRAME_LIMITS.max_payload_size {
		return ValhallaClientError{code = .InvalidMessage}
	}

	frame_header := message.header
	frame_header.metadata_length = u32(len(message.metadata))
	frame_header.payload_length = u64(len(message.payload))
	if Protocol.validate_header(frame_header, Protocol.DEFAULT_FRAME_LIMITS) != .None {
		return ValhallaClientError{code = .InvalidHeader}
	}
	if !Protocol.validate_metadata(
		frame_header.type,
		message.metadata,
		frame_header.payload_length,
	) {
		return ValhallaClientError{code = .InvalidMetadata}
	}

	encoded_header: [Protocol.VALHALLA_HEADER_SIZE]u8
	if !Protocol.encode_header(frame_header, encoded_header[:]) {
		return ValhallaClientError{code = .InvalidHeader}
	}
	if send_err := client_write_all(client, encoded_header[:]); client_error_occurred(send_err) {
		close_client(client)
		return send_err
	}
	if send_err := client_write_all(client, message.metadata); client_error_occurred(send_err) {
		close_client(client)
		return send_err
	}
	if send_err := client_write_all(client, message.payload); client_error_occurred(send_err) {
		close_client(client)
		return send_err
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

	parser := Parser.create_vault_parser(&client.receive_buffer)
	defer Parser.parser_destroy(&parser)

	for {
		Parser.parser_state_machine(&parser)
		switch state in parser.state {
		case Parser.ValhallaCompleteState:
			if state.phase != .Payload {
				close_client(client)
				return {}, ValhallaClientError{code = .InvalidMessage}
			}
			message, err = copy_client_parser_message(client, &parser)
			if client_error_occurred(err) {
				close_client(client)
				return {}, err
			}
			Memory.buffer_compact(&client.receive_buffer)
			return
		case Parser.ValhallaParserError:
			close_client(client)
			return {}, ValhallaClientError{code = client_parser_error_code(state)}
		case Parser.ValhallaIncompleteState:
		}

		buffer := &client.receive_buffer
		if buffer.write_position == u32(len(buffer.data)) {
			Memory.buffer_compact(buffer)
			if buffer.write_position == u32(len(buffer.data)) {
				close_client(client)
				return {}, ValhallaClientError{code = .InvalidMessage}
			}
		}
		available := buffer.data[int(buffer.write_position):]
		read: int
		if client.tls.handle != nil {
			tls_read, tls_err := Security.tls_client_read(&client.tls, available)
			if tls_err != .None {
				close_client(client)
				return {}, ValhallaClientError{code = .TLSFailure, tls_error = tls_err}
			}
			read = tls_read
		} else {
			net_read, read_err := net.recv_tcp(client.socket, available)
			if read_err != .None {
				close_client(client)
				return {}, ValhallaClientError{
					code = .ReceiveFailed,
					network_error = read_err,
				}
			}
			read = net_read
		}
		if read == 0 {
			close_client(client)
			return {}, ValhallaClientError{code = .ConnectionClosed}
		}
		buffer.write_position += u32(read)
	}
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
	Security.destroy_tls_client_session(&client.tls)
	net.close(client.socket)
	client.socket = {}
	client.connected = false
}

destroy_client :: proc(client: ^ValhallaClient) {
	close_client(client)
	if client.receive_buffer.data != nil {
		delete(client.receive_buffer.data, client.allocator)
		client.receive_buffer = {}
	}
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

client_write_all :: proc(client: ^ValhallaClient, buffer: []u8) -> ValhallaClientError {
	offset := 0
	for offset < len(buffer) {
		written: int
		if client.tls.handle != nil {
			tls_written, tls_err := Security.tls_client_write(&client.tls, buffer[offset:])
			if tls_err != .None {
				return ValhallaClientError{code = .TLSFailure, tls_error = tls_err}
			}
			written = tls_written
		} else {
			net_written, write_err := net.send_tcp(client.socket, buffer[offset:])
			if write_err != .None {
				return ValhallaClientError{
					code = .SendFailed,
					network_error = write_err,
				}
			}
			written = net_written
		}
		if written <= 0 || written > len(buffer) - offset {
			return ValhallaClientError{code = .SendFailed}
		}
		offset += written
	}
	return {}
}

copy_client_parser_message :: proc(
	client: ^ValhallaClient,
	parser: ^Parser.ValhallaParser,
) -> (message: Protocol.ValhallaMessage, err: ValhallaClientError) {
	metadata_source := Memory.buffer_available(&parser.metadata)
	payload_source := Memory.buffer_available(&parser.payload)
	metadata, metadata_err := make([]u8, len(metadata_source), client.allocator)
	if metadata_err != nil {
		return {}, ValhallaClientError{code = .AllocationFailed}
	}
	copy(metadata, metadata_source)

	payload, payload_err := make([]u8, len(payload_source), client.allocator)
	if payload_err != nil {
		if len(metadata) > 0 {
			delete(metadata, client.allocator)
		}
		return {}, ValhallaClientError{code = .AllocationFailed}
	}
	copy(payload, payload_source)

	return Protocol.ValhallaMessage{
		header = parser.header,
		metadata = metadata,
		payload = payload,
	}, {}
}

client_parser_error_code :: proc(err: Parser.ValhallaParserError) -> ValhallaClientErrorCode {
	switch err {
	case .InvalidMetadata:
		return .InvalidMetadata
	case .InvalidMagicBytes, .InvalidVersion, .InvalidFlags, .InvalidType,
	     .InvalidMetadataLength, .InvalidPayloadLength, .InvalidFrameLength:
		return .InvalidHeader
	case .InvalidPayload:
		return .InvalidMessage
	}
	return .InvalidMessage
}
