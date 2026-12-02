package Network

import "core:log"
import "core:nbio"

submit_recv :: proc(connection: ^ValhallaConnection, server: ^ValhallaServer) {
	if connection.state != .Active {
		return
	}

	buffer := &connection.request_buffer
	if buffer.write_position >= u32(len(buffer.data)) {
		log.log(.Error, "request buffer is full before the frame could be parsed")
		close_connection(connection, server)
		return
	}

	assert(connection.operation == nil)
	connection.operation = nbio.recv_poly(
		connection.socket,
		{buffer.data[buffer.write_position:]},
		CallbackCtx{server, connection},
		on_recv,
	)
	connection.op_counter += 1
}

submit_send :: proc(connection: ^ValhallaConnection, server: ^ValhallaServer) {
	if connection.state != .Active {
		return
	}

	buffer := &connection.response_buffer
	if buffer.read_position >= buffer.write_position {
		log.log(.Error, "refusing to submit an empty response")
		close_connection(connection, server)
		return
	}

	assert(connection.operation == nil)
	connection.operation = nbio.send_poly(
		connection.socket,
		{buffer.data[buffer.read_position:buffer.write_position]},
		CallbackCtx{server, connection},
		on_send,
		all = false,
	)
	connection.op_counter += 1
}
