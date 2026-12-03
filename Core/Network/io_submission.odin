package Network

import "core:log"
import "core:nbio"
import "../Memory"
import "../Security"

submit_recv :: proc(connection: ^ValhallaConnection, server: ^ValhallaServer) {
	if connection.state != .Active {
		return
	}

	if Security.tls_pending_plaintext(&connection.tls) > 0 {
		read_tls_plaintext(connection, server)
		return
	}

	assert(connection.operation == nil)
	connection.operation = nbio.recv_poly(
		connection.socket,
		{connection.tls_input_buffer.data},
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

	if !connection.tls.handshaked {
		log.log(.Error, "refusing to send application data before the TLS handshake")
		close_connection(connection, server)
		return
	}
	continue_tls_response(connection, server)
}

continue_tls_response :: proc(connection: ^ValhallaConnection, server: ^ValhallaServer) {
	buffer := &connection.response_buffer
	for buffer.read_position < buffer.write_position {
		remaining := buffer.data[buffer.read_position:buffer.write_position]
		written, step := Security.tls_write_plaintext(&connection.tls, remaining)
		if written > 0 {
			buffer.read_position += u32(written)
			continue
		}
		if step == .Need_Output {
			connection.tls_send_action = .Protocol_Write_Continue
			submit_tls_output(connection, server)
			return
		}
		log.log(.Error, "TLS failed while encrypting a response: ", step)
		close_connection(connection, server)
		return
	}

	connection.tls_send_action = .Protocol_Response
	if Security.tls_pending_ciphertext(&connection.tls) == 0 {
		log.log(.Error, "TLS produced no ciphertext for a response")
		close_connection(connection, server)
		return
	}
	submit_tls_output(connection, server)
}

submit_tls_output :: proc(connection: ^ValhallaConnection, server: ^ValhallaServer) {
	if connection.state != .Active {
		return
	}

	buffer := &connection.tls_output_buffer
	Memory.buffer_reset(buffer)
	read := Security.tls_drain_ciphertext(&connection.tls, buffer.data)
	if read <= 0 {
		log.log(.Error, "TLS ciphertext was pending but could not be read")
		close_connection(connection, server)
		return
	}
	buffer.write_position = u32(read)

	submit_tls_send_buffer(connection, server)
}

submit_tls_send_buffer :: proc(connection: ^ValhallaConnection, server: ^ValhallaServer) {
	buffer := &connection.tls_output_buffer
	if buffer.read_position >= buffer.write_position {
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
