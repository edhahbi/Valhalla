package Network

import "core:container/xar"
import "core:log"
import "core:nbio"

import "../Dispatcher"
import "../Memory"
import "../Parser"
import "../Handler"
import "../Security"

CallbackCtx :: struct {
	server: ^ValhallaServer,
	connection: ^ValhallaConnection,
}

schedule_accept :: proc(server: ^ValhallaServer) {
	if server.started {
		server.accept_operation = nbio.accept_poly(server.listener, server, on_accept)
	}
}

on_accept :: proc(op: ^nbio.Operation, server: ^ValhallaServer) {
	server.accept_operation = nil
	if op.accept.err != nil {
		log.log(
			.Error,
			"couldn't accept client {",
			op.accept.client_endpoint.address,
			":",
			op.accept.client_endpoint.port,
			"}: ",
			op.accept.err,
		)
		schedule_accept(server)
		return
	}

	schedule_accept(server)
	request_buffer, buffer_err := Memory.buffer_pool_acquire(&server.buffer_pool)
	if buffer_err != nil {
		log.log(.Error, "couldn't allocate a request buffer for client")
		nbio.close(op.accept.client)
		return
	}

	response_buffer, response_buffer_err := Memory.buffer_pool_acquire(&server.buffer_pool)
	if response_buffer_err != nil {
		Memory.buffer_pool_release(&server.buffer_pool, request_buffer.id)
		log.log(.Error, "couldn't allocate a response buffer for client")
		nbio.close(op.accept.client)
		return
	}

	tls_session, tls_err := Security.create_tls_server_session(&server.tls_context)
	if tls_err != .None {
		Memory.buffer_pool_release(&server.buffer_pool, request_buffer.id)
		Memory.buffer_pool_release(&server.buffer_pool, response_buffer.id)
		log.log(.Error, "couldn't create a TLS session: ", tls_err)
		nbio.close(op.accept.client)
		return
	}

	tls_input_buffer := Memory.buffer_create(16 * 1024)
	tls_output_buffer := Memory.buffer_create(16 * 1024)
	connection, index, err := xar.freelist_push_with_index(
		&server.connections,
		ValhallaConnection{
			socket = op.accept.client,
			request_buffer = request_buffer,
			response_buffer = response_buffer,
			tls = tls_session,
			tls_input_buffer = tls_input_buffer,
			tls_output_buffer = tls_output_buffer,
			state = .Active,
			index = -1,
		},
	)
	if err != nil {
		Memory.buffer_pool_release(&server.buffer_pool, request_buffer.id)
		Memory.buffer_pool_release(&server.buffer_pool, response_buffer.id)
		Security.destroy_tls_session(&tls_session)
		delete(tls_input_buffer.data)
		delete(tls_output_buffer.data)
		nbio.close(op.accept.client)
		return
	}

	connection.index = index
	connection.parser = Parser.create_vault_parser(&connection.request_buffer)
	submit_recv(connection, server)
}

process_input :: proc(connection: ^ValhallaConnection, server: ^ValhallaServer) {
	dispatch_ctx := Dispatcher.DispatchingContext{
		parser = &connection.parser,
		response_buffer = &connection.response_buffer,
		root_directory = server.root_directory,
		transfer = &connection.transfer,
	}
	complete, err := Dispatcher.dispatch(&dispatch_ctx)
	if err != nil {
		log.log(.Error, "couldn't process request: ", err)
		close_connection(connection, server)
		return
	}

	if !complete {
		Memory.buffer_compact(&connection.request_buffer)
		submit_recv(connection, server)
		return
	}
	if !dispatch_ctx.should_respond {
		resume_after_request(connection, server)
		return
	}

	submit_send(connection, server)
}

resume_after_request :: proc(connection: ^ValhallaConnection, server: ^ValhallaServer) {
	Memory.buffer_reset(&connection.response_buffer)
	Memory.buffer_compact(&connection.request_buffer)
	Parser.parser_reset_message(&connection.parser)
	if connection.request_buffer.write_position > 0 {
		process_input(connection, server)
	} else {
		submit_recv(connection, server)
	}
}

append_received_bytes :: proc(buffer: ^Memory.Buffer, received: int) -> bool {
	if received <= 0 || received > len(buffer.data) - int(buffer.write_position) {
		return false
	}
	buffer.write_position += u32(received)
	return true
}

advance_sent_bytes :: proc(buffer: ^Memory.Buffer, sent: int) -> (complete: bool, ok: bool) {
	available := buffer.write_position - buffer.read_position
	if sent <= 0 || sent > int(available) {
		return false, false
	}
	Memory.buffer_advance_read(buffer, u32(sent))
	return buffer.read_position == buffer.write_position, true
}

on_recv :: proc(op: ^nbio.Operation, ctx: CallbackCtx) {
	ctx.connection.operation = nil
	assert(ctx.connection.op_counter > 0)
	ctx.connection.op_counter -= 1

	if ctx.connection.state != .Active {
		close_connection(ctx.connection, ctx.server)
		return
	}
	if op.recv.err != nil || op.recv.received == 0 {
		if op.recv.err != nil {
			log.log(.Info, "client receive failed: ", op.recv.err)
		}
		close_connection(ctx.connection, ctx.server)
		return
	}

	if op.recv.received > len(ctx.connection.tls_input_buffer.data) ||
	   !Security.tls_feed_ciphertext(
			&ctx.connection.tls,
			ctx.connection.tls_input_buffer.data[:op.recv.received],
		) {
		log.log(.Error, "couldn't feed received bytes into the TLS session")
		close_connection(ctx.connection, ctx.server)
		return
	}
	if !ctx.connection.tls.handshaked {
		continue_tls_handshake(ctx.connection, ctx.server)
	} else {
		read_tls_plaintext(ctx.connection, ctx.server)
	}
}

on_send :: proc(op: ^nbio.Operation, ctx: CallbackCtx) {
	ctx.connection.operation = nil
	assert(ctx.connection.op_counter > 0)
	ctx.connection.op_counter -= 1

	if ctx.connection.state != .Active {
		close_connection(ctx.connection, ctx.server)
		return
	}
	if op.send.err != nil {
		log.log(.Info, "client send failed: ", op.send.err)
		close_connection(ctx.connection, ctx.server)
		return
	}

	complete, ok := advance_sent_bytes(&ctx.connection.tls_output_buffer, op.send.sent)
	if !ok {
		log.log(.Error, "send operation made no valid forward progress")
		close_connection(ctx.connection, ctx.server)
		return
	}
	if !complete {
		submit_tls_send_buffer(ctx.connection, ctx.server)
		return
	}

	Memory.buffer_reset(&ctx.connection.tls_output_buffer)
	if Security.tls_pending_ciphertext(&ctx.connection.tls) > 0 {
		submit_tls_output(ctx.connection, ctx.server)
		return
	}

	switch ctx.connection.tls_send_action {
	case .Handshake:
		continue_tls_handshake(ctx.connection, ctx.server)
	case .Read_Continue:
		read_tls_plaintext(ctx.connection, ctx.server)
	case .Protocol_Write_Continue:
		continue_tls_response(ctx.connection, ctx.server)
	case .Protocol_Response:
		finish_protocol_response(ctx.connection, ctx.server)
	case .None:
		log.log(.Error, "TLS output completed without a pending operation")
		close_connection(ctx.connection, ctx.server)
	}
}

continue_tls_handshake :: proc(connection: ^ValhallaConnection, server: ^ValhallaServer) {
	step := Security.tls_handshake(&connection.tls)
	if Security.tls_pending_ciphertext(&connection.tls) > 0 {
		connection.tls_send_action = .Handshake
		submit_tls_output(connection, server)
		return
	}
	#partial switch step {
	case .Complete:
		read_tls_plaintext(connection, server)
	case .Need_Input:
		submit_recv(connection, server)
	case:
		log.log(.Error, "TLS handshake failed: ", step)
		close_connection(connection, server)
	}
}

read_tls_plaintext :: proc(connection: ^ValhallaConnection, server: ^ValhallaServer) {
	buffer := &connection.request_buffer
	for buffer.write_position < u32(len(buffer.data)) {
		destination := buffer.data[buffer.write_position:]
		read, step := Security.tls_read_plaintext(&connection.tls, destination)
		if read > 0 {
			buffer.write_position += u32(read)
			continue
		}
		#partial switch step {
		case .Need_Input:
			process_input(connection, server)
			return
		case .Need_Output:
			if Security.tls_pending_ciphertext(&connection.tls) > 0 {
				connection.tls_send_action = .Read_Continue
				submit_tls_output(connection, server)
				return
			}
		case .Closed:
			close_connection(connection, server)
			return
		case:
		}
		log.log(.Error, "TLS failed while reading application data: ", step)
		close_connection(connection, server)
		return
	}
	process_input(connection, server)
}

finish_protocol_response :: proc(connection: ^ValhallaConnection, server: ^ValhallaServer) {
	connection.tls_send_action = .None
	Memory.buffer_reset(&connection.response_buffer)
	if connection.transfer.kind == .Download {
		if connection.transfer.last_message_type == .DOWNLOAD_COMPLETE {
			Handler.cleanup(&connection.transfer, false)
			resume_after_request(connection, server)
			return
		}
		if !Handler.prepare_next_download_response(
			&connection.transfer,
			&connection.response_buffer,
		) {
			log.log(.Error, "couldn't prepare the next download response")
			close_connection(connection, server)
			return
		}
		submit_send(connection, server)
		return
	}
	resume_after_request(connection, server)
}
