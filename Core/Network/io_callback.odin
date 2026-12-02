package Network

import "core:container/xar"
import "core:log"
import "core:nbio"

import "../Dispatcher"
import "../Memory"
import "../Parser"
import "../Transfer"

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

	connection, index, err := xar.freelist_push_with_index(
		&server.connections,
		ValhallaConnection{
			socket = op.accept.client,
			request_buffer = request_buffer,
			response_buffer = response_buffer,
			state = .Active,
			index = -1,
		},
	)
	if err != nil {
		Memory.buffer_pool_release(&server.buffer_pool, request_buffer.id)
		Memory.buffer_pool_release(&server.buffer_pool, response_buffer.id)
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

	if !append_received_bytes(&ctx.connection.request_buffer, op.recv.received) {
		log.log(.Error, "receive operation exceeded the available request buffer")
		close_connection(ctx.connection, ctx.server)
		return
	}
	process_input(ctx.connection, ctx.server)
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

	complete, ok := advance_sent_bytes(&ctx.connection.response_buffer, op.send.sent)
	if !ok {
		log.log(.Error, "send operation made no valid forward progress")
		close_connection(ctx.connection, ctx.server)
		return
	}
	if !complete {
		submit_send(ctx.connection, ctx.server)
		return
	}

	Memory.buffer_reset(&ctx.connection.response_buffer)
	if ctx.connection.transfer.kind == .Download {
		if ctx.connection.transfer.last_message_type == .DOWNLOAD_COMPLETE {
			Transfer.cleanup(&ctx.connection.transfer, false)
			resume_after_request(ctx.connection, ctx.server)
			return
		}
		if !Transfer.prepare_next_download_response(
			&ctx.connection.transfer,
			&ctx.connection.response_buffer,
		) {
			log.log(.Error, "couldn't prepare the next download response")
			close_connection(ctx.connection, ctx.server)
			return
		}
		submit_send(ctx.connection, ctx.server)
		return
	}
	resume_after_request(ctx.connection, ctx.server)
}
