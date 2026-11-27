package Network

import "core:container/xar"
import "core:log"
import "core:nbio"

import "../Dispatcher"
import "../Memory"
import "../Network"
import "../Parser"

CallbackCtx :: struct {
	server:     ^ValhallaServer,
	connection: ^ValhallaConnection,
}

on_accept :: proc(op: ^nbio.Operation, server: ^ValhallaServer) {

	if op.accept.err != nil {
		log.log(
			.Error,
			"couldn't accpet client {",
			op.accept.client_endpoint.address,
			":",
			op.accept.client_endpoint.port,
			"}",
		)
		return
	}

	// keep accepting new requests
	nbio.accept_poly(server.listner, server, on_accept)

	// create a connection and assign a connection to it
	request_buffer, buffer_err := Memory.buffer_pool_acquire(&server.buffer_pool)

	if buffer_err != nil {
		nbio.close(op.accept.client)
		log.log(
			.Error,
			"couldn't allocate memory for client {",
			op.accept.client_endpoint.address,
			":",
			op.accept.client_endpoint.port,
			"}",
		)
		return
	}

	response_buffer, response_buffer_err := Memory.buffer_pool_acquire(&server.buffer_pool)
	if response_buffer_err != nil {
		Memory.buffer_pool_release(&server.buffer_pool, request_buffer.id)
		nbio.close(op.accept.client)
		log.log(
			.Error,
			"couldn't allocate a response buffer for client {",
			op.accept.client_endpoint.address,
			":",
			op.accept.client_endpoint.port,
			"}",
		)
		return
	}

	connection, err := xar.push(
		&server.connections,
		Network.ValhallaConnection {
			socket = op.accept.client,
			state = .Active,
			request_buffer = request_buffer,
			response_buffer = response_buffer,
			op_counter = 0,
		}
	)

	if err != nil {
		Memory.buffer_pool_release(&server.buffer_pool, request_buffer.id)
		Memory.buffer_pool_release(&server.buffer_pool, response_buffer.id)
		nbio.close(op.accept.client)
		return
	}

	connection.parser = Parser.create_vault_parser(&connection.request_buffer)
	submit_recv(connection, server)
}

process_input :: proc(connection: ^ValhallaConnection, server: ^ValhallaServer) {
	dispatch_ctx := Dispatcher.DispatchingContext{
		parser = &connection.parser,
		response_buffer = &connection.response_buffer,
	}
	complete, err := Dispatcher.dispatch(&dispatch_ctx)
	if err != nil {
		log.log(.Error, "couldn't process request: ", err)
		close_connection(connection)
		return
	}

	if !complete {
		Memory.buffer_compact(&connection.request_buffer)
		submit_recv(connection, server)
		return
	}

	submit_send(connection, server)
}

on_recv :: proc(op: ^nbio.Operation, ctx: CallbackCtx) {

	if op.recv.err != nil || op.recv.received == 0 {
		log.log(.Info, "client has disconnected")
		close_connection(ctx.connection)
		return
	}

	ctx.connection.op_counter -= 1
	ctx.connection.request_buffer.write_position += u32(op.recv.received)
	process_input(ctx.connection, ctx.server)
}

on_send :: proc(op: ^nbio.Operation, ctx: CallbackCtx) {

	if op.send.err != nil {
		close_connection(ctx.connection)
		return
	}

	ctx.connection.op_counter -= 1
	if op.send.sent == 0 {
		close_connection(ctx.connection)
		return
	}
	response_buffer := &ctx.connection.response_buffer
	Memory.buffer_advance_read(response_buffer, u32(op.send.sent))
	if response_buffer.read_position < response_buffer.write_position {
		submit_send(ctx.connection, ctx.server)
		return
	}

	Memory.buffer_reset(response_buffer)
	Memory.buffer_compact(&ctx.connection.request_buffer)
	Parser.parser_reset_message(&ctx.connection.parser)

	if ctx.connection.request_buffer.write_position > 0 {
		process_input(ctx.connection, ctx.server)
	} else {
		submit_recv(ctx.connection, ctx.server)
	}
}
