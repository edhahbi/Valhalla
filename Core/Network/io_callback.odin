package Network

import "core:container/xar"
import "core:log"
import "core:nbio"

import "../Memory"
import "../Network"

CallbackCtx :: struct {
	server:     ^ValhallaServer,
	connection: ^Connection,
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

	conn_buffer, buffer_err := Memory.buffer_pool_acquire(&server.buffer_pool)

	if buffer_err != nil {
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

	connection, err := xar.push(
		&server.connections,
		Network.Connection {
			socket = op.accept.client,
			state = .Active,
			buffer = conn_buffer,
			op_counter = 0,
		}
	)

	if err != nil {
		return
	}

	submit_recv(connection, server)
}

on_recv :: proc(op: ^nbio.Operation, ctx: CallbackCtx) {

	if op.recv.err != nil || op.recv.received == 0 {
        log.log(
            .Info,
            "client {",
            op.accept.client_endpoint.address,
			":",
			op.accept.client_endpoint.port,
			"}",
            " has disconnected"
        )
		close_connection(ctx.connection)
		return
	}

	ctx.connection.op_counter -= 1

	// TODO : handeling the written bytes

	submit_send(ctx.connection, ctx.server)
}

on_send :: proc(op: ^nbio.Operation, ctx: CallbackCtx) {

	if op.send.err != nil {
		close_connection(ctx.connection)
		return
	}

	ctx.connection.op_counter -= 1

	// TODO : sending the written bytes

	submit_recv(ctx.connection, ctx.server)
}
