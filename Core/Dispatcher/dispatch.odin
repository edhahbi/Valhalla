package Dispatcher 

import "../Memory"
import "../Parser"
import "../Protocol"
import "../Serializer"
import "../Handler"
import "../Transfer"

DispatchingContext :: struct {
    parser: ^Parser.ValhallaParser,
    response_buffer: ^Memory.Buffer,
    root_directory: string,
    transfer: ^Transfer.State,
    should_respond: bool,
    message: Protocol.ValhallaMessageContext,
}

parser_error_to_protocol :: proc(err: Parser.ValhallaParserError) -> Protocol.ValhallaErrorType {
    switch err {
    case .InvalidPayload, .InvalidPayloadLength, .InvalidMetadataLength,
         .InvalidFrameLength, .InvalidMetadata:
        return .INVALID_PAYLOAD
    case .InvalidMagicBytes, .InvalidVersion, .InvalidFlags, .InvalidType:
        return .INVALID_REQUEST
    }
    return .INVALID_REQUEST
}

parse_request :: proc(ctx: ^DispatchingContext) -> (complete: bool, err: Maybe(Protocol.ValhallaErrorType)) {
    Parser.parser_state_machine(ctx.parser)

    switch state in ctx.parser.state {
    case Parser.ValhallaIncompleteState:
        return false, nil
    case Parser.ValhallaCompleteState:
        return true, nil
    case Parser.ValhallaParserError:
        return false, parser_error_to_protocol(state)
    }
    return false, Protocol.ValhallaErrorType.INVALID_REQUEST
}

build_request_from_parser :: proc(ctx: ^DispatchingContext) {
    parser := ctx.parser
    ctx.message.req.header = parser.header
    ctx.message.req.metadata = Memory.buffer_available(&parser.metadata)
    ctx.message.req.payload = Memory.buffer_available(&parser.payload)
}

dispatch_request :: proc(ctx: ^DispatchingContext) -> Maybe(Protocol.ValhallaErrorType) {
    #partial switch ctx.message.req.header.type {
    case .PING:
        Handler.ping_handler(&ctx.message)
    case .LIST_REQUEST:
        return Handler.handle_list_request(&ctx.message, ctx.root_directory)
    case .STAT_REQUEST:
        return Handler.handle_stat_request(&ctx.message, ctx.root_directory)
    case .CREATE_DIR_REQUEST:
        return Handler.handle_create_directory_request(&ctx.message, ctx.root_directory)
    case .DELETE_REQUEST:
        return Handler.handle_delete_request(&ctx.message, ctx.root_directory)
    case .RENAME_REQUEST:
        return Handler.handle_rename_request(&ctx.message, ctx.root_directory)
    case .DOWNLOAD_REQUEST:
        return Transfer.handle_download_request(&ctx.message, ctx.root_directory, ctx.transfer)
    case .UPLOAD_REQUEST:
        return Transfer.handle_upload_request(&ctx.message, ctx.root_directory, ctx.transfer)
    case .UPLOAD_DATA:
        err := Transfer.handle_upload_data(&ctx.message, ctx.transfer)
        if err == nil {
            ctx.should_respond = false
        }
        return err
    case .UPLOAD_COMPLETE:
        return Transfer.handle_upload_complete(&ctx.message, ctx.root_directory, ctx.transfer)
    case .ERROR, .PONG:
        return Protocol.ValhallaErrorType.INVALID_REQUEST
    case:
        return Protocol.ValhallaErrorType.INVALID_REQUEST
    }

    return nil
}

dispatch :: proc(ctx: ^DispatchingContext) -> (complete: bool, err: Maybe(Protocol.ValhallaErrorType)) {
    parsed_complete, parse_err := parse_request(ctx)
    if parse_err != nil {
        return parsed_complete, parse_err
    }
    if !parsed_complete {
        return false, nil
    }

    build_request_from_parser(ctx)
    ctx.should_respond = true
    err = dispatch_request(ctx)
    if err != nil {
        if !Handler.set_error_response(&ctx.message, err) {
            return true, Protocol.ValhallaErrorType.INVALID_PAYLOAD
        }
    }
    if !ctx.should_respond {
        return true, nil
    }

    if !Serializer.serialize_message(&ctx.message.resp, ctx.response_buffer) {
        release_response_metadata(&ctx.message)
        if !Handler.set_error_response(&ctx.message, .RESSOURCE_LIMIT_EXCEEDED) ||
           !Serializer.serialize_message(&ctx.message.resp, ctx.response_buffer) {
            release_response_metadata(&ctx.message)
            return true, Protocol.ValhallaErrorType.INVALID_PAYLOAD
        }
    }
    release_response_metadata(&ctx.message)
    return true, nil
}

release_response_metadata :: proc(ctx: ^Protocol.ValhallaMessageContext) {
	if !ctx.response_metadata_owned {
		return
	}
	delete(ctx.resp.metadata, context.allocator)
	ctx.resp.metadata = nil
	ctx.response_metadata_owned = false
}