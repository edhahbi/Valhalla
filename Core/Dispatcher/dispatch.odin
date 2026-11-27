package Dispatcher 

import "../Memory"
import "../Parser"
import "../Protocol"
import "../Serializer"
import "../Handler"

DispatchingContext :: struct {
    parser: ^Parser.ValhallaParser,
    response_buffer: ^Memory.Buffer,
    message: Protocol.ValhallaMessageContext,
}

parser_error_to_protocol :: proc(err: Parser.ValhallaParserError) -> Protocol.ValhallaErrorType {
    switch err {
    case .InvalidPayload, .InvalidPayloadLength:
        return .INVALID_PAYLOAD
    case .InvalidMagicBytes, .InvalidVersion, .InvalidType:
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
    header := &ctx.message.req.header
    header.magic = Protocol.MAGIC
    header.version = Protocol.VERSION
    header.type = parser.type
    header.payload_length = parser.payload_length
}

dispatch_request :: proc(ctx: ^DispatchingContext) -> Maybe(Protocol.ValhallaErrorType) {
    switch ctx.message.req.header.type {
    case .PING:
        Handler.ping_handler(&ctx.message)
    case .ERROR, .PONG:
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
    ok := Serializer.serialize_payload(&ctx.message.req, &ctx.parser.payload)
    if !ok{
        return true, Protocol.ValhallaErrorType.INVALID_PAYLOAD
    }

    err = dispatch_request(ctx)
    if err != nil {
        return true, err
    }

    if !Serializer.serialize_message(&ctx.message.resp, ctx.response_buffer) {
        return true, Protocol.ValhallaErrorType.INVALID_PAYLOAD
    }
    return true, nil
}