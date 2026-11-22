package Parser 

import "core:encoding/endian"
import "core:encoding/uuid"
import "../Memory"
import "../Protocol"

ValhallaParserPhase:: enum {
    Magic,
    Version,
    Type,
    RequestId,
    PayloadLength,
    Payload,
}

ValhallaIncompleteState :: struct{
    phase : ValhallaParserPhase
}

ValhallaCompleteState :: struct {
    phase : ValhallaParserPhase
}

ValhallaParserError :: enum {
    InvalidMagicBytes,
    InvalidVersion,
    InvalidType,
    InvalidPayloadLength,
    InvalidPayload
}

ValhallaParserState :: union{
    ValhallaIncompleteState,
    ValhallaCompleteState,
    ValhallaParserError
}
ValhallaParser :: struct {
    buffer : ^Memory.Buffer, // owned by the connection not the parser 
    state : ValhallaParserState,
    type : Protocol.ValhallaMessageType,
    req_id : uuid.Identifier,
    payload_length : u32,
    payload : Memory.Buffer
}

create_vault_parser :: proc(buffer : ^Memory.Buffer) -> ValhallaParser{

    return ValhallaParser{
        buffer,
        (ValhallaIncompleteState){.Magic},
        {},
        {},
        0,
        {}
    }
}

reset_vault_parser :: proc(parser : ^ValhallaParser){
    Memory.buffer_reset(parser.buffer) 
    if parser.payload.data != nil {
        delete(parser.payload.data)
    }
    parser.payload = {}
    parser.type = {}
    parser.req_id = {}
    parser.payload_length = 0
    parser.state = (ValhallaIncompleteState){.Magic}
}

parser_destroy :: proc(parser : ^ValhallaParser){
    if parser.payload.data != nil {
        delete(parser.payload.data)
        parser.payload = {}
    }
}

parse_magic :: proc(parser: ^ValhallaParser){
    available := Memory.buffer_available(parser.buffer)

    if len(available) < 4{
        parser.state = ValhallaIncompleteState{.Magic}
        return
    }

    magic,ok := endian.get_u32(available[:4],.Big)

    if !ok || magic != Protocol.MAGIC{
        parser.state = .InvalidMagicBytes
        return
    }

    parser.state = ValhallaCompleteState{.Magic}
}

parse_version :: proc(parser:^ValhallaParser){
    
    available := Memory.buffer_available(parser.buffer)

    if len(available) < 1{
        parser.state = ValhallaIncompleteState{.Version}
        return
    }

    version := available[0]
    if version != 1{
        parser.state = .InvalidVersion
        return
    }

    parser.state = ValhallaCompleteState{.Version}
}


parse_type :: proc(parser:^ValhallaParser) {
    available := Memory.buffer_available(parser.buffer)
    
    if len(available) < 2{
        parser.state = ValhallaIncompleteState{.Type}
        return
    }

    
    type,ok := endian.get_u16(available[:2],.Big)
    
    if !ok || type > u16(max(Protocol.ValhallaMessageType)) || type < u16(min(Protocol.ValhallaMessageType)){
        parser.state = .InvalidType
        return
    }

    parser.type = Protocol.ValhallaMessageType(type)

    parser.state = ValhallaCompleteState{.Type}
}

parse_request_id :: proc(parser:^ValhallaParser) {
    available := Memory.buffer_available(parser.buffer)

    if len(available) < 16{
        parser.state = ValhallaIncompleteState{.RequestId}
        return
    }

    copy(parser.req_id[:],available[:16])
    
    parser.state = ValhallaCompleteState{.RequestId}
}

parse_payload_length :: proc(parser:^ValhallaParser){

    available := Memory.buffer_available(parser.buffer)
    
    if len(available) < 4 {
        parser.state = ValhallaIncompleteState{.PayloadLength}
        return
    }
    
    payload_length, ok := endian.get_u32(available[:4],.Big)

    if !ok{
        parser.state = .InvalidPayloadLength
        return
    }

    parser.payload_length = payload_length

    if parser.payload.data != nil {
        delete(parser.payload.data)
    }
    parser.payload = Memory.buffer_create(payload_length)

    parser.state = ValhallaCompleteState{.PayloadLength}
}



parse_payload :: proc(parser:^ValhallaParser) -> u32{

    available := Memory.buffer_available(parser.buffer)
    
    if parser.payload_length == 0 {
        parser.state = ValhallaCompleteState{.Payload}
        return 0
    }

    if parser.payload.write_position == parser.payload_length {
        parser.state = ValhallaCompleteState{.Payload}
        return 0
    }

    limit := min(u32(len(available)), parser.payload_length - parser.payload.write_position)
    if limit == 0 {
        parser.state = ValhallaIncompleteState{.Payload}
        return 0
    }

    Memory.buffer_write(&parser.payload,available[:limit])
    Memory.buffer_advance_read(parser.buffer, limit)

    if parser.payload.write_position == parser.payload_length {
        parser.state = ValhallaCompleteState{.Payload}
    } else {
        parser.state = ValhallaIncompleteState{.Payload}
    }
    return limit
}


parser_state_machine :: proc(parser:^ValhallaParser){
    for {
        switch state in parser.state {
        case ValhallaIncompleteState:
            switch state.phase {
            case .Magic:
                parse_magic(parser)

            case .Version:
                parse_version(parser)

            case .Type:
                parse_type(parser)

            case .RequestId:
                parse_request_id(parser)

            case .PayloadLength:
                parse_payload_length(parser)

            case .Payload:
                parse_payload(parser)
            }

            switch result in parser.state {
            case ValhallaCompleteState:
                continue

            case ValhallaIncompleteState:
                return

            case ValhallaParserError:
                return
            }

        case ValhallaCompleteState:
            switch state.phase {
            case .Magic:
                Memory.buffer_advance_read(parser.buffer, 4)
                parser.state = ValhallaIncompleteState{.Version}

            case .Version:
                Memory.buffer_advance_read(parser.buffer, 1)
                parser.state = ValhallaIncompleteState{.Type}

            case .Type:
                Memory.buffer_advance_read(parser.buffer, 2)
                parser.state = ValhallaIncompleteState{.RequestId}

            case .RequestId:
                Memory.buffer_advance_read(parser.buffer, 16)
                parser.state = ValhallaIncompleteState{.PayloadLength}

            case .PayloadLength:
                Memory.buffer_advance_read(parser.buffer, 4)
                parser.state = ValhallaIncompleteState{.Payload}

            case .Payload:
                return
            }

        case ValhallaParserError:
            return
        }
    }
}

parser_build_message :: proc(parser: ^ValhallaParser){
    
}