package Parser

import "../Memory"
import "../Protocol"

ValhallaParserPhase :: enum {
	Header,
	Metadata,
	Payload,
}

ValhallaIncompleteState :: struct {
	phase: ValhallaParserPhase,
}

ValhallaCompleteState :: struct {
	phase: ValhallaParserPhase,
}

ValhallaParserError :: enum {
	InvalidMagicBytes,
	InvalidVersion,
	InvalidFlags,
	InvalidType,
	InvalidMetadataLength,
	InvalidPayloadLength,
	InvalidFrameLength,
	InvalidMetadata,
	InvalidPayload,
}

ValhallaParserState :: union {
	ValhallaIncompleteState,
	ValhallaCompleteState,
	ValhallaParserError,
}

ValhallaParser :: struct {
	buffer: ^Memory.Buffer,
	state: ValhallaParserState,
	header: Protocol.ValhallaHeader,
	metadata: Memory.Buffer,
	payload: Memory.Buffer,
	limits: Protocol.ValhallaFrameLimits,
}

create_vault_parser :: proc(
	buffer: ^Memory.Buffer,
	limits := Protocol.DEFAULT_FRAME_LIMITS,
) -> ValhallaParser {
	return ValhallaParser{
		buffer = buffer,
		state = ValhallaIncompleteState{.Header},
		limits = limits,
	}
}

reset_vault_parser :: proc(parser: ^ValhallaParser) {
	Memory.buffer_reset(parser.buffer)
	parser_reset_message(parser)
}

parser_reset_message :: proc(parser: ^ValhallaParser) {
	destroy_frame_buffers(parser)
	parser.header = {}
	parser.state = ValhallaIncompleteState{.Header}
}

parser_destroy :: proc(parser: ^ValhallaParser) {
	destroy_frame_buffers(parser)
}

destroy_frame_buffers :: proc(parser: ^ValhallaParser) {
	if parser.metadata.data != nil {
		delete(parser.metadata.data)
		parser.metadata = {}
	}
	if parser.payload.data != nil {
		delete(parser.payload.data)
		parser.payload = {}
	}
}

parse_header :: proc(parser: ^ValhallaParser) {
	available := Memory.buffer_available(parser.buffer)
	header, status, err := Protocol.decode_header(available, parser.limits)
	switch status {
	case .NeedMore:
		parser.state = ValhallaIncompleteState{.Header}
	case .Invalid:
		parser.state = header_error_to_parser_error(err)
	case .Complete:
		parser.header = header
		parser.state = ValhallaCompleteState{.Header}
	}
}

header_error_to_parser_error :: proc(err: Protocol.ValhallaHeaderError) -> ValhallaParserError {
	switch err {
	case .InvalidMagic:
		return .InvalidMagicBytes
	case .InvalidVersion:
		return .InvalidVersion
	case .InvalidFlags:
		return .InvalidFlags
	case .InvalidType:
		return .InvalidType
	case .MetadataTooLarge:
		return .InvalidMetadataLength
	case .PayloadTooLarge:
		return .InvalidPayloadLength
	case .FrameTooLarge:
		return .InvalidFrameLength
	case .None:
		return .InvalidFrameLength
	}
	return .InvalidFrameLength
}

parse_metadata :: proc(parser: ^ValhallaParser) {
	available := Memory.buffer_available(parser.buffer)
	remaining := parser.header.metadata_length - parser.metadata.write_position
	count := min(u32(len(available)), remaining)
	if count > 0 {
		Memory.buffer_write(&parser.metadata, available[:count])
		Memory.buffer_advance_read(parser.buffer, count)
	}

	if parser.metadata.write_position != parser.header.metadata_length {
		parser.state = ValhallaIncompleteState{.Metadata}
		return
	}

	if !Protocol.validate_metadata(
		parser.header.type,
		Memory.buffer_available(&parser.metadata),
		parser.header.payload_length,
	) {
		parser.state = .InvalidMetadata
		return
	}
	parser.state = ValhallaCompleteState{.Metadata}
}

parse_payload :: proc(parser: ^ValhallaParser) {
	available := Memory.buffer_available(parser.buffer)
	remaining := u32(parser.header.payload_length) - parser.payload.write_position
	count := min(u32(len(available)), remaining)
	if count > 0 {
		Memory.buffer_write(&parser.payload, available[:count])
		Memory.buffer_advance_read(parser.buffer, count)
	}

	if parser.payload.write_position != u32(parser.header.payload_length) {
		parser.state = ValhallaIncompleteState{.Payload}
		return
	}
	parser.state = ValhallaCompleteState{.Payload}
}

parser_state_machine :: proc(parser: ^ValhallaParser) {
	for {
		switch state in parser.state {
		case ValhallaIncompleteState:
			switch state.phase {
			case .Header:
				parse_header(parser)
			case .Metadata:
				parse_metadata(parser)
			case .Payload:
				parse_payload(parser)
			}

			switch next in parser.state {
			case ValhallaCompleteState:
				continue
			case ValhallaIncompleteState, ValhallaParserError:
				return
			}

		case ValhallaCompleteState:
			switch state.phase {
			case .Header:
				Memory.buffer_advance_read(parser.buffer, Protocol.VALHALLA_HEADER_SIZE)
				parser.metadata = Memory.buffer_create(parser.header.metadata_length)
				parser.payload = Memory.buffer_create(u32(parser.header.payload_length))
				parser.state = ValhallaIncompleteState{.Metadata}
			case .Metadata:
				parser.state = ValhallaIncompleteState{.Payload}
			case .Payload:
				return
			}

		case ValhallaParserError:
			return
		}
	}
}
