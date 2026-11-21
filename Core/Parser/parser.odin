package Parser
import "../Memory"
import "../Protocol"
import "core:strconv"
import "core:strings"

ParserPhase :: enum {
	RequestLine,
	Headers,
	Body,
	Complete,
}

IncrementalParser :: struct {
	buffer:       Memory.Buffer,
	phase:        ParserPhase,
	request_line: Protocol.HttpRequestLine,
	headers:      map[string]string,
	body:         []u8,
}

parser_create :: proc(buffer: Memory.Buffer) -> IncrementalParser {
	return IncrementalParser{
		buffer = buffer,
		phase = .RequestLine,
		headers = make(map[string]string),
		body = nil,
	}
}

parser_feed_bytes :: proc(parser: ^IncrementalParser, data: []u8) -> ParserError {
	if parser.buffer.write_position >= u32(len(parser.buffer.data)) &&
	   parser.buffer.read_position > 0 {
		Memory.buffer_compact(&parser.buffer)
	}

	if !Memory.buffer_write(&parser.buffer, data) {
		return .IncompleteRequest
	}

	return parser_parse(parser)
}

parser_feed :: proc(parser: ^IncrementalParser, data: string) -> ParserError {
	bytes := make([]u8, len(data))
	defer delete(bytes)
	for index in 0..<len(data) {
		bytes[index] = data[index]
	}
	return parser_feed_bytes(parser, bytes)
}

parser_parse :: proc(parser: ^IncrementalParser) -> ParserError {
	for parser.phase != .Complete {
		available := Memory.buffer_available(&parser.buffer)
		text := string(available)

		switch parser.phase {
		case .RequestLine:
			request_line, rest, err := parse_http_request_line(text)
			if err != nil {
				return err
			}

			parser.request_line = request_line
			consumed := u32(len(text) - len(rest))
			Memory.buffer_advance_read(&parser.buffer, consumed)
			parser.phase = .Headers

		case .Headers:
			header_end := strings.index(text, "\r\n\r\n")
			if header_end < 0 {
				return .IncompleteRequest
			}

			if header_end > 0 {
				headers, _, err := parse_http_headers(string(available[:header_end + 4]))
				if err != nil {
					delete(headers)
					return err
				}
				delete(parser.headers)
				parser.headers = headers
			}

			Memory.buffer_advance_read(&parser.buffer, u32(header_end + 4))
			parser.phase = .Body

		case .Body:
			body, rest, err := parse_http_body(parser.headers, text)
			if err != nil {
				return err
			}

			delete(parser.body)
			parser.body = body
			consumed := u32(len(text) - len(rest))
			Memory.buffer_advance_read(&parser.buffer, consumed)
			parser.phase = .Complete

		case .Complete:
		}
	}

	return .None
}

parser_request :: proc(parser: ^IncrementalParser) -> Protocol.HttpRequest {
	return Protocol.HttpRequest{
		request_line = parser.request_line,
		headers = parser.headers,
		body = parser.body,
	}
}

parser_reset :: proc(parser: ^IncrementalParser) {
	delete(parser.headers)
	parser.headers = make(map[string]string)
	delete(parser.body)
	parser.body = nil
	parser.phase = .RequestLine
	parser.buffer.read_position = 0
	parser.buffer.write_position = 0
}

parser_destroy :: proc(parser: ^IncrementalParser) {
	delete(parser.headers)
	delete(parser.body)
}


parse_until :: proc(request: string, separator: string) -> (result: string, rest: string, err: ParserError) {
	sep := strings.index(request, separator)

	if sep < 0 {
		return "", request, .IncompleteRequest
	}

	return request[:sep], request[sep+len(separator):],nil
}

parse_method :: proc(request: string) -> (result: Protocol.HttpMethod, rest: string, err: ParserError) {

	method: string
	method, rest, err = parse_until(request, " ")
	if err != nil {
		return
	}

	switch method {
	case "GET":
		result = Protocol.HttpMethod.GET

	case "POST":
		result = Protocol.HttpMethod.POST

	case "PUT":
		result = Protocol.HttpMethod.PUT

	case "DELETE":
		result = Protocol.HttpMethod.DELETE

	case:
		err = .ParsingError
	}

	return
}

parse_path :: proc(request: string) -> (result: string, rest: string, err: ParserError) {
	result, rest, err = parse_until(request, " ")
	return
}

parse_http_version :: proc(
	request: string,
) -> (
	result: Protocol.HttpVersion,
	rest: string,
	err: ParserError,
) {
	http_version: string
	http_version, rest, err = parse_until(request, "\r\n")
	
	if err != nil {
		return
	}

	switch http_version {

	case "HTTP/1.1":
		result = Protocol.HttpVersion.HTTP11

	case:
		err = .ParsingError
	}

	return
}

parse_http_request_line :: proc(
	request: string,
) ->  (request_line: Protocol.HttpRequestLine, rest : string, err : ParserError) {

	rest = request[:]
	method: Protocol.HttpMethod

	method, rest, err = parse_method(rest)

	if err != nil {
		return {}, rest, err
	}

	path: string
	path, rest, err = parse_path(rest)

	if err != nil {
		return {}, rest, err
	}

	version: Protocol.HttpVersion

	version, rest, err = parse_http_version(rest)

	if err != nil {
		return {}, rest, err
	}

	request_line = Protocol.HttpRequestLine{method, path, version}

	return request_line, rest, nil
}


parse_http_headers :: proc(
	request: string,
) -> (
	map[string]string,
	string,
	ParserError,
) {
	rest := request[:]
	headers := make(map[string]string)

	line: string 
	err: ParserError
	
	for {
		if strings.has_prefix(rest, "\r\n") {
			return headers, rest, nil
		}

		line, rest, err = parse_until(rest,"\r\n")
		
		if err != nil {
			delete(headers)
			return {}, rest, err
		}

		header, header_content, header_err := parse_until(line, ": ")

		if header_err != nil {
			delete(headers)
			return {}, rest, .ParsingError
		}

		_,header_exists := headers[header]

		if header_exists{
			delete(headers)
			return {}, rest, .ParsingError
		}

		headers[header] = header_content

	}
}

parse_http_body :: proc(
	headers: map[string]string,
	request: string
) -> (body: []u8, rest: string, err: ParserError) {
	content_length_str, found_content_length := headers["Content-Length"]

	if found_content_length{
		content_length, content_length_convertable := strconv.parse_int(content_length_str)

		if !content_length_convertable {
			return {}, request, .ParsingError
		}

		if content_length < 0 {
			return {}, request, .ParsingError
		}

		if content_length > len(request) {
			return {}, request, .IncompleteRequest
		}

		body = make([]u8, content_length)

		for i := 0; i < content_length; i += 1 {
			body[i] = request[i]
		}

		return body, request[content_length:], nil
	}

	return {}, request, nil
}


parse_http_request :: proc(
	request: string,
) -> (
	req: Protocol.HttpRequest,
	rest: string,
	err: ParserError,
) {
	rest = request

	request_line: Protocol.HttpRequestLine
	request_line, rest, err = parse_http_request_line(rest)
	if err != nil {
		return {}, rest, err
	}

	headers: map[string]string
	headers, rest, err = parse_http_headers(rest)
	if err != nil {
		return {}, rest, err
	}

	separator: string
	separator, rest, err = parse_until(rest, "\r\n")
	if err != nil {
		delete(headers)
		return {}, rest, err
	}
	if separator != "" {
		delete(headers)
		return {}, rest, .ParsingError
	}

	body: []u8
	body, rest, err = parse_http_body(headers, rest)
	if err != nil {
		delete(headers)
		return {}, rest, err
	}

	req = Protocol.HttpRequest {
		request_line = request_line,
		headers = headers,
		body = body,
	}

	return req, rest, nil
}
