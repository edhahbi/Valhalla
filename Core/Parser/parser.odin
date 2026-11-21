package Parser
import "../Memory"
import "../Protocol"
import "core:mem"
import "core:strconv"
import "core:strings"

parse_until :: proc(request: string, separator: string) -> (result: string, rest: string, ok: bool) {
	sep := strings.index(request, separator)

	if sep < 0 {
		return
	}

	result = request[:sep]
	rest = request[sep + len(separator):]
	ok = true

	return
}

parse_method :: proc(request: string) -> (result: Protocol.HttpMethod, rest: string, ok: bool) {

	method: string
	method, rest, ok = parse_until(request, " ")
	if !ok {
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
		ok = false
	}

	return
}

parse_path :: proc(request: string) -> (result: string, rest: string, ok: bool) {
	result, rest, ok = parse_until(request, " ")
	if !ok {
		return
	}

	return
}

parse_http_version :: proc(
	request: string,
) -> (
	result: Protocol.HttpVersion,
	rest: string,
	ok: bool,
) {
	http_version: string
	http_version, rest, ok = parse_until(request, "\r\n")
	if !ok {
		return
	}

	switch http_version {

	case "HTTP/1.1":
		result = Protocol.HttpVersion.HTTP11

	case:
		ok = false
	}

	return
}

parse_http_request_line :: proc(request: string) -> (request_line: Protocol.HttpRequestLine, rest : string, ok : bool) {

	rest = request[:]
	method: Protocol.HttpMethod

	method, rest, ok = parse_method(rest)

	if !ok {
		return {}, {}, false
	}

	path: string
	path, rest, ok = parse_path(rest)

	if !ok {
		return {}, {}, false
	}

	version: Protocol.HttpVersion

	version, rest, ok = parse_http_version(rest)

	if !ok {
		return {}, {}, false
	}

	req_line := Protocol.HttpRequestLine{method, path, version}

	return req_line, rest, true
}


parse_http_headers :: proc(
	request: string,
	allocator: mem.Allocator = context.allocator,
) -> (
	map[string]string,
	string,
	bool,
) {
	rest := request[:]
	headers := make(map[string]string, allocator)

	line: string 
	ok: bool
	
	for {
		if strings.has_prefix(rest, "\r\n") {
			return headers, rest, true
		}

		line,rest,ok = parse_until(rest,"\r\n")
		
		if !ok{
			delete(headers)
			return {},{},false
		}

		header,header_content,header_ok := parse_until(line,": ")

		if !header_ok{
			delete(headers)
			return {},{},false
		}

		_,header_exists := headers[header]

		if header_exists{
			delete(headers)
			return {},{},false
		}

		headers[header] = header_content

	}
}

parse_http_body :: proc(
	req: ^Protocol.HttpRequest,
	request: string,
	allocator: mem.Allocator = context.allocator,
) -> (ok: bool) {
	body := request

	content_length_str, found_content_length := req.headers["Content-Length"]

	if found_content_length{
		content_length, content_length_convertable := strconv.parse_int(content_length_str)

		if !content_length_convertable {
			return false
		}

		if content_length < 0 || content_length > len(body) {
			return false
		}

		req.body = make([]u8, content_length, allocator)

		for i := 0; i < content_length; i += 1 {
			req.body[i] = body[i]
		}

		return true
	}

	return false
}


parse_http_request :: proc(ctx: ^Memory.HttpRequestContext,request: string) -> bool {
	ok: bool
	rest: string
	request_line: Protocol.HttpRequestLine

	request_line, rest, ok = parse_http_request_line(request)
	if !ok {
		return false
	}

	headers: map[string]string

	headers, rest, ok = parse_http_headers(rest, ctx.allocator)

	if !ok {
		return false
	}

	separator: string
	separator, rest, ok = parse_until(rest, "\r\n")
	if !ok || separator != "" {
		delete(headers)
		return false
	}

	request_state := Protocol.HttpRequest {
		headers = headers,
	}
	if !parse_http_body(&request_state, rest, ctx.allocator) {
		delete(headers)
		return false
	}

	Protocol.create_http_request(&ctx.request, request_line, headers, request_state.body)
	return true
}
