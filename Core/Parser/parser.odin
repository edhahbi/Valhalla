package Parser
import "../Protocol"
import "../Memory"
import "core:mem"
import "core:strings"

parse_method :: proc(request: string) -> (result: Protocol.HttpMethod, rest: string, err: bool) {

	sep := strings.index_byte(request, ' ')

	if sep < 0 || sep + 1 > len(request) {
		err = true
	}

	method := request[:sep]

	rest = request[sep + 1:]


	switch method {
	case "GET":
		result = Protocol.HttpMethod.GET

	case "POST":
		result = Protocol.HttpMethod.POST

	case "PATCH":
		result = Protocol.HttpMethod.PATCH

	case "DELETE":
		result = Protocol.HttpMethod.DELETE

	case:
		err = true
	}

	return
}

parse_path :: proc(request: string) -> (result: string, rest: string, err: bool) {
	sep := strings.index_byte(request, ' ')

	if sep < 0 || sep + 1 > len(request) {
		err = true
		return
	}

	result = request[:sep]
	rest = request[sep + 1:]

	return
}

parse_http_version :: proc(
	request: string,
) -> (
	result: Protocol.HttpVersion,
	rest: string,
	err: bool,
) {
	sep := strings.index(request, "\r\n")

	if sep < 0 || sep + 2 > len(request) {
		err = true
		return
	}

	http_version := request[:sep]

	rest = request[sep + 2:]

	switch http_version {

	case "HTTP/1.1":
		result = Protocol.HttpVersion.HTTP11

	case:
		err = true
	}

	return
}

parse_http_request_line :: proc(request: string) -> (Protocol.HttpRequestLine, string, bool) {

	rest := request[:]
	err: bool
	method: Protocol.HttpMethod

	method, rest, err = parse_method(rest)

	if err {
		return {}, {}, err
	}

	path: string
	path, rest, err = parse_path(rest)

	if err {
		return {}, {}, err
	}

	version: Protocol.HttpVersion

	version, rest, err = parse_http_version(rest)

	if err {
		return {}, {}, err
	}

	req_line := Protocol.HttpRequestLine{method, path, version}

	return req_line, rest, false
}


parse_http_headers :: proc(request: string, ctx : ^Memory.HttpRequestContext) -> (map[string]string, string, bool) {
	rest := request[:]
	headers := make(map[string]string, ctx.allocator)
	for {
		crlf := strings.index(rest, "\r\n")

		// no crlf
		if crlf < 0 {
            delete(headers)
			return {}, {}, false
		}

		// last crlf
		if crlf == 0 {
			// there is a body
			if len(rest) > crlf + 2 {
				rest = rest[crlf + 2:]
			} else {
				rest = ""
			}
			return headers, rest, true
		}

		sep := strings.index_byte(rest, ':')
		if sep > crlf || sep < 0 {
            delete(headers)
			return {}, {}, false
		}

		header := rest[:sep]
		_, ok := headers[header]

		// duplicate header
		if ok {
            delete(headers)
			return {}, {}, false
		}

		headers[header] = rest[sep + 1:crlf]

		if len(rest) > crlf + 2 {
			rest = rest[crlf + 2:]
		}
	}
}

parse_http_request :: proc(request : string,ctx: ^Memory.HttpRequestContext) -> bool{
    ok: bool 
    rest: string 
    request_line : Protocol.HttpRequestLine

    request_line, rest, ok = parse_http_request_line(request,ctx);
    if !ok{
        return false
    }

    headers : map[string]string

    headers, rest, ok = parse_http_headers(rest);
    
    if !ok{
        return false
    }

    ctx.request = new(Protocol.HttpRequest, ctx.allocator)
    ctx.request.request_line = request_line
    ctx.request.headers = headers

    // TODO : parse the body 

    return true 
}




