package Tests

import "../Core/Parser"
import "../Core/Protocol"
import "../Core/Memory"

import "core:mem"
import "core:testing"

@(test)
test_parser_request_line :: proc(t: ^testing.T) {
	request := "GET /a HTTP/1.1\r\n"

	request_line, rest, err := Parser.parse_http_request_line(request)

	testing.expect_value(t, err, nil)
	testing.expect_value(t, request_line.method, Protocol.HttpMethod.GET)
	testing.expect_value(t, request_line.path, "/a")
	testing.expect_value(t, request_line.verion, Protocol.HttpVersion.HTTP11)
	testing.expect_value(t, rest, "")
}

@(test)
test_parser_request_line_supports_methods :: proc(t: ^testing.T) {
	tests := [?]struct {
		request: string,
		method:  Protocol.HttpMethod,
	} {
		{"POST /resource HTTP/1.1\r\n", Protocol.HttpMethod.POST},
		{"PUT /resource HTTP/1.1\r\n", Protocol.HttpMethod.PUT},
		{"DELETE /resource HTTP/1.1\r\n", Protocol.HttpMethod.DELETE},
	}

	for test in tests {
		request_line, _, err := Parser.parse_http_request_line(test.request)
		testing.expect_value(t, err, nil)
		testing.expect_value(t, request_line.method, test.method)
	}
}

@(test)
test_parser_rejects_invalid_request_lines :: proc(t: ^testing.T) {
	requests := [?]string {
		"OPTIONS /resource HTTP/1.1\r\n",
		"GET /resource HTTP/2.0\r\n",
		"GET /resource HTTP/1.1",
		"GET /resource",
		"GET/resource HTTP/1.1\r\n",
	}

	for request in requests {
		_, _, err := Parser.parse_http_request_line(request)
		testing.expect_value(t, err != nil, true)
	}
}

@(test)
test_parser_headers_and_body_separator :: proc(t: ^testing.T) {
	request := "Host: example.com\r\nContent-Length: 5\r\n\r\nhello"

	headers, rest, err := Parser.parse_http_headers(request)

	testing.expect_value(t, err, nil)
	testing.expect_value(t, headers["Host"], "example.com")
	testing.expect_value(t, headers["Content-Length"], "5")
	testing.expect_value(t, rest, "\r\nhello")

	delete(headers)
}

@(test)
test_parser_rejects_invalid_headers :: proc(t: ^testing.T) {
	requests := [?]string {
		"Host example.com\r\n\r\n",
		"Host:\r\n\r\n",
		"Host: example.com\r\nHost: duplicate\r\n\r\n",
		"Host: example.com\r\n",
	}

	for request in requests {
		headers, _, err := Parser.parse_http_headers(request)
		testing.expect_value(t, err != nil, true)
		delete(headers)
	}
}

@(test)
test_parser_rejects_invalid_bodies :: proc(t: ^testing.T) {
	cases := [?]struct {
		content_length: string,
		request:        string,
	}{{"five", "hello"}, {"5", "hello"}}

	results := []Parser.ParserError{.ParsingError, .None}

	for test_idx := 0; test_idx < 2; test_idx += 1 {
		headers := make(map[string]string)
		headers["Content-Length"] = cases[test_idx].content_length

		body, _, err := Parser.parse_http_body(headers, cases[test_idx].request)
		defer delete(body)
		defer delete(headers)
		testing.expect_value(
			t,
			err,
			results[test_idx],
		)
	}
}

@(test)
test_parsing_a_full_http_request :: proc(t: ^testing.T){
    req := "GET /resource HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello"

    request, rest, err := Parser.parse_http_request(req)

    testing.expect_value(t, err, nil)
    testing.expect_value(t, rest, "")
    testing.expect_value(t, request.request_line.method, Protocol.HttpMethod.GET)
    testing.expect_value(t, request.request_line.path, "/resource")
    testing.expect_value(t, request.request_line.verion, Protocol.HttpVersion.HTTP11)
    testing.expect_value(t, request.headers["Content-Length"], "5")
    testing.expect_value(t, string(request.body), "hello")

    delete(request.headers)
    delete(request.body)
}

@(test)
test_parser_separates_faulty_and_incomplete_request_lines :: proc(t: ^testing.T) {
	_, _, faulty := Parser.parse_http_request_line(
		"OPTIONS /resource HTTP/1.1\r\n",
	)
	testing.expect_value(t, faulty, Parser.ParserError.ParsingError)

	_, _, incomplete := Parser.parse_http_request_line(
		"GET /resource HTTP/1.1",
	)
	testing.expect_value(t, incomplete, Parser.ParserError.IncompleteRequest)
}

@(test)
test_parser_separates_faulty_and_incomplete_bodies :: proc(t: ^testing.T) {
	faulty_headers := make(map[string]string)
	faulty_headers["Content-Length"] = "five"
	_, _, faulty := Parser.parse_http_body(faulty_headers, "hello")
	delete(faulty_headers)
	testing.expect_value(t, faulty, Parser.ParserError.ParsingError)

	incomplete_headers := make(map[string]string)
	incomplete_headers["Content-Length"] = "10"
	_, _, incomplete := Parser.parse_http_body(incomplete_headers, "hello")
	delete(incomplete_headers)
	testing.expect_value(t, incomplete, Parser.ParserError.IncompleteRequest)
}

@(test)
test_parser_accepts_request_without_body :: proc(t: ^testing.T) {
	request, rest, err := Parser.parse_http_request(
		"GET /resource HTTP/1.1\r\nHost: example.com\r\n\r\n",
	)

	testing.expect_value(t, err, nil)
	testing.expect_value(t, rest, "")
	delete(request.headers)
	delete(request.body)
}

@(test)
test_parser_keeps_buffer_across_chunks :: proc(t: ^testing.T) {
	pool := Memory.buffer_pool_create(2, 128)
	defer Memory.buffer_pool_destroy(&pool)

	buffer, pool_err := Memory.buffer_pool_acquire(&pool)
	testing.expect_value(t, pool_err, Memory.BufferPoolError.None)

	parser := Parser.parser_create(buffer)
	defer Parser.parser_destroy(&parser)

	err := Parser.parser_feed(&parser, "GET /resource HTTP/1.1\r\n")
	testing.expect_value(t, err, Parser.ParserError.IncompleteRequest)

	err = Parser.parser_feed(
		&parser,
		"Host: example.com\r\nContent-Length: 5\r\n\r\nhe",
	)
	testing.expect_value(t, err, Parser.ParserError.IncompleteRequest)

	err = Parser.parser_feed(&parser, "llo")
	testing.expect_value(t, err, Parser.ParserError.None)

	request := Parser.parser_request(&parser)
	testing.expect_value(t, parser.phase, Parser.ParserPhase.Complete)
	testing.expect_value(t, request.request_line.method, Protocol.HttpMethod.GET)
	testing.expect_value(t, request.request_line.path, "/resource")
	testing.expect_value(t, string(request.body), "hello")

	Memory.buffer_pool_release(&pool, parser.buffer.id)
}