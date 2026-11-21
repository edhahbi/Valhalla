package Tests

import "../Core/Parser"
import "../Core/Protocol"
import "../Core/Memory"

import "core:mem"
import "core:testing"

@(test)
test_parser_request_line :: proc(t: ^testing.T) {
	request := "GET /a HTTP/1.1\r\n"

	req_line, rest, ok := Parser.parse_http_request_line(request)

	testing.expect_value(t, ok, true)
	testing.expect_value(t, req_line.method, Protocol.HttpMethod.GET)
	testing.expect_value(t, req_line.path, "/a")
	testing.expect_value(t, req_line.verion, Protocol.HttpVersion.HTTP11)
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
		req_line, _, ok := Parser.parse_http_request_line(test.request)
		testing.expect_value(t, ok, true)
		testing.expect_value(t, req_line.method, test.method)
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
		_, _, ok := Parser.parse_http_request_line(request)
		testing.expect_value(t, ok, false)
	}
}

@(test)
test_parser_headers_and_body_separator :: proc(t: ^testing.T) {
	request := "Host: example.com\r\nContent-Length: 5\r\n\r\nhello"

	headers, rest, ok := Parser.parse_http_headers(request, context.allocator)

	testing.expect_value(t, ok, true)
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
		headers, _, ok := Parser.parse_http_headers(request, context.allocator)
		testing.expect_value(t, ok, false)
		delete(headers)
	}
}

@(test)
test_parser_rejects_invalid_bodies :: proc(t: ^testing.T) {
	cases := [?]struct {
		content_length: string,
		request:        string,
	}{{"five", "hello"}, {"5", "hello"}}

	results := []bool{false, true}
    

	headers := make(map[string]string)
    delete(headers)

	for test_idx := 0; test_idx < 2; test_idx += 1 {
		headers["Content-Length"] = cases[test_idx].content_length
		req := Protocol.HttpRequest {
			headers = headers,
		}
        defer delete(req.body)

		testing.expect_value(
			t,
			Parser.parse_http_body(&req, cases[test_idx].request),
			results[test_idx],
		)
	}
    
}

@(test)
test_parsing_a_full_http_request :: proc(t: ^testing.T){
    req := "GET /resource HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello"
    ctx := Memory.HttpRequestContext{
        allocator = context.allocator
    }

    ok := Parser.parse_http_request(&ctx,req)

    testing.expect_value(t, ok, true)
    testing.expect_value(t, ctx.request.request_line.method, Protocol.HttpMethod.GET)
    testing.expect_value(t, ctx.request.request_line.path, "/resource")
    testing.expect_value(t, ctx.request.request_line.verion, Protocol.HttpVersion.HTTP11)
    testing.expect_value(t, ctx.request.headers["Content-Length"], "5")
    testing.expect_value(t, string(ctx.request.body), "hello")

    delete(ctx.request.headers)
    delete(ctx.request.body)
}