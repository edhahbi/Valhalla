package Tests

import "core:testing"
import "../Core/Parser"
import "../Core/Protocol"

@(test)
test_parser_get_request :: proc(t: ^testing.T){
    request := "GET /a HTTP/1.1\r\n"

    req_line_res, err := Parser.parse_request_line(request)

    req_line := req_line_res.Token

    testing.expect_value(t,req_line.method, Protocol.Method.GET)
    testing.expect_value(t,"/a",req_line.path)
    testing.expect_value(t,Protocol.Version.HTTP11,req_line.verion)
}

@(test)
test_parser_reject_wrong_http_version :: proc(t: ^testing.T){
    request := "GET /a HTTP/2.0\r\n"

    req_line_res, err := Parser.parse_request_line(request)

    req_line := req_line_res.Token

    testing.expect_value(t,"Invalid Http Version", err)
}