package Protocol
import "core:mem"

//contains the anatomy of the http request
HttpMethod :: enum {
    GET,
    POST,
    PUT,
    DELETE
}

HttpVersion :: enum{
    HTTP11
}

HttpRequestLine :: struct {
    method : HttpMethod,
    path: string,
    verion : HttpVersion
}

HttpRequest :: struct{
    request_line : HttpRequestLine,
    headers: map[string] string,
    body : []u8
}

create_http_request :: proc (req: ^HttpRequest, req_line : HttpRequestLine, headers: map[string]string, body: []u8){
    req.request_line = req_line
    req.headers = headers
    req.body = body
}

destroy_http_request :: proc(req: ^HttpRequest) {
    delete(req.headers)
    delete(req.body)
}