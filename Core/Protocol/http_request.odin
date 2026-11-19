package Protocol
import "core:mem"

//contains the anatomy of the http request
HttpMethod :: enum {
    GET,
    POST,
    PATCH,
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

